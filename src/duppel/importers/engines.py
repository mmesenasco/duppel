"""Import logs that Suricata and Zeek wrote while reading public packet captures.

``scripts/generate-engines.sh`` runs the current Suricata (with the ET Open rules) and Zeek over a
selection of pcaps from OISF/suricata-verify (MIT) and leaves, under one output directory::

    versions.env            SURICATA_VERSION=8.0.8, ZEEK_VERSION=9.0.1, INPUTS_COMMIT=<sha>, RULES=...
    suricata/<run>/eve.json (one run over all captures)
    zeek/<pcap>/<log>.log   (JSON lines)

This importer groups the records by EVE ``event_type`` and by Zeek log, keeps at most ``per_type``
of each (evenly spaced, in pcap order) and writes one set per group:
``suricata/engine-<major>-<minor>-<event type>`` and ``zeek/engine-<major>-<minor>-<log>``. The
records are genuine engine output; the traffic is test traffic, so every set is labelled
``truth: unknown``; Suricata alerts carry ``kind: detection``. Alerts on invalid checksums are dropped:
the test captures were recorded with checksum offloading, so those alerts describe the capture.

Packet captures are never copied into the corpus.
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SOURCE = "generated/engines"
INPUTS = "OISF/suricata-verify"
INPUTS_LICENCE = "MIT"


class EngineImportError(RuntimeError):
    pass


def read_versions(out: Path) -> dict[str, str]:
    path = out / "versions.env"
    if not path.is_file():
        raise EngineImportError(f"{path} is missing")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    for key in ("SURICATA_VERSION", "ZEEK_VERSION", "INPUTS_COMMIT"):
        if not values.get(key):
            raise EngineImportError(f"versions.env lacks {key}")
    return values


def _major_minor(version: str) -> str:
    m = re.match(r"(\d+)\.(\d+)", version)
    if not m:
        raise EngineImportError(f"cannot read a version from {version!r}")
    return f"{m.group(1)}-{m.group(2)}"


def _spread(items: list[str], limit: int) -> list[str]:
    if len(items) <= limit:
        return items
    step = len(items) / limit
    return [items[int(i * step)] for i in range(limit)]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _suricata_groups(root: Path) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for eve in sorted(root.glob("*/eve.json")):
        for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            kind = event.get("event_type") if isinstance(event, dict) else None
            if kind == "alert" and "invalid checksum" in str((event.get("alert") or {}).get("signature", "")):
                continue  # test captures recorded with checksum offloading: noise, not traffic
            if kind and kind != "stats":  # engine counters, not traffic
                groups.setdefault(str(kind), []).append(json.dumps(event, separators=(",", ":")))
    return groups


def _zeek_groups(root: Path) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for log in sorted(root.glob("*/*.log")):
        name = log.stem
        if name in ("loaded_scripts", "packet_filter", "reporter", "stats", "capture_loss"):
            continue  # about the engine run, not the traffic
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("{"):
                groups.setdefault(name, []).append(line)
    return groups


def import_engines(out: Path, corpus: Path, *, per_type: int = 200) -> list[str]:
    """Write one set per EVE event type and per Zeek log; return their references."""
    versions = read_versions(out)
    retrieved = datetime.now(UTC).date().isoformat()
    written: list[str] = []
    for engine, version, groups in (
        ("suricata", versions["SURICATA_VERSION"], _suricata_groups(out / "suricata")),
        ("zeek", versions["ZEEK_VERSION"], _zeek_groups(out / "zeek")),
    ):
        mm = _major_minor(version)
        for old in (corpus / engine).glob("engine-*"):
            shutil.rmtree(old)
        for kind, records in sorted(groups.items()):
            name = f"engine-{mm}-{_slug(kind)}"
            set_dir = corpus / engine / name
            set_dir.mkdir(parents=True, exist_ok=True)
            file = "eve.json" if engine == "suricata" else f"{_slug(kind)}.log"
            (set_dir / file).write_text("\n".join(_spread(records, per_type)) + "\n", encoding="utf-8")
            labels: dict[str, Any] = {"truth": "unknown", "kind": "detection" if kind == "alert" else "network-metadata"}
            meta = {
                "integration": engine,
                "description": (
                    f"{engine.capitalize()} {version} output ({'EVE ' + kind if engine == 'suricata' else kind + '.log'}) "
                    f"for test captures of {INPUTS}."
                ),
                "format": "lines",
                "files": [file],
                "labels": labels,
                "provenance": {
                    "source": SOURCE,
                    "generator": f"{engine} {version}",
                    "inputs": f"https://github.com/{INPUTS}/tree/{versions['INPUTS_COMMIT']}",
                    "inputs_license": INPUTS_LICENCE,
                    "rules": versions.get("RULES", "") if engine == "suricata" else "",
                    "license": INPUTS_LICENCE,
                    "retrieved": retrieved,
                    "notes": (
                        "Generated by scripts/generate-engines.sh: genuine engine output for public test "
                        f"captures; at most {per_type} records, evenly spaced. Captures are not stored."
                    ),
                },
            }
            if not meta["provenance"]["rules"]:
                del meta["provenance"]["rules"]
            (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
            written.append(f"{engine}/{name}")
    registry = load_registry(corpus)
    registry[SOURCE] = {
        "inputs": INPUTS,
        "inputs_commit": versions["INPUTS_COMMIT"],
        "suricata": versions["SURICATA_VERSION"],
        "zeek": versions["ZEEK_VERSION"],
        "rules": versions.get("RULES", ""),
        "per_type": per_type,
        "generated": retrieved,
    }
    _save_registry(corpus, registry)
    return written
