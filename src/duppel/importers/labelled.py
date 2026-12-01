"""Import engine output for traffic generated from a timeline, labelling every record by its step.

A generator (``scripts/ot_traffic.py``) writes ``timeline.jsonl``: one line per step with its UTC
``start`` and ``end`` (epoch seconds), ``client`` and ``server`` addresses, ``protocol`` and
``labels``. ``scripts/run-engines.sh`` then runs Suricata and Zeek over the capture of that traffic.
This importer gives each engine record the step whose time window and address pair it matches
(either direction), drops records that match no step, and writes one set per step and record type:
``<engine>/<prefix>-<major>-<minor>-<step>-<type>``, with the step's labels. Unlike sets taken from
a data set that labels time windows, here every record comes from a step we chose, so the labels
describe each record.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SLACK = 1.0  # seconds around a step: engines stamp a flow at its first packet, logs at its end


class LabelledImportError(RuntimeError):
    pass


@dataclass
class Step:
    name: str
    protocol: str
    client: str
    server: str
    start: float
    end: float
    labels: dict[str, Any]

    def owns(self, when: float, a: str, b: str) -> bool:
        return self.start - SLACK <= when <= self.end + SLACK and {a, b} == {self.client, self.server}


def load_timeline(path: Path) -> list[Step]:
    if not path.is_file():
        raise LabelledImportError(f"{path} is missing")
    steps = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            e = json.loads(line)
            steps.append(Step(e["step"], e["protocol"], e["client"], e["server"], e["start"], e["end"], e.get("labels") or {}))
    return steps


def _version(path: Path) -> str:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", path.read_text(encoding="utf-8")) if path.is_file() else None
    if not m:
        raise LabelledImportError(f"cannot read a version from {path}")
    return m.group(0)


def _epoch(stamp: str) -> float:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00").replace("+0000", "+00:00")).timestamp()


def _records(out: Path) -> list[tuple[str, str, float, str, str, str]]:
    """(engine, type, time, address a, address b, record) for every engine record."""
    found = []
    for eve in sorted((out / "suricata").glob("*/eve.json")):
        for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                e = json.loads(line)
                when = _epoch(e["timestamp"])
            except (ValueError, KeyError, TypeError):
                continue
            kind = str(e.get("event_type", ""))
            if kind == "alert" and "invalid checksum" in str((e.get("alert") or {}).get("signature", "")):
                continue  # captured on loopback, where checksums are left to the network card
            if kind and kind != "stats" and e.get("src_ip") and e.get("dest_ip"):
                found.append(("suricata", kind, when, e["src_ip"], e["dest_ip"], json.dumps(e, separators=(",", ":"))))
    for log in sorted((out / "zeek").glob("*/*.log")):
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                e = json.loads(line)
                when = float(e["ts"])
            except (ValueError, KeyError, TypeError):
                continue
            if e.get("id.orig_h") and e.get("id.resp_h"):
                found.append(("zeek", log.stem, when, e["id.orig_h"], e["id.resp_h"], line))
    return found


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def import_labelled(out: Path, corpus: Path, *, prefix: str = "ot", source: str = "generated/ot") -> list[str]:
    steps = load_timeline(out / "timeline.jsonl")
    versions = {"suricata": _version(out / "suricata.version"), "zeek": _version(out / "zeek.version")}
    groups: dict[tuple[str, str, str], list[str]] = {}
    for engine, kind, when, a, b, record in _records(out):
        step = next((s for s in steps if s.owns(when, a, b)), None)
        if step:
            groups.setdefault((engine, step.name, kind), []).append(record)

    for engine in versions:
        for old in (corpus / engine).glob(f"{prefix}-*"):
            shutil.rmtree(old)
    retrieved = datetime.now(UTC).date().isoformat()
    by_name = {s.name: s for s in steps}
    written = []
    for (engine, step_name, kind), records in sorted(groups.items()):
        step = by_name[step_name]
        mm = "-".join(versions[engine].split(".")[:2])
        name = f"{prefix}-{mm}-{_slug(step_name)}-{_slug(kind)}"
        set_dir = corpus / engine / name
        set_dir.mkdir(parents=True, exist_ok=True)
        file = "eve.json" if engine == "suricata" else f"{_slug(kind)}.log"
        (set_dir / file).write_text("\n".join(records) + "\n", encoding="utf-8")
        meta = {
            "integration": engine,
            "description": (
                f"{engine.capitalize()} {versions[engine]} {kind} records for generated {step.protocol} traffic: {step_name}."
            ),
            "format": "lines",
            "files": [file],
            "labels": step.labels,
            "provenance": {
                "source": source,
                "generator": f"scripts/ot_traffic.py, {engine} {versions[engine]}",
                "license": "Apache-2.0",
                "retrieved": retrieved,
                "notes": (
                    f"Traffic generated between software endpoints on documentation addresses; step {step_name} "
                    f"({step.client} to {step.server}), so every record carries the step's labels."
                ),
            },
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
        written.append(f"{engine}/{name}")
    registry = load_registry(corpus)
    registry[source] = {
        "generator": "scripts/ot_traffic.py",
        "suricata": versions["suricata"],
        "zeek": versions["zeek"],
        "steps": [s.name for s in steps],
        "generated": retrieved,
    }
    _save_registry(corpus, registry)
    return written
