"""Import the alerts that a real product raised for activity we generated, labelled per step.

The generators (``scripts/product_inputs.py`` for Wazuh and CrowdSec, ``scripts/canary_activity.py``
for OpenCanary; run by ``.github/workflows/product-samples.yml``) leave in one directory:

    generated.yaml   integration, product, version, generator, license, inputs, notes, records,
                     and optionally ``extra``: further files to keep as they are, one set each
    timeline.jsonl   one line per step: ``step``, ``labels`` and ``match``, a mapping of dotted
                     field paths to the values that mark the step's records (``location`` for
                     Wazuh, ``source.ip`` for CrowdSec, ``src_host`` for OpenCanary)
    <records>        the product's output, one JSON object per line

Each record goes to the first step whose ``match`` it satisfies; records that match no step (the
product's own start-up messages, for example) are dropped and counted. One set per step:
``<integration>/generated-<major>-<minor>-<step>``, with the step's labels. Earlier ``generated-*``
sets of the integration are replaced.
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

SOURCE = "generated/products"


class GeneratedImportError(RuntimeError):
    pass


def _field(record: Any, path: str) -> Any:
    value = record
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _major_minor(version: str) -> str:
    m = re.search(r"(\d+)\.(\d+)", version)
    if not m:
        raise GeneratedImportError(f"cannot read a version from {version!r}")
    return f"{m.group(1)}-{m.group(2)}"


def import_generated(out: Path, corpus: Path, *, per_step: int = 200) -> tuple[list[str], int]:
    """Write one set per step (and per extra file); return their references and the dropped count."""
    meta_path = out / "generated.yaml"
    if not meta_path.is_file():
        raise GeneratedImportError(f"{meta_path} is missing")
    meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
    for key in ("integration", "product", "version", "generator", "license", "records"):
        if not meta.get(key):
            raise GeneratedImportError(f"generated.yaml lacks {key}")
    steps = [json.loads(line) for line in (out / "timeline.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    groups: dict[str, list[str]] = {s["step"]: [] for s in steps}
    dropped = 0
    for line in (out / meta["records"]).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            dropped += 1
            continue
        step = next((s for s in steps if all(_field(record, k) == v for k, v in s["match"].items())), None)
        if step is None:
            dropped += 1
            continue
        groups[step["step"]].append(json.dumps(record, separators=(",", ":"), ensure_ascii=False))

    integration, version = meta["integration"], str(meta["version"])
    mm = _major_minor(version)
    retrieved = datetime.now(UTC).date().isoformat()
    for old in (corpus / integration).glob("generated-*"):
        shutil.rmtree(old)
    provenance = {
        "source": SOURCE,
        "generator": meta["generator"],
        "inputs": meta.get("inputs", "synthetic activity written by the generator"),
        "license": meta["license"],
        "retrieved": retrieved,
        "notes": meta.get("notes", ""),
    }
    written = []

    def write(name: str, records: list[str], labels: dict[str, Any], description: str, file: str) -> None:
        set_dir = corpus / integration / name
        set_dir.mkdir(parents=True, exist_ok=True)
        (set_dir / file).write_text("\n".join(records) + "\n", encoding="utf-8")
        sample = {
            "integration": integration,
            "description": description,
            "format": "lines",
            "files": [file],
            "labels": labels,
            "provenance": provenance,
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(sample, sort_keys=False, allow_unicode=True))
        written.append(f"{integration}/{name}")

    for step in steps:
        records = groups[step["step"]][:per_step]
        if not records:
            continue
        write(
            f"generated-{mm}-{step['step']}",
            records,
            step.get("labels") or {},
            f"{meta['product']} {version} output for the generated step {step['step']}.",
            "records.jsonl",
        )
    for extra in meta.get("extra") or []:
        lines = [ln for ln in (out / extra["file"]).read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            write(
                f"generated-{mm}-{extra['name']}",
                lines[:per_step],
                extra.get("labels") or {},
                f"{meta['product']} {version}: {extra.get('description', extra['name'])}.",
                "records.jsonl",
            )

    registry = load_registry(corpus)
    registry.setdefault(SOURCE, {})[integration] = {
        "product": meta["product"],
        "version": version,
        "generator": meta["generator"],
        "generated": retrieved,
        "sets": len(written),
    }
    _save_registry(corpus, registry)
    return written, dropped
