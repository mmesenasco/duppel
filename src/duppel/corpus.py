"""The sample corpus: real-format records with their provenance.

Layout::

    corpus/<integration>/<set>/sample.yaml   description, provenance, format, files
    corpus/<integration>/<set>/<files>       the records
    corpus/<integration>/<set>/reference/    optional third-party normalisation, for cross-checks

A set is addressed as ``<integration>/<set>``.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

FORMATS = {
    # one record per non-empty line (syslog bodies, key=value, CEF, LEEF, JSON lines)
    "lines",
    # a JSON document: an array of records, or {"events": [...]} as in pipeline test files.
    # Each record is sent as compact JSON, or as its "message" field when message_field is set.
    "json",
}

REQUIRED_PROVENANCE = ("source", "license", "retrieved")


class CorpusError(ValueError):
    pass


@dataclass
class SampleSet:
    ref: str
    path: Path
    integration: str
    description: str
    format: str
    files: list[str]
    provenance: dict[str, Any]
    product: str | None = None
    product_version: str | None = None
    message_field: str | list[str] | None = None
    labels: dict[str, Any] = field(default_factory=dict)
    transport: dict[str, Any] = field(default_factory=dict)
    reference: list[str] = field(default_factory=list)

    def records(self) -> Iterator[str]:
        """Yield the raw records of the set, in file order."""
        for name in self.files:
            file = self.path / name
            if self.format == "lines":
                with file.open(encoding="utf-8") as fh:
                    for line in fh:
                        line = line.rstrip("\r\n")
                        if line.strip():
                            yield line
            else:
                doc = json.loads(file.read_text(encoding="utf-8"))
                items = doc.get("events", []) if isinstance(doc, dict) else doc
                fields = [self.message_field] if isinstance(self.message_field, str) else self.message_field
                for item in items:
                    if fields:
                        value = next((v for f in fields if (v := _get(item, f)) is not None), None)
                        if value is None:
                            continue
                        yield value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
                    else:
                        yield json.dumps(item, separators=(",", ":"))


def _get(item: Any, dotted: str) -> Any:
    """Read ``a.b.c`` from nested dicts; a literal dotted key wins over nesting."""
    if not isinstance(item, dict):
        return None
    if dotted in item:
        return item[dotted]
    head, _, rest = dotted.partition(".")
    return _get(item.get(head), rest) if rest else item.get(head)


def _load(path: Path, root: Path) -> SampleSet:
    meta = yaml.safe_load((path / "sample.yaml").read_text(encoding="utf-8")) or {}
    ref = path.relative_to(root).as_posix()
    fmt = meta.get("format", "lines")
    if fmt not in FORMATS:
        raise CorpusError(f"{ref}: unknown format {fmt!r}")
    files = meta.get("files") or []
    if not files:
        raise CorpusError(f"{ref}: no files listed")
    for name in files:
        if not (path / name).is_file():
            raise CorpusError(f"{ref}: listed file {name} is missing")
    prov = meta.get("provenance") or {}
    missing = [key for key in REQUIRED_PROVENANCE if not prov.get(key)]
    if missing:
        raise CorpusError(f"{ref}: provenance lacks {', '.join(missing)}")
    return SampleSet(
        ref=ref,
        path=path,
        integration=meta.get("integration") or path.parent.name,
        description=meta.get("description", ""),
        format=fmt,
        files=list(files),
        provenance=prov,
        product=meta.get("product"),
        product_version=None if meta.get("product_version") is None else str(meta["product_version"]),
        message_field=meta.get("message_field"),
        labels=meta.get("labels") or {},
        transport=meta.get("transport") or {},
        reference=meta.get("reference") or [],
    )


def load_corpus(root: Path) -> dict[str, SampleSet]:
    """Load every set under ``root``. Raises CorpusError on the first invalid set."""
    sets: dict[str, SampleSet] = {}
    for meta in sorted(root.glob("*/*/sample.yaml")):
        sample_set = _load(meta.parent, root)
        sets[sample_set.ref] = sample_set
    return sets


def validate_corpus(root: Path) -> list[str]:
    """Return one message per problem; an empty list means the corpus is valid."""
    problems: list[str] = []
    for meta in sorted(root.glob("*/*/sample.yaml")):
        try:
            sample_set = _load(meta.parent, root)
            count = sum(1 for _ in sample_set.records())
            if count == 0:
                problems.append(f"{sample_set.ref}: no records")
        except (CorpusError, json.JSONDecodeError, yaml.YAMLError, UnicodeDecodeError) as exc:
            problems.append(str(exc) if isinstance(exc, CorpusError) else f"{meta.parent}: {exc}")
    return problems
