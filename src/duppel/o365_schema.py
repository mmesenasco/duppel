"""Office 365 audit record types: Microsoft's list against a saved snapshot and against the corpus.

Microsoft documents every audit record type (``RecordType``: number and name) in the
``AuditLogRecordType`` table of the Office 365 Management Activity API schema page, and adds rows as
services add audit events (Copilot, AI agents, …). ``corpus/o365-record-types.yaml`` keeps the list
as last reviewed. The check reports types added or removed since the snapshot (a new type means a
new kind of record a receiver has never parsed) and which documented types the corpus holds.
Only numbers and names are kept, nothing else from the page.
"""

from __future__ import annotations

import json
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

import yaml

from .corpus import SampleSet

URL = "https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema"
SNAPSHOT = "o365-record-types.yaml"


class _Tables(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self._row: list[str] | None = None
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.tables.append([])
        elif tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join("".join(self._cell).split()))
            self._cell = None
        elif tag == "tr" and self._row is not None and self.tables:
            self.tables[-1].append(self._row)
            self._row = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)


def parse_record_types(html: str) -> dict[int, str]:
    """The AuditLogRecordType table: the value/member-name table that lists ExchangeAdmin."""
    parser = _Tables()
    parser.feed(html)
    for table in parser.tables:
        if not table or table[0][:2] != ["Value", "Member name"]:
            continue
        rows = {int(r[0]): r[1] for r in table[1:] if len(r) >= 2 and r[0].lstrip("-").isdigit()}
        if "ExchangeAdmin" in rows.values():
            return rows
    raise ValueError("no AuditLogRecordType table on the page")


def http_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "duppel"})  # noqa: S310 (fixed https URL)
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="replace")


def load_snapshot(corpus: Path) -> dict[int, str]:
    path = corpus / SNAPSHOT
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {int(k): str(v) for k, v in (data.get("record_types") or {}).items()}


def write_snapshot(corpus: Path, types: dict[int, str], reviewed: str) -> None:
    body = {"source": URL, "reviewed": reviewed, "record_types": dict(sorted(types.items()))}
    (corpus / SNAPSHOT).write_text(
        "# Office 365 audit record types (RecordType) as last reviewed; see src/duppel/o365_schema.py.\n"
        "# Refresh with `duppel vendors o365-schema --write-snapshot` after reviewing the new types.\n"
        + yaml.safe_dump(body, sort_keys=False, allow_unicode=True)
    )


def corpus_record_types(sets: Iterable[SampleSet]) -> Counter[int]:
    found: Counter[int] = Counter()
    for s in sets:
        if s.integration != "o365":
            continue
        for record in s.records():
            try:
                value = json.loads(record).get("RecordType")
            except (ValueError, AttributeError):
                continue
            if isinstance(value, int) or (isinstance(value, str) and value.isdigit()):
                found[int(value)] += 1
    return found


@dataclass
class SchemaStatus:
    documented: dict[int, str]
    snapshot: dict[int, str]
    in_corpus: Counter[int]
    added: dict[int, str] = field(init=False)
    removed: dict[int, str] = field(init=False)

    def __post_init__(self) -> None:
        self.added = {k: v for k, v in self.documented.items() if k not in self.snapshot}
        self.removed = {k: v for k, v in self.snapshot.items() if k not in self.documented}

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed)


def check(corpus: Path, sets: Iterable[SampleSet], fetch: Callable[[str], str] = http_text) -> SchemaStatus:
    return SchemaStatus(parse_record_types(fetch(URL)), load_snapshot(corpus), corpus_record_types(sets))


def markdown(status: SchemaStatus) -> str:
    doc = status.documented
    covered = [k for k in doc if status.in_corpus.get(k)]
    lines = [
        "## Office 365 audit record types",
        "",
        f"Microsoft documents {len(doc)} record types; the corpus holds records of {len(covered)} of them "
        f"({sum(status.in_corpus[k] for k in covered)} records).",
        "",
    ]
    if not status.snapshot:
        lines.append("No snapshot yet: run `duppel vendors o365-schema --write-snapshot`.")
    elif status.changed:
        lines += [f"**Changed since the snapshot:** {len(status.added)} added, {len(status.removed)} removed.", ""]
        lines += [f"- added {k} `{v}`" for k, v in sorted(status.added.items())]
        lines += [f"- removed {k} `{v}`" for k, v in sorted(status.removed.items())]
        lines += ["", "Review them, add samples where they matter, then refresh the snapshot."]
    else:
        lines.append("No change since the snapshot.")
    unknown = sorted(k for k in status.in_corpus if k not in doc)
    if unknown:
        lines += ["", f"Record types in the corpus that the page does not list: {', '.join(map(str, unknown))}."]
    top = ", ".join(f"{doc[k]} ({status.in_corpus[k]})" for k, _ in status.in_corpus.most_common(8) if k in doc)
    if top:
        lines += ["", f"Most frequent in the corpus: {top}."]
    return "\n".join(lines)
