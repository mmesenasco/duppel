"""Compare the FortiOS log fields documented for two versions, for the logids the corpus holds.

Fortinet publishes one page per log message and FortiOS version in its Log Message Reference
(``https://docs.fortinet.com/document/fortigate/<version>/fortios-log-message-reference/<id>``), with
a table of field name, description, data type and length; a logid the version does not have
redirects. For every logid found in the corpus (``logid="0101039426"`` is message 39426), this module
reads the table for a baseline and a target version and reports logids removed, fields added or
removed, and type or length changes. Nothing from the pages is stored.
"""

from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .corpus import SampleSet

DOCS = "https://docs.fortinet.com/document/fortigate/{version}/fortios-log-message-reference/{id}"
LOGID = re.compile(r'\blogid="?(\d{10})"?')


@dataclass
class LogPage:
    message_id: int
    name: str
    fields: dict[str, tuple[str, str]]  # field -> (data type, length)


class _TableParser(HTMLParser):
    """Rows of the table whose header starts with 'Log Field Name'; the page title."""

    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.rows: list[list[str]] = []
        self._in_title = False
        self._cell: list[str] | None = None
        self._row: list[str] | None = None
        self._table_rows: list[list[str]] = []
        self._depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self._in_title = True
        elif tag == "table":
            self._depth += 1
            self._table_rows = []
        elif tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join("".join(self._cell).split()))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self._table_rows.append(self._row)
            self._row = None
        elif tag == "table":
            self._depth -= 1
            if self._table_rows and self._table_rows[0][:1] == ["Log Field Name"] and not self.rows:
                self.rows = self._table_rows[1:]

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._cell is not None:
            self._cell.append(data)


def parse_page(html: str, message_id: int) -> LogPage:
    parser = _TableParser()
    parser.feed(html)
    name = parser.title.split("|", 1)[0].strip()
    name = name.split(" - ", 1)[1] if " - " in name else name
    fields = {r[0]: (r[2] if len(r) > 2 else "", r[3] if len(r) > 3 else "") for r in parser.rows if r and r[0]}
    return LogPage(message_id, name, fields)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def http_page(url: str, attempts: int = 4) -> str | None:
    """Page text, or None when the page does not exist (a redirect or 404). Retries resets."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "duppel"})
    for attempt in range(attempts):
        try:
            with opener.open(req, timeout=60) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308, 404):
                return None
            if exc.code < 500 and exc.code != 429 or attempt == attempts - 1:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if attempt == attempts - 1:
                raise
        time.sleep(2**attempt)
    return None


def corpus_logids(sets: Iterable[SampleSet], extra_text: Iterable[str] = ()) -> dict[int, int]:
    """Message id -> number of records carrying it."""
    counts: dict[int, int] = {}
    texts = [r for s in sets for r in s.records()] + list(extra_text)
    for text in texts:
        for m in LOGID.finditer(text):
            mid = int(m.group(1)[4:])
            counts[mid] = counts.get(mid, 0) + 1
    return counts


@dataclass
class LogDiff:
    message_id: int
    name: str
    records: int
    state: str  # same | changed | removed | added | missing | unreachable
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    retyped: list[str] = field(default_factory=list)


def compare(
    logids: dict[int, int],
    baseline: str,
    target: str,
    fetch: Callable[[str], str | None] = http_page,
    pause: float = 0.2,
) -> list[LogDiff]:
    out = []
    for mid in sorted(logids):
        pages = []
        try:
            for version in (baseline, target):
                html = fetch(DOCS.format(version=version, id=mid))
                pages.append(parse_page(html, mid) if html else None)
                if pause:
                    time.sleep(pause)
        except Exception:  # noqa: BLE001 (a page that cannot be read is reported, never read as unchanged)
            out.append(LogDiff(mid, "", logids[mid], "unreachable"))
            continue
        old, new = pages
        name = (new or old).name if (new or old) else ""
        if old is None and new is None:
            out.append(LogDiff(mid, name, logids[mid], "missing"))
            continue
        if new is None:
            out.append(LogDiff(mid, name, logids[mid], "removed"))
            continue
        if old is None:
            out.append(LogDiff(mid, name, logids[mid], "added"))
            continue
        added = sorted(set(new.fields) - set(old.fields))
        removed = sorted(set(old.fields) - set(new.fields))
        retyped = sorted(
            f"{f}: {'/'.join(old.fields[f])} → {'/'.join(new.fields[f])}"
            for f in set(old.fields) & set(new.fields)
            if old.fields[f] != new.fields[f]
        )
        state = "changed" if added or removed or retyped else "same"
        out.append(LogDiff(mid, name, logids[mid], state, added, removed, retyped))
    return out


def compare_markdown(diffs: list[LogDiff], baseline: str, target: str) -> str:
    states = ("same", "changed", "removed", "added", "missing", "unreachable")
    counts = {s: sum(1 for d in diffs if d.state == s) for s in states}
    lines = [
        f"## FortiOS log fields: {baseline} → {target}",
        "",
        f"{len(diffs)} logids from the corpus: {counts['same']} unchanged, {counts['changed']} changed, "
        f"**{counts['removed']} removed in {target}**, {counts['missing']} documented in neither version, "
        f"{counts['unreachable']} unreachable.",
        "",
    ]
    notable = [d for d in diffs if d.state != "same"]
    if notable:
        lines += [
            "| Message | Name | Records | State | Fields added | Fields removed | Type or length |",
            "|---:|---|---:|---|---|---|---|",
        ]
        for d in notable:
            lines.append(
                f"| {d.message_id} | {d.name} | {d.records} | {d.state} | {', '.join(d.added) or '-'} | "
                f"{', '.join(d.removed) or '-'} | {'; '.join(d.retyped) or '-'} |"
            )
    return "\n".join(lines)
