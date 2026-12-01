from __future__ import annotations

from pathlib import Path

from duppel.corpus import load_corpus
from duppel.o365_schema import check, markdown, parse_record_types, write_snapshot

PAGE = """<html><table><tr><th>Value</th><th>Member name</th><th>Description</th></tr>
<tr><td>0</td><td>Regular</td><td>user type, not a record type</td></tr></table>
<table><thead><tr><th>Value</th><th>Member name</th><th>Description</th></tr></thead><tbody>
<tr><td>1</td><td>ExchangeAdmin</td><td>x</td></tr><tr><td>15</td><td>AzureActiveDirectoryStsLogon</td><td>x</td></tr>
<tr><td>{extra}</td></tbody></table></html>"""


def test_parse_picks_the_record_type_table() -> None:
    assert parse_record_types(PAGE.format(extra="")) == {1: "ExchangeAdmin", 15: "AzureActiveDirectoryStsLogon"}


def test_check_against_snapshot_and_corpus(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    s = corpus / "o365" / "a"
    s.mkdir(parents=True)
    (s / "r.json").write_text('{"RecordType": 15, "Operation": "UserLoggedIn"}\n{"RecordType": 999}\n')
    (s / "sample.yaml").write_text(
        "integration: o365\nfiles: [r.json]\nprovenance: {source: t, license: CC0-1.0, retrieved: '2026-12-01'}\n"
    )
    write_snapshot(corpus, {1: "ExchangeAdmin", 15: "AzureActiveDirectoryStsLogon"}, "2026-12-01")
    sets = load_corpus(corpus).values()
    same = check(corpus, sets, lambda url: PAGE.format(extra=""))
    assert not same.changed and same.in_corpus[15] == 1
    new = check(corpus, sets, lambda url: PAGE.format(extra="</tr><tr><td>489</td><td>AIGuardrail</td><td>x</td></tr>"))
    assert new.changed and new.added == {489: "AIGuardrail"}
    report = markdown(new)
    assert "- added 489 `AIGuardrail`" in report and "the page does not list: 999" in report
