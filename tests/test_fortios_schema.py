from __future__ import annotations

from pathlib import Path

from duppel.corpus import load_corpus
from duppel.fortios_schema import DOCS, compare, compare_markdown, corpus_logids, parse_page


def page(mid: int, name: str, rows: list[tuple[str, str, str]]) -> str:
    cells = "".join(
        f"<tr><td><p>{f}</p></td><td><p>about {f}</p></td><td><p>{t}</p></td><td><p>{n}</p></td></tr>" for f, t, n in rows
    )
    return (
        f"<html><head><title>{mid} - {name} | Product 9.9 | Library</title></head><body>"
        "<table><tr><td>navigation</td></tr></table>"
        "<table><thead><tr><th><p>Log Field Name</p></th><th><p>Description</p></th><th><p>Data Type</p></th>"
        f"<th><p>Length</p></th></tr></thead><tbody>{cells}</tbody></table></body></html>"
    )


def test_parse_page() -> None:
    p = parse_page(page(39426, "LOG_ID_LOGIN_FAIL", [("user", "string", "256"), ("vrf", "uint8", "3")]), 39426)
    assert p.name == "LOG_ID_LOGIN_FAIL" and p.fields == {"user": ("string", "256"), "vrf": ("uint8", "3")}


def test_corpus_logids(mini_corpus: Path) -> None:
    sets = load_corpus(mini_corpus).values()
    extra = ['template: date=x logid="0101039426" type="event"', "logid=0000000013 type=traffic", 'logid="0101039426"']
    assert corpus_logids(sets, extra) == {39426: 2, 13: 1}


def test_compare() -> None:
    pages = {
        ("7.4.0", 13): page(13, "TRAFFIC", [("srcip", "ip", "39"), ("vrf", "uint8", "3")]),
        ("8.0.0", 13): page(13, "TRAFFIC", [("srcip", "ip", "39"), ("vrf", "uint16", "3"), ("srczone", "string", "64")]),
        ("7.4.0", 45057): page(45057, "OLD", [("a", "string", "1")]),
        ("7.4.0", 39426): page(39426, "SAME", [("user", "string", "256")]),
        ("8.0.0", 39426): page(39426, "SAME", [("user", "string", "256")]),
    }

    def fetch(url: str) -> str | None:
        for (version, mid), html in pages.items():
            if url == DOCS.format(version=version, id=mid):
                return html
        if url.endswith("/77"):
            raise OSError("reset")
        return None

    diffs = compare({13: 25, 45057: 3, 39426: 1, 21234: 7, 77: 1}, "7.4.0", "8.0.0", fetch, pause=0)
    by_id = {d.message_id: d for d in diffs}
    assert by_id[13].state == "changed" and by_id[13].added == ["srczone"] and by_id[13].retyped == ["vrf: uint8/3 → uint16/3"]
    assert by_id[45057].state == "removed" and by_id[39426].state == "same"
    assert by_id[21234].state == "missing" and by_id[77].state == "unreachable"
    report = compare_markdown(diffs, "7.4.0", "8.0.0")
    assert "**1 removed in 8.0.0**" in report and "1 unreachable" in report
    assert "| 13 | TRAFFIC | 25 | changed | srczone | - | vrf: uint8/3 → uint16/3 |" in report
