from __future__ import annotations

from pathlib import Path

from duppel.corpus import load_corpus, validate_corpus


def test_lines_skip_blanks_and_keep_order(mini_corpus: Path) -> None:
    sets = load_corpus(mini_corpus)
    assert list(sets["acme_fw/basic"].records()) == [
        'action="deny" src=203.0.113.9',
        'action="allow" src=192.0.2.4',
        "<134>pre-headered",
    ]


def test_json_takes_first_present_field(mini_corpus: Path) -> None:
    records = list(load_corpus(mini_corpus)["acme_idp/events"].records())
    assert len(records) == 2
    assert '"UserLoggedIn"' in records[0] and '"Set-Mailbox"' in records[1]


def test_missing_provenance_is_reported(mini_corpus: Path) -> None:
    meta = mini_corpus / "acme_fw" / "basic" / "sample.yaml"
    meta.write_text("format: lines\nfiles: [fw.log]\nprovenance: {source: test}\n")
    problems = validate_corpus(mini_corpus)
    assert any("license" in p and "retrieved" in p for p in problems)


def test_shipped_corpus_is_valid(root: Path) -> None:
    assert validate_corpus(root / "corpus") == []
    assert len(load_corpus(root / "corpus")) > 0
