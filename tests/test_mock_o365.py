from __future__ import annotations

import json
from pathlib import Path

from duppel.corpus import load_corpus
from duppel.mocks.o365 import build_config


def test_records_grouped_by_workload(mini_corpus: Path) -> None:
    config = build_config([load_corpus(mini_corpus)["acme_idp/events"]], tenant="t1")
    by_path = {}
    for rule in config["rules"]:
        by_path.setdefault(rule["path"], []).append(rule)
    assert "/t1/oauth2/v2.0/token" in by_path
    blobs = {p: json.loads(r[0]["responses"][0]["body"]) for p, r in by_path.items() if "/audit/" in p}
    assert {p.rsplit("/", 1)[1] for p in blobs} == {"audit-azureactivedirectory", "audit-exchange"}
    listing = [
        r
        for r in by_path["/api/v1.0/t1/activity/feed/subscriptions/content"]
        if r["query_params"]["contentType"] == "Audit.Exchange"
    ][0]
    uri = json.loads(listing["responses"][0]["body"])[0]["contentUri"]
    assert uri == "https://manage.office.com/api/v1.0/t1/activity/feed/audit/audit-exchange"


def test_go_template_braces_are_escaped(tmp_path: Path, mini_corpus: Path) -> None:
    sample = mini_corpus / "acme_idp" / "events" / "ev.json"
    sample.write_text('{"events": [{"message": "{\\"Operation\\": \\"x{{y}}\\", \\"Workload\\": \\"Exchange\\"}"}]}')
    config = build_config([load_corpus(mini_corpus)["acme_idp/events"]])
    blob = next(r for r in config["rules"] if r["path"].endswith("/audit/audit-exchange"))
    assert "{{`{{`}}y}}" in blob["responses"][0]["body"]


def test_retimed_records_end_at_newest(tmp_path: Path, mini_corpus: Path) -> None:
    from datetime import UTC, datetime

    sample = mini_corpus / "acme_idp" / "events" / "ev.json"
    sample.write_text(
        '{"events": [{"message": "{\\"CreationTime\\": \\"2020-01-01T00:00:00\\", \\"Operation\\": \\"a\\", '
        '\\"Workload\\": \\"Exchange\\"}"}, {"message": "{\\"CreationTime\\": \\"2019-01-01T00:00:00\\", '
        '\\"Operation\\": \\"b\\", \\"Workload\\": \\"Exchange\\"}"}]}'
    )
    newest = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
    config = build_config([load_corpus(mini_corpus)["acme_idp/events"]], newest=newest)
    blob = next(r for r in config["rules"] if r["path"].endswith("/audit/audit-exchange"))
    records = json.loads(blob["responses"][0]["body"])
    assert [(r["Operation"], r["CreationTime"]) for r in records] == [
        ("b", "2026-12-11T09:59:59"),
        ("a", "2026-12-11T10:00:00"),
    ]
