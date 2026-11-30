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
