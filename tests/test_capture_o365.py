from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from duppel.capture_o365 import CaptureError, import_capture, mark, pull
from duppel.corpus import load_corpus, validate_corpus

TENANT = "11111111-2222-3333-4444-555555555555"
NOW = datetime(2026, 12, 6, 18, 0, tzinfo=UTC)


def _record(op: str, when: str, workload: str = "Exchange") -> dict[str, object]:
    return {
        "CreationTime": when,
        "Id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "Operation": op,
        "OrganizationId": TENANT,
        "RecordType": 1,
        "UserId": "Mario.Rossi@contoso-lab.onmicrosoft.com",
        "Workload": workload,
        "ClientIP": "8.8.4.4",
        "AppId": "00000002-0000-0ff1-ce00-000000000000",
        "ObjectId": "mario.rossi@realcompany.it",
    }


class FakeApi:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict[str, str], bytes]:
        self.calls.append((method, url))
        if "oauth2" in url:
            return 200, {}, json.dumps({"access_token": "t0ken"}).encode()
        assert headers.get("Authorization") == "Bearer t0ken"
        if "subscriptions/start" in url:
            return (400 if "Exchange" in url else 200), {}, b'{"error":{"code":"AF20024"}}'
        if "subscriptions/content" in url:
            if "contentType=Audit.Exchange" in url and "page=2" not in url and "startTime=2026-12-05T18" in url:
                return 200, {"NextPageUri": url + "&page=2"}, json.dumps([{"contentUri": "https://blob/1"}]).encode()
            if "page=2" in url:
                return 200, {}, json.dumps([{"contentUri": "https://blob/2"}]).encode()
            return 200, {}, b"[]"
        if url.startswith("https://blob/1"):
            return 200, {}, json.dumps([_record("MailboxLogin", "2026-12-06T09:00:00")]).encode()
        if url.startswith("https://blob/2"):
            recs = [_record("New-InboxRule", "2026-12-06T10:05:00"), _record("Set-Mailbox", "2026-12-06T10:30:00")]
            return 200, {}, json.dumps(recs).encode()
        raise AssertionError(url)


def test_pull_needs_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("O365_CLIENT_SECRET", raising=False)
    with pytest.raises(CaptureError, match="O365_TENANT_ID"):
        pull(tmp_path)


def test_mark_pull_and_import(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for k, v in (("O365_TENANT_ID", TENANT), ("O365_CLIENT_ID", "client"), ("O365_CLIENT_SECRET", "secret")):
        monkeypatch.setenv(k, v)
    out = tmp_path / "capture"
    mark(out, "inbox-rule", {"simulation": "T1564.008", "truth": "malicious"}, now=datetime(2026, 12, 6, 10, 0, tzinfo=UTC))
    mark(out, "mailbox-settings", {"truth": "benign"}, now=datetime(2026, 12, 6, 10, 20, tzinfo=UTC))
    api = FakeApi()
    counts = pull(out, hours=48, call=api, now=NOW)
    assert counts["Audit.Exchange"] == 3 and counts["Audit.General"] == 0
    assert sum("subscriptions/content" in u and "Audit.Exchange" in u for _, u in api.calls) == 3  # two windows, one next page

    corpus = tmp_path / "corpus"
    refs = import_capture(out, corpus, domains=["realcompany.it"])
    assert refs == [
        "o365/tenant-20261206-background-exchange",
        "o365/tenant-20261206-inbox-rule-exchange",
        "o365/tenant-20261206-mailbox-settings-exchange",
    ]
    assert validate_corpus(corpus) == []
    sets = load_corpus(corpus)
    rule = sets["o365/tenant-20261206-inbox-rule-exchange"]
    assert rule.labels == {"truth": "malicious", "kind": "cloud-audit", "simulation": "T1564.008"}
    text = "".join(list(s.records())[0] for s in sets.values())
    for real in ("contoso-lab", "Rossi", "realcompany", TENANT, "8.8.4.4", "aaaaaaaa-bbbb"):
        assert real.lower() not in text.lower()
    record = json.loads(next(rule.records()))
    assert record["UserId"] == "user1@example.onmicrosoft.com" and record["ObjectId"].startswith("user2@example")
    assert record["AppId"] == "00000002-0000-0ff1-ce00-000000000000"  # well-known Microsoft app id kept
    assert record["OrganizationId"] != TENANT and len(record["OrganizationId"]) == 36
    assert "== UserId" in (out / "review.txt").read_text()
