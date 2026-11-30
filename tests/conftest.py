from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def root() -> Path:
    return ROOT


@pytest.fixture
def mini_corpus(tmp_path: Path) -> Path:
    """A two-set corpus: syslog lines and JSON records."""
    lines = tmp_path / "corpus" / "acme_fw" / "basic"
    lines.mkdir(parents=True)
    (lines / "fw.log").write_text('action="deny" src=203.0.113.9\n\naction="allow" src=192.0.2.4\n<134>pre-headered\n')
    (lines / "sample.yaml").write_text(
        "description: test\nformat: lines\nfiles: [fw.log]\n"
        "provenance: {source: test, license: CC0-1.0, retrieved: 2026-01-01}\n"
        "labels: {vendor_set: basic}\n"
    )
    js = tmp_path / "corpus" / "acme_idp" / "events"
    js.mkdir(parents=True)
    (js / "ev.json").write_text(
        '{"events": [{"event": {"original": "{\\"Operation\\": \\"UserLoggedIn\\", \\"Workload\\": '
        '\\"AzureActiveDirectory\\"}"}}, {"message": "{\\"Operation\\": \\"Set-Mailbox\\", \\"Workload\\": '
        '\\"Exchange\\"}"}, {"other": 1}]}'
    )
    (js / "sample.yaml").write_text(
        "description: test\nformat: json\nfiles: [ev.json]\nmessage_field: [event.original, message]\n"
        "provenance: {source: test, license: CC0-1.0, retrieved: 2026-01-01}\n"
    )
    return tmp_path / "corpus"
