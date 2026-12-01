from __future__ import annotations

import json
from pathlib import Path

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers.windows_runner import import_windows_runner

EVENT = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{id}</EventID>"
    "<TimeCreated SystemTime='{t}'/><Computer>runner-host</Computer></System>"
    "<EventData><Data Name='CommandLine'>git fetch https://github.com/Example-Org/duppel</Data></EventData></Event>"
)


def _out(tmp_path: Path) -> Path:
    out = tmp_path / "windows-out"
    (out / "channels").mkdir(parents=True)
    (out / "os.json").write_text(
        "﻿" + json.dumps({"product": "Windows Server 2025 Datacenter", "build": "26100.32995", "image": "win25"})
    )
    (out / "sysmon.version").write_text("15.15\n")
    steps = [
        {
            "step": "baseline",
            "start": "2026-12-01T10:00:00.0000000Z",
            "end": "2026-12-01T10:00:20.0000000Z",
            "labels": {"truth": "unknown"},
        },
        {
            "step": "failed-logons",
            "start": "2026-12-01T10:00:25.0000000Z",
            "end": "2026-12-01T10:00:30.1234567Z",
            "labels": {"simulation": "T1110.001", "tactic": "credential-access"},
        },
    ]
    (out / "timeline.jsonl").write_text("".join(json.dumps(s) + "\n" for s in steps))
    security = [
        EVENT.format(id=4625, t="2026-12-01T10:00:26.5551234Z"),
        EVENT.format(id=4625, t="2026-12-01T10:00:27.0000000Z"),
        EVENT.format(id=4624, t="2026-12-01T10:00:05.0000000Z"),
        EVENT.format(id=4688, t="2026-12-01T10:00:22.0000000Z"),  # between steps: dropped
        "not an event",
    ]
    (out / "channels" / "security.xml").write_text("﻿" + "\n".join(security) + "\n")
    (out / "channels" / "sysmon.xml").write_text("")
    return out


def test_events_by_step_and_channel(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    refs = import_windows_runner(_out(tmp_path), corpus, redact=["example-org"])
    assert refs == ["windows_xml/runner-2025-baseline-security", "windows_xml/runner-2025-failed-logons-security"]
    assert validate_corpus(corpus) == []
    s = load_corpus(corpus)["windows_xml/runner-2025-failed-logons-security"]
    records = list(s.records())
    assert [r.count("<EventID>4625</EventID>") for r in records] == [1, 1]
    assert all("Example-Org" not in r and "github.com/redacted/duppel" in r for r in records)
    assert s.labels == {
        "truth": "unknown",
        "kind": "endpoint",
        "channel": "security",
        "simulation": "T1110.001",
        "tactic": "credential-access",
    }
    assert s.provenance["os"]["build"] == "26100.32995" and s.provenance["sysmon"] == "15.15"
