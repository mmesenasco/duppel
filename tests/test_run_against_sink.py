from __future__ import annotations

import json
import time
from pathlib import Path

from duppel.corpus import load_corpus
from duppel.run import run
from duppel.scenario import load_scenario
from duppel.sink import Sink
from duppel.target import load_target


def test_every_transport_reaches_the_sink(tmp_path: Path, mini_corpus: Path) -> None:
    sink = Sink(tmp_path / "sink.jsonl", mqtt=0).start()
    try:
        target_file = tmp_path / "target.yaml"
        target_file.write_text(f"""
endpoints:
  tcp: {{kind: tcp, host: 127.0.0.1, port: {sink.ports["tcp"]}, tcp_framing: octet, header: rfc5424, hostname: fw}}
  tcplf: {{kind: tcp, host: 127.0.0.1, port: {sink.ports["tcp"]}, tcp_framing: lf}}
  udp: {{kind: udp, host: 127.0.0.1, port: {sink.ports["udp"]}, header: rfc3164, hostname: fw}}
  web: {{kind: http, url: "http://127.0.0.1:{sink.ports["http"]}/in", hmac_secret: s3cret}}
  bus: {{kind: mqtt, host: 127.0.0.1, port: {sink.ports["mqtt"]}, topic: "audit/{{Workload}}/events", qos: 1,
         username: u, password: p}}
hooks:
  collect: "test -s $DUPPEL_MANIFEST"
""")
        scenario_file = tmp_path / "s.yaml"
        scenario_file.write_text("""
name: all-transports
steps:
  - {to: tcp, sample: acme_fw/basic}
  - {to: tcplf, template: "plain line {{seq}}", repeat: 2}
  - {to: udp, template: "udp record"}
  - {to: web, sample: acme_idp/events}
  - {to: bus, sample: acme_idp/events}
""")
        result = run(
            load_scenario(scenario_file),
            load_target(target_file),
            load_corpus(mini_corpus),
            tmp_path / "runs",
            speed=0,
        )
        assert (result.sent, result.failed, result.collect_exit) == (10, 0, 0)
        deadline = time.monotonic() + 5
        while sink.count < 10 and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        sink.stop()

    received = [json.loads(line) for line in (tmp_path / "sink.jsonl").read_text().splitlines()]
    payloads = sorted(r["payload"] for r in received)
    manifest = [json.loads(line) for line in (result.run_dir / "manifest.jsonl").read_text().splitlines()]
    assert payloads == sorted(m["payload"] for m in manifest)
    assert any(p.startswith("<134>1 ") and p.endswith('action="deny" src=203.0.113.9') for p in payloads)
    assert "<134>pre-headered" in payloads
    assert any(p.startswith("<134>") and " fw " in p and p.endswith("udp record") for p in payloads)
    assert {m["transport"] for m in manifest} == {"tcp", "udp", "http", "mqtt"}
    topics = sorted(r["topic"] for r in received if r["transport"] == "mqtt")
    assert topics == ["audit/AzureActiveDirectory/events", "audit/Exchange/events"]
    assert json.loads((result.run_dir / "run.json").read_text())["collect_exit"] == 0


def test_silence_keeps_the_run_open_and_is_recorded(tmp_path: Path, mini_corpus: Path) -> None:
    sink = Sink(tmp_path / "sink.jsonl", udp=None, http=None).start()
    try:
        target_file = tmp_path / "target.yaml"
        target_file.write_text(f"endpoints:\n  fw: {{kind: tcp, host: 127.0.0.1, port: {sink.ports['tcp']}}}\n")
        scenario_file = tmp_path / "s.yaml"
        scenario_file.write_text("""
name: quiet
steps:
  - {to: fw, template: "beat {{seq}}", repeat: 2, every: 1s}
  - {at: 2s, to: fw, silence: 8s, labels: {condition: source-silent}}
""")
        started = time.monotonic()
        result = run(
            load_scenario(scenario_file), load_target(target_file), load_corpus(mini_corpus), tmp_path / "runs", speed=20
        )
        elapsed = time.monotonic() - started
    finally:
        sink.stop()
    assert result.sent == 2
    assert elapsed >= 0.45  # the run lasted until the silence ended (10 s at speed 20)
    markers = json.loads((result.run_dir / "run.json").read_text())["markers"]
    assert [(m["kind"], m["endpoint"], m["planned_start_offset_s"], m["planned_end_offset_s"]) for m in markers] == [
        ("silence", "fw", 2, 10)
    ]
    assert markers[0]["labels"] == {"condition": "source-silent"} and markers[0]["start"] < markers[0]["end"]
