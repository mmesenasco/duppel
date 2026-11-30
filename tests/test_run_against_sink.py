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
    sink = Sink(tmp_path / "sink.jsonl").start()
    try:
        target_file = tmp_path / "target.yaml"
        target_file.write_text(f"""
endpoints:
  tcp: {{kind: tcp, host: 127.0.0.1, port: {sink.ports["tcp"]}, tcp_framing: octet, header: rfc5424, hostname: fw}}
  tcplf: {{kind: tcp, host: 127.0.0.1, port: {sink.ports["tcp"]}, tcp_framing: lf}}
  udp: {{kind: udp, host: 127.0.0.1, port: {sink.ports["udp"]}, header: rfc3164, hostname: fw}}
  web: {{kind: http, url: "http://127.0.0.1:{sink.ports["http"]}/in", hmac_secret: s3cret}}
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
""")
        result = run(
            load_scenario(scenario_file),
            load_target(target_file),
            load_corpus(mini_corpus),
            tmp_path / "runs",
            speed=0,
        )
        assert (result.sent, result.failed, result.collect_exit) == (8, 0, 0)
        deadline = time.monotonic() + 5
        while sink.count < 8 and time.monotonic() < deadline:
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
    assert {m["transport"] for m in manifest} == {"tcp", "udp", "http"}
    assert json.loads((result.run_dir / "run.json").read_text())["collect_exit"] == 0
