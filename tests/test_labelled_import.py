from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers.labelled import LabelledImportError, import_labelled

PLC, HMI, ROGUE = "192.0.2.50", "192.0.2.10", "198.51.100.66"
T = 1_790_000_000.0


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _out(tmp_path: Path) -> Path:
    out = tmp_path / "ot"
    (out / "suricata" / "all").mkdir(parents=True)
    (out / "zeek" / "ot").mkdir(parents=True)
    steps = [
        {
            "step": "modbus-hmi-polling",
            "protocol": "modbus",
            "client": HMI,
            "server": PLC,
            "start": T,
            "end": T + 5,
            "labels": {"truth": "benign", "kind": "ot-poll"},
        },
        {
            "step": "modbus-unknown-host-write",
            "protocol": "modbus",
            "client": ROGUE,
            "server": PLC,
            "start": T + 10,
            "end": T + 11,
            "labels": {"truth": "malicious", "technique": "T0836"},
        },
    ]
    (out / "timeline.jsonl").write_text("".join(json.dumps(s) + "\n" for s in steps))
    eve = [
        {"timestamp": _iso(T + 1), "event_type": "modbus", "src_ip": HMI, "dest_ip": PLC},
        {"timestamp": _iso(T + 10.5), "event_type": "modbus", "src_ip": PLC, "dest_ip": ROGUE},  # reply direction
        {"timestamp": _iso(T + 10.5), "event_type": "alert", "src_ip": ROGUE, "dest_ip": PLC},
        {
            "timestamp": _iso(T + 1),
            "event_type": "alert",
            "src_ip": HMI,
            "dest_ip": PLC,
            "alert": {"signature": "SURICATA TCPv4 invalid checksum"},
        },
        {"timestamp": _iso(T + 30), "event_type": "modbus", "src_ip": ROGUE, "dest_ip": PLC},  # outside every step
        {"timestamp": _iso(T + 1), "event_type": "stats"},
    ]
    (out / "suricata" / "all" / "eve.json").write_text("\n".join(json.dumps(e) for e in eve) + "\n")
    zeek = [
        {"ts": T + 2, "id.orig_h": HMI, "id.resp_h": PLC, "func": "READ_HOLDING_REGISTERS"},
        {"ts": T + 10.2, "id.orig_h": ROGUE, "id.resp_h": PLC, "func": "WRITE_MULTIPLE_REGISTERS"},
        {"ts": T + 3, "id.orig_h": ROGUE, "id.resp_h": PLC, "func": "READ_COILS"},  # right time, wrong pair
    ]
    (out / "zeek" / "ot" / "modbus.log").write_text("\n".join(json.dumps(z) for z in zeek) + "\n")
    (out / "suricata.version").write_text("This is Suricata version 8.0.8 RELEASE\n")
    (out / "zeek.version").write_text("zeek version 9.0.1\n")
    return out


def test_records_get_their_step_labels(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    refs = import_labelled(_out(tmp_path), corpus)
    assert refs == [
        "suricata/ot-8-0-modbus-hmi-polling-modbus",
        "suricata/ot-8-0-modbus-unknown-host-write-alert",
        "suricata/ot-8-0-modbus-unknown-host-write-modbus",
        "zeek/ot-9-0-modbus-hmi-polling-modbus",
        "zeek/ot-9-0-modbus-unknown-host-write-modbus",
    ]
    assert validate_corpus(corpus) == []
    sets = load_corpus(corpus)
    write = sets["zeek/ot-9-0-modbus-unknown-host-write-modbus"]
    assert write.labels == {"truth": "malicious", "technique": "T0836"}
    assert [json.loads(r)["func"] for r in write.records()] == ["WRITE_MULTIPLE_REGISTERS"]
    assert len(list(sets["zeek/ot-9-0-modbus-hmi-polling-modbus"].records())) == 1  # the rogue READ_COILS is dropped
    registry = yaml.safe_load((corpus / "imports.yaml").read_text())["generated/ot"]
    assert registry["suricata"] == "8.0.8" and registry["steps"] == ["modbus-hmi-polling", "modbus-unknown-host-write"]


def test_missing_timeline(tmp_path: Path) -> None:
    with pytest.raises(LabelledImportError, match="timeline.jsonl"):
        import_labelled(tmp_path, tmp_path / "corpus")
