from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers.engines import EngineImportError, import_engines
from duppel.vendors import apply_versions


def _output(tmp_path: Path) -> Path:
    out = tmp_path / "engines"
    (out / "suricata" / "a_dns").mkdir(parents=True)
    (out / "suricata" / "b_tls").mkdir(parents=True)
    (out / "zeek" / "a_dns").mkdir(parents=True)
    events = [{"event_type": "dns", "src_ip": "192.0.2.1", "n": i} for i in range(5)]
    events += [{"event_type": "stats"}, {"event_type": "alert", "alert": {"signature": "test"}}]
    events += [{"event_type": "alert", "alert": {"signature": "SURICATA TCPv4 invalid checksum"}}]
    (out / "suricata" / "a_dns" / "eve.json").write_text("\n".join(json.dumps(e) for e in events) + "\nnot json\n")
    (out / "suricata" / "b_tls" / "eve.json").write_text(json.dumps({"event_type": "tls", "sni": "example.com"}) + "\n")
    (out / "zeek" / "a_dns" / "dns.log").write_text('{"ts":1,"query":"example.com"}\n{"ts":2,"query":"example.org"}\n')
    (out / "zeek" / "a_dns" / "loaded_scripts.log").write_text('{"name":"x"}\n')
    (out / "versions.env").write_text("SURICATA_VERSION=8.0.8\nZEEK_VERSION=9.0.1\nINPUTS_COMMIT=abc123\nRULES=ET Open\n")
    return out


def test_import_groups_by_event_type_and_log(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    refs = import_engines(_output(tmp_path), corpus, per_type=3)
    assert refs == [
        "suricata/engine-8-0-alert",
        "suricata/engine-8-0-dns",
        "suricata/engine-8-0-tls",
        "zeek/engine-9-0-dns",
    ]
    assert validate_corpus(corpus) == []
    sets = load_corpus(corpus)
    dns = [json.loads(r)["n"] for r in sets["suricata/engine-8-0-dns"].records()]
    assert dns == [0, 1, 3]  # capped, evenly spaced, in order
    assert sets["suricata/engine-8-0-alert"].labels == {"truth": "unknown", "kind": "detection"}
    assert len(list(sets["suricata/engine-8-0-alert"].records())) == 1  # the checksum alert is dropped
    assert sets["zeek/engine-9-0-dns"].provenance["generator"] == "zeek 9.0.1"
    registry = yaml.safe_load((corpus / "imports.yaml").read_text())["generated/engines"]
    assert registry["inputs_commit"] == "abc123" and registry["suricata"] == "8.0.8"


def test_versions_are_read_from_generated_set_names(tmp_path: Path, root: Path) -> None:
    corpus = tmp_path / "corpus"
    import_engines(_output(tmp_path), corpus)
    (corpus / "vendors.yaml").write_text((root / "corpus" / "vendors.yaml").read_text())
    apply_versions(corpus)
    sets = load_corpus(corpus)
    assert sets["suricata/engine-8-0-dns"].product_version == "8.0"
    assert sets["zeek/engine-9-0-dns"].product_version == "9.0"


def test_missing_versions(tmp_path: Path) -> None:
    with pytest.raises(EngineImportError, match="versions.env"):
        import_engines(tmp_path, tmp_path / "corpus")
