from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from duppel.corpus import load_corpus
from duppel.importers.generated import GeneratedImportError, import_generated


def _output(tmp_path: Path) -> Path:
    out = tmp_path / "out"
    out.mkdir()
    (out / "generated.yaml").write_text(
        "integration: crowdsec\nproduct: CrowdSec\nversion: 1.7.4\ngenerator: crowdsecurity/crowdsec:v1.7.4\n"
        "license: MIT\nrecords: alerts.jsonl\n"
        "extra:\n  - {name: decisions-stream, file: stream.json, labels: {truth: malicious}}\n"
    )
    steps = [
        {"step": "ssh-bruteforce", "labels": {"truth": "malicious"}, "match": {"source.ip": "198.51.100.66"}},
        {"step": "web-scan", "labels": {"truth": "malicious"}, "match": {"source.ip": "198.51.100.71"}},
    ]
    (out / "timeline.jsonl").write_text("\n".join(json.dumps(s) for s in steps) + "\n")
    alerts = [
        {"id": 1, "scenario": "crowdsecurity/ssh-bf", "source": {"ip": "198.51.100.66"}},
        {"id": 2, "scenario": "crowdsecurity/http-probing", "source": {"ip": "198.51.100.71"}},
        {"id": 3, "scenario": "local", "source": {"ip": "127.0.0.1"}},
    ]
    (out / "alerts.jsonl").write_text("\n".join(json.dumps(a) for a in alerts) + "\nnot json\n")
    (out / "stream.json").write_text('{"new":[{"value":"198.51.100.66"}],"deleted":null}\n')
    return out


def test_records_are_labelled_per_step(tmp_path: Path, mini_corpus: Path) -> None:
    stale = mini_corpus / "crowdsec" / "generated-1-6-old"
    stale.mkdir(parents=True)
    refs, dropped = import_generated(_output(tmp_path), mini_corpus)
    assert refs == [
        "crowdsec/generated-1-7-ssh-bruteforce",
        "crowdsec/generated-1-7-web-scan",
        "crowdsec/generated-1-7-decisions-stream",
    ]
    assert dropped == 2 and not stale.exists()
    corpus = load_corpus(mini_corpus)
    records = list(corpus["crowdsec/generated-1-7-ssh-bruteforce"].records())
    assert [json.loads(r)["id"] for r in records] == [1]
    meta = yaml.safe_load((mini_corpus / "crowdsec" / "generated-1-7-web-scan" / "sample.yaml").read_text())
    assert meta["labels"] == {"truth": "malicious"}
    assert meta["provenance"]["license"] == "MIT" and meta["provenance"]["source"] == "generated/products"


def test_missing_fields(tmp_path: Path, mini_corpus: Path) -> None:
    out = _output(tmp_path)
    (out / "generated.yaml").write_text("integration: x\n")
    with pytest.raises(GeneratedImportError):
        import_generated(out, mini_corpus)
