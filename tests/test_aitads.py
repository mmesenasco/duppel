from __future__ import annotations

import json
import zipfile
from pathlib import Path

import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers import aitads

T0 = 1_700_000_000  # 2023-11-14T22:13:20Z


def _alert(t: float, rule: str, description: str) -> str:
    from datetime import UTC, datetime

    stamp = datetime.fromtimestamp(t, UTC).isoformat().replace("+00:00", "Z")
    return json.dumps({"@timestamp": stamp, "rule": {"id": rule, "description": description}, "agent": {"ip": "192.0.2.7"}})


def _dataset(tmp_path: Path) -> tuple[Path, Path]:
    lines = []
    for i in range(100):  # 100 minutes of background: clamav every minute, sshd success every 10
        lines.append(_alert(T0 + 60 * i, "52507", "ClamAV database update"))
        if i % 10 == 0:
            lines.append(_alert(T0 + 60 * i + 1, "5715", "sshd: authentication success."))
    for i in range(20):  # attack window at minute 50-52: web 400s, and clamav still running
        lines.append(_alert(T0 + 3000 + i, "31101", "Web server 400 error code."))
    lines.append(_alert(T0 + 3100, "5402", "Successful sudo to ROOT executed."))
    lines.sort(key=lambda line: json.loads(line)["@timestamp"])
    archive = tmp_path / "ait_ads.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("lab_wazuh.json", "\n".join(lines) + "\n")
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "scenario,attack,start,end\n"
        f"lab,dirb,{T0 + 2990},{T0 + 3050}\n"
        f"lab,privilege_escalation,{T0 + 3050},{T0 + 3120}\n"
        f"lab,cracking,{T0 + 3120},{T0 + 3300}\n"
        f"other,dirb,{T0},{T0 + 1}\n"
    )
    return archive, labels


def test_import_labels_attack_rules_and_keeps_background_per_rule(tmp_path: Path) -> None:
    archive, labels = _dataset(tmp_path)
    corpus = tmp_path / "corpus"
    refs = aitads.import_scenario(archive, labels, corpus, "lab", per_phase=5, per_rule=2)
    # cracking raised only background alerts: no set; clamav in the dirb window is not attack evidence
    assert refs == ["wazuh/ait-ads-lab-dirb", "wazuh/ait-ads-lab-privilege-escalation", "wazuh/ait-ads-lab-background"]
    assert validate_corpus(corpus) == []
    sets = load_corpus(corpus)
    dirb = list(sets["wazuh/ait-ads-lab-dirb"].records())
    assert len(dirb) == 5 and all("Web server 400" in r for r in dirb)
    assert sets["wazuh/ait-ads-lab-dirb"].labels == {
        "truth": "malicious",
        "kind": "detection",
        "phase": "dirb",
        "technique": "T1595.003",
        "tactic": "reconnaissance",
    }
    background = [json.loads(r)["rule"]["id"] for r in sets["wazuh/ait-ads-lab-background"].records()]
    assert sorted(background) == ["52507", "52507", "5715", "5715"]
    assert sets["wazuh/ait-ads-lab-background"].labels["truth"] == "unknown"
    entry = yaml.safe_load((corpus / "imports.yaml").read_text())[aitads.SOURCE]
    assert entry["license"] == "CC-BY-4.0" and entry["scenarios"] == [{"scenario": "lab", "per_phase": 5, "per_rule": 2}]


def test_record_check(tmp_path: Path) -> None:
    archive, labels = _dataset(tmp_path)
    corpus = tmp_path / "corpus"
    assert aitads.check_record(corpus, {}) is None  # nothing registered
    aitads.import_scenario(archive, labels, corpus, "lab")
    md5 = yaml.safe_load((corpus / "imports.yaml").read_text())[aitads.SOURCE]["md5"]
    same = {"ait_ads.zip": {"checksum": f"md5:{md5}", "size": 1, "url": ""}}
    assert aitads.check_record(corpus, same) is None
    changed = {"ait_ads.zip": {"checksum": "md5:0000", "size": 1, "url": ""}}
    assert "changed on Zenodo" in (aitads.check_record(corpus, changed) or "")
    assert "no longer lists" in (aitads.check_record(corpus, {}) or "")
