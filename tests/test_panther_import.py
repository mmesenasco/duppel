from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers.panther import import_panther


def test_tests_become_synthetic_sets(tmp_path: Path) -> None:
    repo = tmp_path / "panther"
    rules = repo / "rules" / "microsoft_rules"
    rules.mkdir(parents=True)
    rule = {
        "RuleID": "Microsoft365.MFA.Disabled",
        "DisplayName": "MFA disabled",
        "LogTypes": ["Microsoft365.Audit.AzureActiveDirectory"],
        "Tests": [
            {"Name": "hit", "ExpectedResult": True, "Log": {"CreationTime": "x", "Operation": "Disable MFA", "p_log_type": "y"}},
            {"Name": "miss", "ExpectedResult": False, "Log": {"CreationTime": "x", "Operation": "Enable MFA"}},
            {"Name": "normalised", "ExpectedResult": True, "Log": {"creationtime": "x", "operation": "Disable MFA"}},
        ],
    }
    (rules / "mfa.yml").write_text(yaml.safe_dump(rule))
    (rules / "okta.yml").write_text(yaml.safe_dump({"RuleID": "Okta.X", "LogTypes": ["Okta.SystemLog"], "Tests": []}))
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"], check=True
    )

    corpus = tmp_path / "corpus"
    refs = import_panther(repo, corpus, prefix="Microsoft365.Audit", integration="o365", require=["CreationTime", "Operation"])
    assert refs == ["o365/panther-microsoft365-mfa-disabled-match", "o365/panther-microsoft365-mfa-disabled-no-match"]
    assert validate_corpus(corpus) == []
    hit = load_corpus(corpus)["o365/panther-microsoft365-mfa-disabled-match"]
    assert list(hit.records()) == ['{"CreationTime":"x","Operation":"Disable MFA"}']  # p_* dropped, normalised test left out
    assert hit.labels == {"truth": "malicious", "kind": "cloud-audit", "synthetic": True}
