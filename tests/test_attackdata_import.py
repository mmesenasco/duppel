from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers import attackdata

EVENT = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{n}</EventID></System></Event>"


def _checkout(tmp_path: Path) -> Path:
    repo = tmp_path / "attack_data"

    def add(rel: str, doc: dict[str, object]) -> None:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(doc))

    add(
        "datasets/attack_techniques/T1005/a/a.yml",
        {
            "date": "2026-11-02",
            "mitre_technique": ["T1005"],
            "directory": "a",
            "environment": "lab",
            "datasets": [
                {
                    "path": "/datasets/attack_techniques/T1005/a/windows-security.log",
                    "sourcetype": "XmlWinEventLog",
                    "source": "XmlWinEventLog:Security",
                },
                {"path": "/datasets/attack_techniques/T1005/a/other.log", "sourcetype": "crowdstrike", "source": "x"},
            ],
        },
    )
    add(
        "datasets/attack_techniques/T1005/b/b.yml",
        {
            "date": "2026-01-01",
            "mitre_technique": ["T1005"],
            "directory": "b",
            "datasets": [
                {
                    "path": "/datasets/attack_techniques/T1005/b/windows-security.log",
                    "sourcetype": "XmlWinEventLog",
                    "source": "XmlWinEventLog:Security",
                },
                {
                    "path": "/datasets/attack_techniques/T1005/b/windows-sysmon.log",
                    "sourcetype": "XmlWinEventLog",
                    "source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                },
                {
                    "path": "/datasets/attack_techniques/T1005/b/big-system.log",
                    "sourcetype": "XmlWinEventLog",
                    "source": "XmlWinEventLog:System",
                },
            ],
        },
    )
    add(
        "datasets/attack_techniques/T1114.003/o365_forward/o365_forward.yml",
        {
            "date": "2023-05-01",
            "mitre_technique": ["T1114.003"],
            "directory": "o365_forward",
            "datasets": [
                {
                    "path": "/datasets/attack_techniques/T1114.003/o365_forward/o365_forward.log",
                    "sourcetype": "o365:management:activity",
                    "source": "o365",
                },
                {
                    "path": "/datasets/attack_techniques/T1114.003/o365_forward/export.json",
                    "sourcetype": "o365:management:activity",
                    "source": "o365",
                },
            ],
        },
    )
    add(
        "datasets/old/old.yml",
        {
            "date": "2021-03-23",
            "datasets": [
                {
                    "path": "/datasets/old/windows-security.log",
                    "sourcetype": "XmlWinEventLog",
                    "source": "XmlWinEventLog:Security",
                }
            ],
        },
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", "x"], check=True
    )
    return repo


def test_import_chooses_recent_xml_one_per_technique_and_channel(tmp_path: Path) -> None:
    def fetch(url: str) -> bytes | None:
        if url.endswith("big-system.log"):
            return None
        if url.endswith("o365_forward.log"):
            return b'{"Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1}\nnot json\n'
        if url.endswith("export.json"):
            return b'{"preview": false, "result": {"LogonError": "x"}}\n'  # a search export, not records
        return "\n".join(EVENT.format(n=n) for n in range(10)).encode() + b"\nnot an event\n"

    corpus = tmp_path / "corpus"
    written, skipped = attackdata.import_attack_data(_checkout(tmp_path), corpus, since="2025-01-01", per_set=4, fetch=fetch)
    # b/windows-security loses to the newer a/windows-security (same technique and channel)
    assert written == [
        "o365/attack-data-t1114-003-o365-forward-o365-forward",
        "windows_xml/attack-data-t1005-a-security",
        "windows_xml/attack-data-t1005-b-sysmon",
    ]
    assert skipped == [
        "/datasets/attack_techniques/T1114.003/o365_forward/export.json: no audit records",
        f"/datasets/attack_techniques/T1005/b/big-system.log: over {attackdata.MAX_FILE_BYTES} bytes",
    ]
    o365 = load_corpus(corpus)["o365/attack-data-t1114-003-o365-forward-o365-forward"]
    assert list(o365.records()) == ['{"Operation":"Set-Mailbox","Workload":"Exchange","RecordType":1}']
    assert o365.labels == {"truth": "unknown", "kind": "cloud-audit", "simulation": "T1114.003"}
    assert validate_corpus(corpus) == []
    s = load_corpus(corpus)["windows_xml/attack-data-t1005-a-security"]
    assert len(list(s.records())) == 4
    assert s.labels == {"truth": "unknown", "kind": "endpoint", "channel": "security", "simulation": "T1005"}
    assert s.provenance["license"] == "Apache-2.0" and s.provenance["dataset_date"] == "2026-11-02"
    entry = yaml.safe_load((corpus / "imports.yaml").read_text())[attackdata.SOURCE]
    assert [f["path"] for f in entry["files"]] == [
        "/datasets/attack_techniques/T1114.003/o365_forward/o365_forward.log",
        "/datasets/attack_techniques/T1005/a/windows-security.log",
        "/datasets/attack_techniques/T1005/b/windows-sysmon.log",
    ]
