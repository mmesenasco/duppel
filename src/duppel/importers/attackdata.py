"""Import recent Windows event logs and Office 365 audit records from splunk/attack_data (Apache-2.0).

attack_data holds logs recorded while attack techniques were simulated in lab ranges, one directory
per test with a YAML description (date, ATT&CK techniques, environment) and the log files in Git
LFS. This importer takes the Windows event logs in XML form (``XmlWinEventLog``: one ``<Event>`` per
line, as Windows writes it) from tests dated on or after ``since``, newest first, at most one set
per technique and channel, and at most ``max_sets`` in all. Each set keeps at most ``per_set``
records, evenly spaced.

Office 365 records (``o365:management:activity``: Management Activity API records, one JSON object
per line, from Splunk's test tenant) are taken from every test dated on or after ``o365_since``, one
set per test, into the ``o365`` integration.

The records were captured during a simulation but are not all part of it (a lab host logs its own
background too), so sets carry ``truth: unknown`` and the simulated technique as ``simulation``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SOURCE = "splunk/attack_data"
REPO = "https://github.com/splunk/attack_data.git"
MEDIA = "https://media.githubusercontent.com/media/splunk/attack_data/{commit}{path}"
LICENCE = "Apache-2.0"
INTEGRATION = "windows_xml"
O365 = "o365"
O365_SOURCETYPE = "o365:management:activity"
CHANNELS = {
    "XmlWinEventLog:Security": "security",
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": "sysmon",
    "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational": "powershell",
    "XmlWinEventLog:System": "system",
}
MAX_FILE_BYTES = 3_000_000


class AttackDataError(RuntimeError):
    pass


@dataclass
class Candidate:
    date: str
    channel: str
    techniques: list[str]
    path: str  # repository path, starting with /datasets/
    directory: str
    author: str
    environment: str


def ensure_checkout(dest: Path) -> Path:
    """A tree-only clone with the YAML descriptions checked out and no LFS content."""
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"}
    if not (dest / ".git").is_dir():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--depth", "1", REPO, str(dest)], check=True, env=env
        )
    else:
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", "HEAD"], check=True, env=env)
        subprocess.run(["git", "-C", str(dest), "reset", "-q", "--soft", "FETCH_HEAD"], check=True, env=env)
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", "/datasets/**/*.yml"], check=True, env=env)
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "HEAD"], check=True, env=env)
    return dest


def checkout_commit(checkout: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()


def candidates(checkout: Path, since: str, o365_since: str | None = None) -> list[Candidate]:
    out = []
    for f in sorted((checkout / "datasets").rglob("*.yml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        date = str(doc.get("date", ""))
        for ds in doc.get("datasets") or []:
            if not isinstance(ds, dict):
                continue
            if ds.get("sourcetype") == O365_SOURCETYPE:
                if o365_since is None or date < o365_since:
                    continue
                channel: str | None = O365
            elif ds.get("sourcetype") == "XmlWinEventLog" and date >= since:
                channel = CHANNELS.get(str(ds.get("source", "")))
            else:
                continue
            path = str(ds.get("path", ""))
            if channel and path.startswith("/datasets/"):
                out.append(
                    Candidate(
                        date=str(doc["date"]),
                        channel=channel,
                        techniques=[str(t) for t in doc.get("mitre_technique") or []],
                        path=path,
                        directory=str(doc.get("directory") or f.parent.name),
                        author=str(doc.get("author") or ""),
                        environment=str(doc.get("environment") or ""),
                    )
                )
    return out


def choose(cands: list[Candidate], max_sets: int) -> list[Candidate]:
    """Office 365: every test. Windows: newest first, one per (first technique, channel), ``max_sets``."""
    seen: set[tuple[str, str]] = set()
    chosen = sorted((c for c in cands if c.channel == O365), key=lambda c: c.path)
    windows = 0
    for c in sorted((c for c in cands if c.channel != O365), key=lambda c: (c.date, c.path), reverse=True):
        key = (c.techniques[0] if c.techniques else c.directory, c.channel)
        if key in seen:
            continue
        seen.add(key)
        chosen.append(c)
        windows += 1
        if windows >= max_sets:
            break
    return chosen


def http_bytes(url: str, limit: int = MAX_FILE_BYTES) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": "duppel"})  # noqa: S310 (fixed https host)
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
        data = resp.read(limit + 1)
    return None if len(data) > limit else data


def _spread(items: list[str], limit: int) -> list[str]:
    if len(items) <= limit:
        return items
    step = len(items) / limit
    return [items[int(i * step)] for i in range(limit)]


def set_name(c: Candidate) -> str:
    technique = (c.techniques[0] if c.techniques else "none").lower()
    stem = os.path.splitext(os.path.basename(c.path))[0] if c.channel == O365 else c.channel
    return re.sub(r"[^a-z0-9]+", "-", f"attack-data-{technique}-{c.directory}-{stem}").strip("-")[:90]


def _o365_records(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and "Operation" in record and "Workload" in record:
            out.append(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
    return out


def import_attack_data(
    checkout: Path,
    corpus: Path,
    *,
    since: str = "2025-01-01",
    o365_since: str | None = "2020-01-01",
    max_sets: int = 60,
    per_set: int = 200,
    fetch: Any = http_bytes,
) -> tuple[list[str], list[str]]:
    """Write the chosen sets; return (written refs, skipped paths with the reason)."""
    commit = checkout_commit(checkout)
    retrieved = datetime.now(UTC).date().isoformat()
    for integration in (INTEGRATION, O365):
        for old in (corpus / integration).glob("attack-data-*"):
            shutil.rmtree(old)
    written: list[str] = []
    skipped: list[str] = []
    entries = []
    for c in choose(candidates(checkout, since, o365_since), max_sets):
        data = fetch(MEDIA.format(commit=commit, path=c.path))
        if data is None:
            skipped.append(f"{c.path}: over {MAX_FILE_BYTES} bytes")
            continue
        text = data.decode("utf-8", errors="replace")
        if text.startswith("version https://git-lfs"):
            skipped.append(f"{c.path}: LFS object not served")
            continue
        is_o365 = c.channel == O365
        events = _o365_records(text) if is_o365 else [ln for ln in text.splitlines() if ln.startswith("<Event")]
        if not events:
            skipped.append(f"{c.path}: no {'audit records' if is_o365 else 'one-line XML events'}")
            continue
        integration, file = (O365, "audit.json") if is_o365 else (INTEGRATION, "events.xml")
        name = set_name(c)
        set_dir = corpus / integration / name
        set_dir.mkdir(parents=True, exist_ok=True)
        (set_dir / file).write_text("\n".join(_spread(events, per_set)) + "\n", encoding="utf-8")
        labels: dict[str, Any] = (
            {"truth": "unknown", "kind": "cloud-audit"}
            if is_o365
            else {"truth": "unknown", "kind": "endpoint", "channel": c.channel}
        )
        if c.techniques:
            labels["simulation"] = ",".join(c.techniques)
        what = "Office 365 audit records" if is_o365 else f"Windows {c.channel} events (XML)"
        meta = {
            "integration": integration,
            "description": f"{what} recorded during the attack_data test {c.directory}, {c.date}.",
            "format": "lines",
            "files": [file],
            "labels": labels,
            "provenance": {
                "source": SOURCE,
                "url": f"https://github.com/splunk/attack_data/tree/{commit}{os.path.dirname(c.path)}",
                "file": c.path,
                "commit": commit,
                "sha256": hashlib.sha256(data).hexdigest(),
                "license": LICENCE,
                "retrieved": retrieved,
                "dataset_date": c.date,
                "environment": c.environment,
                "author": c.author,
                "notes": f"At most {per_set} events, evenly spaced. The simulated technique is not every event's cause.",
            },
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
        written.append(f"{integration}/{name}")
        entries.append({"path": c.path, "sha256": meta["provenance"]["sha256"]})
    registry = load_registry(corpus)
    registry[SOURCE] = {
        "commit": commit,
        "license": LICENCE,
        "since": since,
        "o365_since": o365_since,
        "max_sets": max_sets,
        "per_set": per_set,
        "retrieved": retrieved,
        "files": entries,
    }
    _save_registry(corpus, registry)
    return written, skipped
