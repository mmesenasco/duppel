"""Find and mask credentials that real traffic carries into the corpus.

Captures and public data sets contain tokens: a browser's built-in API key in a URL, a webhook URL,
an access key in a command line. Even when they are public or dead, committing them trips secret
scanners and teaches nothing a placeholder would not. Every importer's output goes through
``duppel check-secrets`` (CI fails on a hit; generators run it with ``--fix``), which replaces each
match with ``REDACTED-<kind>`` and leaves the rest of the record as it was.

Only shapes that identify a credential by themselves are matched. Generic high-entropy strings and
JWTs are not: samples are full of hashes, ids and example tokens (the jwt.io one, for instance).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

PATTERNS: dict[str, re.Pattern[str]] = {
    "google-api-key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "google-oauth-token": re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "slack-token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    "slack-webhook": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    "stripe-key": re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "azure-storage-key": re.compile(r"AccountKey=[A-Za-z0-9+/=]{80,}"),
}
SKIP_NAMES = {"sample.yaml"}


@dataclass
class Finding:
    path: Path
    line: int
    kind: str


def redact(text: str) -> tuple[str, int]:
    count = 0
    for kind, pattern in PATTERNS.items():
        text, n = pattern.subn(f"REDACTED-{kind}", text)
        count += n
    return text, count


def _files(roots: list[Path]) -> list[Path]:
    out = []
    for root in roots:
        candidates = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
        out += [p for p in candidates if p.name not in SKIP_NAMES and ".git" not in p.parts]
    return out


def scan(roots: list[Path]) -> list[Finding]:
    findings = []
    for path in _files(roots):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for kind, pattern in PATTERNS.items():
                if pattern.search(line):
                    findings.append(Finding(path, number, kind))
    return findings


def fix(roots: list[Path]) -> dict[Path, int]:
    changed = {}
    for path in _files(roots):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        new, count = redact(text)
        if count:
            path.write_text(new, encoding="utf-8")
            changed[path] = count
    return changed
