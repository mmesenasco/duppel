"""Import the test events of panther-labs/panther-analysis detection rules (Apache-2.0).

Each rule YAML lists ``LogTypes`` and ``Tests``: events written by the rule's authors, each with
``ExpectedResult`` (whether the rule should match). The structure follows the real log type closely
and is kept current with the rules, but the values are invented (``1.2.3.4``, placeholder ids), so
every set is labelled ``synthetic: true``. ``truth`` follows ``ExpectedResult``: ``malicious`` for
events the rule exists to catch, ``benign`` for the counter-examples. Panther's own enrichment fields
(``p_*``) are dropped.

Some tests are written in Panther's own normalised form (lower-case field names) rather than as the
source sends them; ``require`` (field names that every kept event must have, with their exact case)
leaves those out.

For each rule with a log type starting with ``prefix`` the importer writes up to two sets into
``integration``: ``panther-<rule id>-match`` and ``panther-<rule id>-no-match``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SOURCE = "panther-labs/panther-analysis"
REPO = "https://github.com/panther-labs/panther-analysis.git"
LICENCE = "Apache-2.0"


def ensure_checkout(dest: Path) -> Path:
    """A shallow, tree-only clone with the rule YAML files checked out."""
    if not (dest / ".git").is_dir():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--depth", "1", REPO, str(dest)], check=True)
    else:
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(dest), "reset", "-q", "--soft", "FETCH_HEAD"], check=True)
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", "/rules/**/*.yml"], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "HEAD"], check=True)
    return dest


def _commit(checkout: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()


def _clean(log: Any) -> Any:
    if isinstance(log, dict):
        return {k: _clean(v) for k, v in log.items() if not str(k).startswith("p_")}
    if isinstance(log, list):
        return [_clean(v) for v in log]
    return log


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def import_panther(checkout: Path, corpus: Path, *, prefix: str, integration: str, require: list[str] | None = None) -> list[str]:
    commit = _commit(checkout)
    retrieved = datetime.now(UTC).date().isoformat()
    for old in (corpus / integration).glob("panther-*"):
        shutil.rmtree(old)
    written = []
    rules = []
    for path in sorted((checkout / "rules").rglob("*.yml")):
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if not isinstance(rule, dict) or not any(str(t).startswith(prefix) for t in rule.get("LogTypes") or []):
            continue
        rule_id = str(rule.get("RuleID") or path.stem)
        groups: dict[bool, list[str]] = {True: [], False: []}
        for test in rule.get("Tests") or []:
            log = test.get("Log") if isinstance(test, dict) else None
            if isinstance(log, dict) and all(name in log for name in require or []):
                groups[bool(test.get("ExpectedResult"))].append(json.dumps(_clean(test["Log"]), separators=(",", ":")))
        for match, records in groups.items():
            if not records:
                continue
            name = f"panther-{_slug(rule_id)}-{'match' if match else 'no-match'}"
            set_dir = corpus / integration / name
            set_dir.mkdir(parents=True, exist_ok=True)
            (set_dir / "events.json").write_text("\n".join(records) + "\n", encoding="utf-8")
            meta = {
                "integration": integration,
                "description": (
                    f"Test events of the Panther rule {rule_id} ({rule.get('DisplayName', '')}) that the rule "
                    f"{'should' if match else 'should not'} match. Written by hand: real structure, invented values."
                ),
                "format": "lines",
                "files": ["events.json"],
                "labels": {"truth": "malicious" if match else "benign", "kind": "cloud-audit", "synthetic": True},
                "provenance": {
                    "source": SOURCE,
                    "url": f"https://github.com/panther-labs/panther-analysis/blob/{commit}/{os.path.relpath(path, checkout)}",
                    "commit": commit,
                    "license": LICENCE,
                    "retrieved": retrieved,
                    "log_types": [str(t) for t in rule.get("LogTypes") or []],
                    "notes": "Panther enrichment fields (p_*) removed.",
                },
            }
            (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
            written.append(f"{integration}/{name}")
        rules.append(rule_id)
    registry = load_registry(corpus)
    entry = registry.setdefault(SOURCE, {"license": LICENCE, "imports": []})
    entry["commit"] = commit
    entry["retrieved"] = retrieved
    entry["imports"] = [i for i in entry.get("imports", []) if i.get("prefix") != prefix]
    entry["imports"].append({"prefix": prefix, "integration": integration, "require": require or [], "rules": rules})
    _save_registry(corpus, registry)
    return written
