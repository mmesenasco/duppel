"""Coverage of a run: what the receiver made of each message, per corpus set and integration.

The receiver's ``collect`` hook may write ``results.jsonl`` in the run directory, one line per
message it can account for::

    {"n": 12, "outcome": "accepted"}
    {"n": 13, "outcome": "rejected", "detail": "unknown_format"}

``n`` is the manifest position. Outcomes:

- ``accepted``: the receiver understood the message and used it;
- ``ignored``: the receiver understood it and chose not to use it (out of scope, informational);
- ``rejected``: the receiver could not read it (parse error, refused, quarantined);
- ``missing``: the receiver has no trace of it.

Messages with no line count as ``unreported``. duppel attaches no meaning to the outcomes beyond
counting them: whether ``ignored`` is good is the receiver's business.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

OUTCOMES = ("accepted", "ignored", "rejected", "missing", "unreported")


class ScoreError(ValueError):
    pass


@dataclass
class Row:
    key: str
    counts: Counter[str] = field(default_factory=Counter)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def as_dict(self) -> dict[str, Any]:
        return {"key": self.key, "total": self.total, **{o: self.counts.get(o, 0) for o in OUTCOMES}}


@dataclass
class Score:
    total: Row
    by_integration: list[Row]
    by_set: list[Row]
    by_mutation: list[Row]
    details: dict[str, Counter[str]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": self.total.as_dict(),
            "by_integration": [r.as_dict() for r in self.by_integration],
            "by_set": [r.as_dict() for r in self.by_set],
            "by_mutation": [r.as_dict() for r in self.by_mutation],
            "rejected_details": {k: dict(v) for k, v in self.details.items()},
        }


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    out = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as exc:
            raise ScoreError(f"{path}:{number}: {exc}") from exc
    return out


def score_run(run_dir: Path, results: Path | None = None) -> Score:
    manifest = _read_jsonl(run_dir / "manifest.jsonl")
    results_path = results or run_dir / "results.jsonl"
    outcomes: dict[int, tuple[str, str]] = {}
    if results_path.is_file():
        for entry in _read_jsonl(results_path):
            outcome = entry.get("outcome")
            if outcome not in OUTCOMES[:-1]:
                raise ScoreError(f"{results_path}: message {entry.get('n')}: unknown outcome {outcome!r}")
            outcomes[int(entry["n"])] = (outcome, str(entry.get("detail") or ""))

    total = Row("all")
    integrations: dict[str, Row] = {}
    sets: dict[str, Row] = {}
    mutations: dict[str, Row] = {}
    details: dict[str, Counter[str]] = defaultdict(Counter)
    for msg in manifest:
        if msg.get("error"):
            continue  # never left duppel
        outcome, detail = outcomes.get(int(msg["n"]), ("unreported", ""))
        origin = str(msg.get("origin", ""))
        set_ref = origin.removeprefix("sample:") if origin.startswith("sample:") else origin
        integration = set_ref.split("/", 1)[0] if origin.startswith("sample:") else origin
        mutation = (msg.get("labels") or {}).get("mutation")
        total.counts[outcome] += 1
        integrations.setdefault(integration, Row(integration)).counts[outcome] += 1
        sets.setdefault(set_ref, Row(set_ref)).counts[outcome] += 1
        if mutation:
            mutations.setdefault(mutation, Row(mutation)).counts[outcome] += 1
        if outcome == "rejected" and detail:
            details[integration][detail] += 1
    order = sorted
    return Score(
        total=total,
        by_integration=[integrations[k] for k in order(integrations)],
        by_set=[sets[k] for k in order(sets)],
        by_mutation=[mutations[k] for k in order(mutations)],
        details=dict(details),
    )


def _pct(row: Row, outcome: str) -> str:
    return f"{100 * row.counts.get(outcome, 0) / row.total:.0f}%" if row.total else "-"


def score_markdown(score: Score, *, sets: bool = False) -> str:
    def table(title: str, rows: list[Row]) -> list[str]:
        out = [
            f"### {title}",
            "",
            "| | total | " + " | ".join(OUTCOMES) + " | accepted % |",
            "|---|---:|" + "---:|" * (len(OUTCOMES) + 1),
        ]
        for r in rows:
            cells = " | ".join(str(r.counts.get(o, 0)) for o in OUTCOMES)
            out.append(f"| {r.key} | {r.total} | {cells} | {_pct(r, 'accepted')} |")
        return [*out, ""]

    lines = ["## Coverage", ""]
    lines += table("Total", [score.total])
    lines += table("By integration", score.by_integration)
    if score.by_mutation:
        lines += table("By mutation", score.by_mutation)
    if sets:
        lines += table("By set", score.by_set)
    if score.details:
        lines += ["### Rejections", ""]
        for integration, counter in sorted(score.details.items()):
            top = ", ".join(f"`{d}` {n}" for d, n in counter.most_common(5))
            lines.append(f"- **{integration}**: {top}")
        lines.append("")
    return "\n".join(lines)
