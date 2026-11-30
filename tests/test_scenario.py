from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from duppel.corpus import load_corpus
from duppel.scenario import ScenarioError, load_scenario, parse_duration, render

START = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "s.yaml"
    path.write_text(text)
    return path


def test_durations() -> None:
    assert parse_duration("1.5m") == 90
    assert parse_duration(250) == 250
    with pytest.raises(ScenarioError):
        parse_duration("soon")


def test_template_repeat_and_placeholders(tmp_path: Path, mini_corpus: Path) -> None:
    sc = load_scenario(
        _write(
            tmp_path,
            """
name: t
vars: {who: 198.51.100.7}
steps:
  - {at: 10s, to: a, repeat: 3, every: 5s, template: "{{date}} {{time}} n={{seq}} src={{who}}", labels: {truth: malicious}}
""",
        )
    )
    msgs = render(sc, load_corpus(mini_corpus), START)
    assert [m.payload for m in msgs] == [
        "2026-01-02 03:04:15 n=1 src=198.51.100.7",
        "2026-01-02 03:04:20 n=2 src=198.51.100.7",
        "2026-01-02 03:04:25 n=3 src=198.51.100.7",
    ]
    assert all(m.labels == {"truth": "malicious"} for m in msgs)


def test_samples_are_sent_verbatim_and_merged_in_time(tmp_path: Path, mini_corpus: Path) -> None:
    sc = load_scenario(
        _write(
            tmp_path,
            """
name: t
steps:
  - {at: 0s, to: fw, sample: acme_fw/basic, select: {contains: action}, every: 10s, labels: {truth: benign}}
  - {at: 5s, to: idp, sample: acme_idp/events, select: {limit: 1}}
""",
        )
    )
    msgs = render(sc, load_corpus(mini_corpus), START)
    assert [(m.offset, m.endpoint) for m in msgs] == [(0, "fw"), (5, "idp"), (10, "fw")]
    assert msgs[0].labels == {"vendor_set": "basic", "truth": "benign"}
    assert msgs[0].origin == "sample:acme_fw/basic"


def test_unknown_placeholder_and_empty_selection_fail(tmp_path: Path, mini_corpus: Path) -> None:
    corpus = load_corpus(mini_corpus)
    sc = load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: a, template: '{{nope}}'}\n"))
    with pytest.raises(ScenarioError, match="nope"):
        render(sc, corpus, START)
    sc = load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: a, sample: acme_fw/basic, select: {contains: zzz}}\n"))
    with pytest.raises(ScenarioError, match="empty"):
        render(sc, corpus, START)


def test_step_needs_exactly_one_source(tmp_path: Path) -> None:
    with pytest.raises(ScenarioError):
        load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: a, template: x, sample: y}\n"))


def test_shipped_scenarios_render(root: Path) -> None:
    corpus = load_corpus(root / "corpus")
    for path in sorted((root / "scenarios").glob("*.yaml")):
        assert render(load_scenario(path), corpus, START), path.name
