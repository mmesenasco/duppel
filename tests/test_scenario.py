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


def test_silence_glob_and_mutations(tmp_path: Path, mini_corpus: Path) -> None:
    from duppel.scenario import render_timeline

    sc = load_scenario(
        _write(
            tmp_path,
            """
name: t
steps:
  - {to: fw, sample: "acme_*/*", every: 1s}
  - {at: 10s, to: fw, silence: 1m, labels: {condition: source-silent}}
  - {at: 2m, to: fw, sample: acme_fw/basic, select: {limit: 1}, mutate: [truncate, nesting], labels: {truth: benign}}
""",
        )
    )
    messages, markers = render_timeline(sc, load_corpus(mini_corpus), START)
    globbed = [m for m in messages if m.step == 0]
    assert {m.origin for m in globbed} == {"sample:acme_fw/basic", "sample:acme_idp/events"}
    assert [m.offset for m in globbed] == [0, 1, 2, 3, 4]
    assert globbed[0].labels == {"vendor_set": "basic"}
    assert [(k.kind, k.start, k.end, k.labels) for k in markers] == [("silence", 10, 70, {"condition": "source-silent"})]
    mutated = [m for m in messages if m.step == 2]
    # nesting does not apply to a key=value line: one variant only
    assert [m.labels for m in mutated] == [{"vendor_set": "basic", "truth": "benign", "mutation": "truncate"}]


def test_unknown_mutation_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ScenarioError, match="unknown mutations shuffle"):
        load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: fw, template: x, mutate: [shuffle]}\n"))


def _timed_corpus(tmp_path: Path) -> Path:
    d = tmp_path / "corpus" / "acme_fw" / "timed"
    d.mkdir(parents=True)
    (d / "fw.log").write_text(
        "date=2020-05-01 time=10:00:00 action=deny n=1\n"
        "date=2020-05-01 time=10:00:30 action=deny n=2\n"
        "no timestamp n=3\n"
        "date=2020-05-01 time=10:20:30 action=allow n=4\n"
    )
    (d / "sample.yaml").write_text(
        "description: test\nformat: lines\nfiles: [fw.log]\nprovenance: {source: test, license: CC0-1.0, retrieved: 2026-01-01}\n"
    )
    return tmp_path / "corpus"


def test_retime_moves_record_times_to_the_send_time(tmp_path: Path) -> None:
    corpus = load_corpus(_timed_corpus(tmp_path))
    sc = load_scenario(
        _write(tmp_path, "name: t\nretime: true\nsteps:\n  - {at: 10s, to: fw, sample: acme_fw/timed, every: 5s}\n")
    )
    msgs = render(sc, corpus, START)
    assert [m.payload for m in msgs] == [
        "date=2026-01-02 time=03:04:15 action=deny n=1",
        "date=2026-01-02 time=03:04:20 action=deny n=2",
        "no timestamp n=3",
        "date=2026-01-02 time=03:04:30 action=allow n=4",
    ]
    assert msgs[2].shift_s is None and msgs[0].shift_s is not None
    # speed 10: the message planned at 10s goes out one second after the start
    fast = render(sc, corpus, START, speed=10)
    assert fast[0].payload.startswith("date=2026-01-02 time=03:04:06")
    # off by default; a step can opt out of a scenario-wide retime
    plain = load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: fw, sample: acme_fw/timed}\n"))
    assert render(plain, corpus, START)[0].payload.startswith("date=2020-05-01")
    assert render(plain, corpus, START, retime_all=True)[0].payload.startswith("date=2026-01-02")


def test_original_pace_with_max_gap(tmp_path: Path) -> None:
    corpus = load_corpus(_timed_corpus(tmp_path))
    sc = load_scenario(
        _write(
            tmp_path,
            "name: t\nsteps:\n  - {at: 1m, to: fw, sample: acme_fw/timed, pace: original, max_gap: 2m, retime: true}\n",
        )
    )
    msgs = render(sc, corpus, START)
    assert [m.offset for m in msgs] == [60, 90, 90, 210]
    assert msgs[-1].payload == "date=2026-01-02 time=03:07:35 action=allow n=4"


def test_pace_needs_records_without_every(tmp_path: Path) -> None:
    with pytest.raises(ScenarioError):
        load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: fw, sample: a/b, pace: original, every: 1s}\n"))
    with pytest.raises(ScenarioError):
        load_scenario(_write(tmp_path, "name: t\nsteps:\n  - {to: fw, sample: a/b, pace: fast}\n"))
