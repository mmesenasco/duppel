from __future__ import annotations

import json
from pathlib import Path

import pytest

from duppel.cli import main
from duppel.score import ScoreError, score_markdown, score_run


def _run_dir(tmp_path: Path, results: list[dict[str, object]] | None) -> Path:
    run = tmp_path / "run"
    run.mkdir()
    manifest = [
        {"n": 1, "origin": "sample:acme_fw/basic", "labels": {}},
        {"n": 2, "origin": "sample:acme_fw/basic", "labels": {"mutation": "truncate"}},
        {"n": 3, "origin": "sample:acme_fw/other", "labels": {}},
        {"n": 4, "origin": "template", "labels": {}},
        {"n": 5, "origin": "template", "labels": {}, "error": "ConnectionRefusedError"},
    ]
    (run / "manifest.jsonl").write_text("".join(json.dumps(m) + "\n" for m in manifest))
    if results is not None:
        (run / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in results))
    return run


def test_counts_per_integration_set_and_mutation(tmp_path: Path) -> None:
    run = _run_dir(
        tmp_path,
        [
            {"n": 1, "outcome": "accepted"},
            {"n": 2, "outcome": "rejected", "detail": "parse_error"},
            {"n": 3, "outcome": "ignored"},
        ],
    )
    score = score_run(run)
    assert score.total.as_dict() == {
        "key": "all",
        "total": 4,
        "accepted": 1,
        "ignored": 1,
        "rejected": 1,
        "missing": 0,
        "unreported": 1,
    }
    assert [(r.key, r.total) for r in score.by_integration] == [("acme_fw", 3), ("template", 1)]
    assert [(r.key, r.total) for r in score.by_set] == [("acme_fw/basic", 2), ("acme_fw/other", 1), ("template", 1)]
    assert [(r.key, dict(r.counts)) for r in score.by_mutation] == [("truncate", {"rejected": 1})]
    report = score_markdown(score, sets=True)
    assert "| acme_fw | 3 | 1 | 1 | 1 | 0 | 0 | 33% |" in report and "`parse_error` 1" in report


def test_without_results_everything_is_unreported(tmp_path: Path) -> None:
    assert score_run(_run_dir(tmp_path, None)).total.counts == {"unreported": 4}


def test_bad_outcome(tmp_path: Path) -> None:
    with pytest.raises(ScoreError, match="unknown outcome"):
        score_run(_run_dir(tmp_path, [{"n": 1, "outcome": "great"}]))


def test_cli_fail_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run = _run_dir(tmp_path, [{"n": n, "outcome": "accepted"} for n in (1, 2, 3, 4)])
    assert main(["score", str(run), "--fail-on", "rejected,unreported"]) == 0
    assert main(["score", str(run), "--fail-on", "accepted"]) == 4
    assert '"accepted": 4' in (main(["score", str(run), "--json"]), capsys.readouterr().out)[1]
