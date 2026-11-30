from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from duppel.corpus import load_corpus, validate_corpus
from duppel.importers.elastic import check_upstream, drift_markdown, import_packages, load_registry

APACHE = "                                 Apache License\n                           Version 2.0, January 2004\n"


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True, capture_output=True
    )


def _upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    pipeline = repo / "packages" / "acme_fw" / "data_stream" / "log" / "_dev" / "test" / "pipeline"
    pipeline.mkdir(parents=True)
    (pipeline / "test-basic.log").write_text('action="deny" src=203.0.113.9\naction="allow" src=192.0.2.4\n')
    (pipeline / "test-basic.log-expected.json").write_text('{"expected": []}')
    (pipeline / "test-events.json").write_text('{"events": [{"message": "a"}, {"event": {"original": "b"}}]}')
    (pipeline / "test-odd.json").write_text('{"events": [1, 2]}')
    (pipeline / "test-winlog.json").write_text('{"events": [{"winlog": {"event_id": 4625}}]}')
    (pipeline / "test-common-config.yml").write_text("fields: {}\n")
    (repo / "packages" / "acme_fw" / "manifest.yml").write_text('version: "1.0.0"\n')
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def test_import_writes_sets_registry_and_skips_empty(tmp_path: Path) -> None:
    upstream, corpus = _upstream(tmp_path), tmp_path / "corpus"
    report = import_packages(upstream, ["acme_fw"], corpus, {"acme_fw": "acme"})

    assert sorted(report.written) == ["acme/elastic-log-basic", "acme/elastic-log-events", "acme/elastic-log-winlog"]
    assert report.skipped == ["acme_fw/log/test-odd.json: no records in a known shape"]
    assert validate_corpus(corpus) == []
    assert list(load_corpus(corpus)["acme/elastic-log-events"].records()) == ["a", "b"]
    # pre-parsed documents with no original text are sent whole
    assert list(load_corpus(corpus)["acme/elastic-log-winlog"].records()) == ['{"winlog":{"event_id":4625}}']
    meta = yaml.safe_load((corpus / "acme" / "elastic-log-basic" / "sample.yaml").read_text())
    assert meta["provenance"]["license"] == "Elastic-2.0" and len(meta["provenance"]["sha256"]) == 64
    assert meta["reference"] == ["reference/test-basic.log-expected.json"]
    entry = load_registry(corpus)["elastic/integrations"]["packages"][0]
    assert (entry["integration"], entry["package_version"], entry["skipped"]) == ("acme", "1.0.0", ["log/test-odd.json"])


def test_no_drift_right_after_import(tmp_path: Path) -> None:
    upstream, corpus = _upstream(tmp_path), tmp_path / "corpus"
    import_packages(upstream, ["acme_fw"], corpus)
    drifts = check_upstream(upstream, corpus)
    assert [d.any for d in drifts] == [False]
    assert "No drift in 1 packages." in drift_markdown(drifts, "abc")


def test_drift_detects_changes_additions_removals_version_and_licence(tmp_path: Path) -> None:
    upstream, corpus = _upstream(tmp_path), tmp_path / "corpus"
    import_packages(upstream, ["acme_fw"], corpus)
    pipeline = upstream / "packages" / "acme_fw" / "data_stream" / "log" / "_dev" / "test" / "pipeline"
    (pipeline / "test-basic.log").write_text('action="deny" src=203.0.113.10\n')
    (pipeline / "test-new.log").write_text("new record\n")
    (pipeline / "test-events.json").unlink()
    (upstream / "packages" / "acme_fw" / "manifest.yml").write_text('version: "1.1.0"\n')
    (upstream / "packages" / "acme_fw" / "LICENSE.txt").write_text(APACHE)

    (drift,) = check_upstream(upstream, corpus)
    assert drift.changed == ["log/test-basic.log"]
    assert drift.added == ["log/test-new.log"]
    assert drift.removed == ["log/test-events.json"]
    assert drift.version_change == ("1.0.0", "1.1.0")
    assert drift.license_change == ("Elastic-2.0", "Apache-2.0")
    report = drift_markdown([drift], "abc")
    assert "A licence changed" in report and "+log/test-new.log" in report


def test_reimport_replaces_sets_removed_upstream(tmp_path: Path) -> None:
    upstream, corpus = _upstream(tmp_path), tmp_path / "corpus"
    import_packages(upstream, ["acme_fw"], corpus)
    pipeline = upstream / "packages" / "acme_fw" / "data_stream" / "log" / "_dev" / "test" / "pipeline"
    (pipeline / "test-events.json").unlink()
    _git(upstream, "commit", "-qam", "drop")
    import_packages(upstream, ["acme_fw"], corpus)
    assert sorted(load_corpus(corpus)) == ["acme_fw/elastic-log-basic", "acme_fw/elastic-log-winlog"]
    assert check_upstream(upstream, corpus)[0].any is False
