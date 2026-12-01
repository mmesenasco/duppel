from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from duppel.cli import main
from duppel.corpus import load_corpus
from duppel.vendors import VendorError, apply_versions, check, check_markdown, load_vendors, release_cycles, version_key

VENDORS = r"""
products:
  fwos:
    name: FWOS
    integrations: [acme_fw]
    versions:
      - {set: 'fw-(\d+)-(\d+)', version: '\1.\2'}
      - {reference: observer.version, pattern: '^(\d+)\.', version: '\1.0'}
    releases: {endoflife: fwos, cycles: '^\d'}
    acknowledged: null
  ids:
    name: IDS
    integrations: [acme_ids]
    releases: {github: acme/ids, tag: '^v(\d+)\.(\d+)\.\d+$'}
  mail:
    name: Mail
    integrations: [acme_mail]
    releases: {manual: 'vendor release notes'}
"""


def _set(corpus: Path, ref: str, reference: list[dict[str, Any]] | None = None) -> None:
    path = corpus / ref
    path.mkdir(parents=True)
    (path / "r.log").write_text("record\n")
    meta: dict[str, Any] = {
        "files": ["r.log"],
        "provenance": {"source": "test", "license": "CC0-1.0", "retrieved": "2026-12-01"},
    }
    if reference is not None:
        (path / "ref.json").write_text(json.dumps({"expected": reference}))
        meta["reference"] = ["ref.json"]
    (path / "sample.yaml").write_text(yaml.safe_dump(meta))


@pytest.fixture
def corpus(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    _set(root, "acme_fw/fw-7-2")
    _set(root, "acme_fw/fw-7-4-extra")
    _set(root, "acme_fw/plain", reference=[{"observer": {"version": "6.4.2"}}, {"observer": {}}])
    _set(root, "acme_fw/unknown")
    _set(root, "acme_ids/eve")
    _set(root, "acme_mail/mx")
    (root / "vendors.yaml").write_text(VENDORS)
    return root


def fake_fetch(url: str) -> Any:
    if url == "https://endoflife.date/api/fwos.json":
        return [{"cycle": "8.0", "releaseDate": "2026-04-21"}, {"cycle": "7.6", "releaseDate": "2024-07-25"}, {"cycle": "7.4"}]
    if url == "git+https://github.com/acme/ids.git":
        return ["v8.0.1", "v8.0.0", "v7.0.9", "v8.1.0-rc1", "suricata-6.0.0"]
    raise AssertionError(url)


def test_version_key() -> None:
    assert version_key("7.10") > version_key("7.9") and version_key("R81") > version_key("R80")


def test_apply_versions_from_set_names_and_references(corpus: Path) -> None:
    changed = apply_versions(corpus)
    assert len(changed) == 6
    sets = load_corpus(corpus)
    assert {r: (s.product, s.product_version) for r, s in sets.items()} == {
        "acme_fw/fw-7-2": ("fwos", "7.2"),
        "acme_fw/fw-7-4-extra": ("fwos", "7.4"),
        "acme_fw/plain": ("fwos", "6.0"),
        "acme_fw/unknown": ("fwos", None),
        "acme_ids/eve": ("ids", None),
        "acme_mail/mx": ("mail", None),
    }
    assert apply_versions(corpus) == []  # idempotent


def test_release_cycles(corpus: Path) -> None:
    products = load_vendors(corpus)
    fw = release_cycles(products["fwos"], fake_fetch)
    ids = release_cycles(products["ids"], fake_fetch)
    assert fw is not None and [c.cycle for c in fw] == ["8.0", "7.6", "7.4"]
    assert ids is not None and [c.cycle for c in ids] == ["8.0", "7.0"]  # rc and foreign tags ignored
    assert release_cycles(products["mail"], fake_fetch) is None


def test_check_states_and_acknowledgement(corpus: Path) -> None:
    apply_versions(corpus)
    statuses = {s.product.key: s for s in check(corpus, fake_fetch)}
    fw = statuses["fwos"]
    assert fw.covered == ["6.0", "7.2", "7.4"] and fw.undeclared_sets == 1
    assert [c.cycle for c in fw.behind] == ["8.0", "7.6"] and fw.state == "new release"
    assert statuses["ids"].state == "new release"  # nothing declared: any release is news
    assert statuses["mail"].state == "manual"
    report = check_markdown(list(statuses.values()))
    assert "| FWOS | **new release** | 6.0, 7.2, 7.4 | 1 | 8.0 (2026-04-21) | 8.0, 7.6 | - |" in report

    text = (corpus / "vendors.yaml").read_text().replace("acknowledged: null", "acknowledged: '8.0'")
    (corpus / "vendors.yaml").write_text(text)
    fw = next(s for s in check(corpus, fake_fetch) if s.product.key == "fwos")
    assert fw.state == "behind" and not fw.new_release


def test_unreachable_source_is_reported_not_fatal(corpus: Path) -> None:
    def broken(url: str) -> Any:
        raise OSError("network down")

    statuses = check(corpus, broken)
    assert {s.product.key: s.state for s in statuses} == {"fwos": "unreachable", "ids": "unreachable", "mail": "manual"}
    assert not any(s.new_release for s in statuses)
    assert "FWOS: OSError: network down" in check_markdown(statuses)


def test_bad_registry(tmp_path: Path) -> None:
    (tmp_path / "vendors.yaml").write_text("products:\n  x: {integrations: [a], releases: {github: a/b}}\n")
    with pytest.raises(VendorError, match="tag regex"):
        load_vendors(tmp_path)


def test_cli_versions(corpus: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["corpus", "versions", "--write", "--corpus", str(corpus)]) == 0
    assert "updated acme_fw/fw-7-2" in capsys.readouterr().out
    assert main(["corpus", "versions", "--corpus", str(corpus)]) == 0
    assert "acme_fw/fw-7-2\tfwos\t7.2" in capsys.readouterr().out
