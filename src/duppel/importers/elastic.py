"""Import pipeline test samples from the Elastic integrations repository, and check them for drift.

Each Elastic package keeps vendor-format samples under
``packages/<package>/data_stream/<stream>/_dev/test/pipeline/`` together with the documents Elastic's
pipelines produce from them (``*-expected.json``). duppel copies the samples as sets and the expected
documents as ``reference/``: a third party's reading of the same records, useful to cross-check a
parser, not a specification.

Imported packages are listed in the registry ``corpus/imports.yaml`` (package, integration name,
package version, licence, commit, date). ``duppel import elastic --registered`` refreshes all of them;
``check_upstream`` compares the corpus with the current upstream without touching it.

The repository is fetched with a sparse, blob-less clone into ``.upstream/`` unless a checkout path is
given. Licence: per package ``LICENSE.txt`` when present, otherwise the repository default
(Elastic License 2.0).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from ..corpus import CorpusError, load_corpus

REPO = "https://github.com/elastic/integrations"
DEFAULT_LICENSE = "Elastic-2.0"
SOURCE = "elastic/integrations"
REGISTRY = "imports.yaml"
MAX_FILE_BYTES = 2_000_000
SAMPLE_SUFFIXES = (".log", ".json", ".txt")


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def ensure_checkout(dest: Path, packages: list[str], update: bool = False) -> Path:
    """Sparse checkout of the packages' test samples. ``update`` moves it to the latest upstream commit."""
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        _git("clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO, str(dest))
    elif update:
        _git("fetch", "--depth", "1", "origin", "HEAD", cwd=dest)
        _git("reset", "--hard", "FETCH_HEAD", cwd=dest)
    patterns = []
    for pkg in packages:
        patterns += [
            f"/packages/{pkg}/data_stream/*/_dev/test/pipeline/*",
            f"/packages/{pkg}/LICENSE.txt",
            f"/packages/{pkg}/manifest.yml",
        ]
    _git("sparse-checkout", "set", "--no-cone", *patterns, cwd=dest)
    return dest


def checkout_commit(checkout: Path) -> str:
    return _git("rev-parse", "HEAD", cwd=checkout)


def _license(pkg_dir: Path) -> str:
    lic = pkg_dir / "LICENSE.txt"
    if lic.is_file():
        head = lic.read_text(encoding="utf-8", errors="replace")[:400]
        if "Apache License" in head:
            return "Apache-2.0"
        if "Elastic License" in head:
            return "Elastic-2.0"
        return "see LICENSE.txt in the source package"
    return DEFAULT_LICENSE


def _version(pkg_dir: Path) -> str:
    manifest = pkg_dir / "manifest.yml"
    if not manifest.is_file():
        return ""
    return str((yaml.safe_load(manifest.read_text()) or {}).get("version", ""))


def _set_name(stream: str, file: Path) -> str:
    stem = file.name
    for suffix in SAMPLE_SUFFIXES:
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
    stem = stem.removeprefix("test-")
    return f"elastic-{stream}-{stem}".replace("_", "-")


def _samples(pkg_dir: Path) -> list[tuple[str, Path]]:
    """(data stream, sample file) pairs of a package, in a stable order."""
    out = []
    for test_dir in sorted(pkg_dir.glob("data_stream/*/_dev/test/pipeline")):
        stream = test_dir.parts[-4]
        for sample in sorted(test_dir.iterdir()):
            name = sample.name
            if not sample.is_file() or name.endswith("-expected.json") or not name.endswith(SAMPLE_SUFFIXES):
                continue
            out.append((stream, sample))
    return out


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_registry(corpus: Path) -> dict[str, Any]:
    path = corpus / REGISTRY
    return (yaml.safe_load(path.read_text()) or {}) if path.is_file() else {}


def _save_registry(corpus: Path, registry: dict[str, Any]) -> None:
    (corpus / REGISTRY).write_text(
        "# Packages imported into the corpus, per source. Written by `duppel import`; read by\n"
        "# `duppel import elastic --registered` and `duppel corpus check-upstream`.\n"
        + yaml.safe_dump(registry, sort_keys=False, allow_unicode=True)
    )


def registered_packages(corpus: Path) -> list[str]:
    return [e["package"] for e in load_registry(corpus).get(SOURCE, {}).get("packages", [])]


@dataclass
class ImportReport:
    written: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _has_records(corpus: Path, ref: str) -> bool:
    try:
        return any(True for _ in load_corpus(corpus)[ref].records())
    except (CorpusError, KeyError, ValueError):
        return False


def _has_documents(sample: Path) -> bool:
    """True when a JSON test file holds a non-empty list of objects."""
    try:
        doc = json.loads(sample.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    items = doc.get("events", []) if isinstance(doc, dict) else doc
    return isinstance(items, list) and bool(items) and all(isinstance(i, dict) for i in items)


def import_packages(
    checkout: Path,
    packages: list[str],
    corpus: Path,
    integration_names: dict[str, str] | None = None,
    *,
    with_reference: bool = True,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> ImportReport:
    """Copy the samples of each package into ``corpus`` and record the package in the registry.

    A package's previous sets are replaced, so sets removed upstream disappear here too.
    Files over ``max_file_bytes`` and files that yield no records are skipped and reported.
    """
    integration_names = integration_names or {}
    commit = checkout_commit(checkout)
    today = datetime.now(UTC).date().isoformat()
    registry = load_registry(corpus)
    entries = {e["package"]: e for e in registry.get(SOURCE, {}).get("packages", [])}
    report = ImportReport()

    for pkg in packages:
        pkg_dir = checkout / "packages" / pkg
        if not pkg_dir.is_dir():
            raise FileNotFoundError(f"package {pkg} not found in {checkout}")
        integration = integration_names.get(pkg) or entries.get(pkg, {}).get("integration") or pkg
        licence = _license(pkg_dir)
        version = _version(pkg_dir)
        no_records: list[str] = []

        for old in (corpus / integration).glob("elastic-*/sample.yaml"):
            if (yaml.safe_load(old.read_text()) or {}).get("provenance", {}).get("package") == pkg:
                shutil.rmtree(old.parent)

        for stream, sample in _samples(pkg_dir):
            name = sample.name
            if sample.stat().st_size > max_file_bytes:
                report.skipped.append(f"{pkg}/{stream}/{name}: larger than {max_file_bytes} bytes")
                continue
            set_dir = corpus / integration / _set_name(stream, sample)
            set_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sample, set_dir / name)
            refs = []
            expected = sample.with_name(name + "-expected.json")
            if with_reference and expected.is_file():
                (set_dir / "reference").mkdir(exist_ok=True)
                shutil.copy2(expected, set_dir / "reference" / expected.name)
                refs.append(f"reference/{expected.name}")
            is_json = name.endswith(".json")
            meta: dict[str, Any] = {
                "integration": integration,
                "description": f"Elastic pipeline test samples, package {pkg}, data stream {stream}, file {name}.",
                "format": "json" if is_json else "lines",
                "files": [name],
                "provenance": {
                    "source": SOURCE,
                    "url": f"{REPO}/tree/{commit}/packages/{pkg}/data_stream/{stream}/_dev/test/pipeline/{name}",
                    "package": pkg,
                    "package_version": version,
                    "data_stream": stream,
                    "commit": commit,
                    "sha256": _sha(sample),
                    "license": licence,
                    "retrieved": today,
                    "notes": "Test samples written or collected by Elastic; may be synthetic or from old firmware.",
                },
            }
            if is_json:
                # the original text first; then the shapes Elastic test files use for pre-parsed input
                meta["message_field"] = ["event.original", "message", "json", "o365audit"]
            if refs:
                meta["reference"] = refs
            (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))

            ref = f"{integration}/{set_dir.name}"
            if is_json and not _has_records(corpus, ref) and _has_documents(sample):
                # pre-parsed documents with no original text (Windows event forwarding, Sysmon):
                # the whole document is the record, as an agent would ship it
                del meta["message_field"]
                meta["provenance"]["notes"] += " Pre-parsed documents with no original text: each is sent as compact JSON."
                (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
            if not _has_records(corpus, ref):
                shutil.rmtree(set_dir)
                report.skipped.append(f"{pkg}/{stream}/{name}: no records in a known shape")
                no_records.append(f"{stream}/{name}")
                continue
            report.written.append(ref)

        integration_dir = corpus / integration
        if integration_dir.is_dir() and not any(integration_dir.iterdir()):
            integration_dir.rmdir()
        entries[pkg] = {
            "package": pkg,
            "integration": integration,
            "package_version": version,
            "license": licence,
            "commit": commit,
            "retrieved": today,
        }
        if no_records:
            # known to yield nothing; the drift check does not report them as new
            entries[pkg]["skipped"] = sorted(no_records)

    registry[SOURCE] = {"repository": REPO, "packages": [entries[k] for k in sorted(entries)]}
    _save_registry(corpus, registry)
    return report


@dataclass
class Drift:
    package: str
    version_change: tuple[str, str] | None = None
    license_change: tuple[str, str] | None = None
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    missing_package: bool = False

    @property
    def any(self) -> bool:
        return bool(
            self.version_change or self.license_change or self.added or self.removed or self.changed or self.missing_package
        )


def _local_files(corpus: Path) -> dict[str, dict[str, str]]:
    """package -> {data_stream/file: sha256} for the sets imported from this source."""
    local: dict[str, dict[str, str]] = {}
    for meta_path in corpus.glob("*/elastic-*/sample.yaml"):
        meta = yaml.safe_load(meta_path.read_text()) or {}
        prov = meta.get("provenance", {})
        files = meta.get("files", [])
        if prov.get("source") != SOURCE or not files:
            continue
        key = f"{prov.get('data_stream') or prov.get('url', '').split('/data_stream/')[-1].split('/')[0]}/{files[0]}"
        local.setdefault(prov.get("package", "?"), {})[key] = prov.get("sha256") or _sha(meta_path.parent / files[0])
    return local


def check_upstream(checkout: Path, corpus: Path, max_file_bytes: int = MAX_FILE_BYTES) -> list[Drift]:
    """Compare the corpus with an up-to-date checkout. Nothing is modified.

    Files the importer skips on purpose (too large, or with no records) are not reported as added
    unless they changed shape; a file over the size limit is never reported.
    """
    local = _local_files(corpus)
    drifts: list[Drift] = []
    for entry in load_registry(corpus).get(SOURCE, {}).get("packages", []):
        pkg = entry["package"]
        drift = Drift(package=pkg)
        pkg_dir = checkout / "packages" / pkg
        if not pkg_dir.is_dir():
            drift.missing_package = True
            drifts.append(drift)
            continue
        version, licence = _version(pkg_dir), _license(pkg_dir)
        if version != str(entry.get("package_version")):
            drift.version_change = (str(entry.get("package_version")), version)
        if licence != entry.get("license"):
            drift.license_change = (str(entry.get("license")), licence)
        upstream = {
            f"{stream}/{sample.name}": _sha(sample)
            for stream, sample in _samples(pkg_dir)
            if sample.stat().st_size <= max_file_bytes
        }
        mine = local.get(pkg, {})
        skipped = set(entry.get("skipped") or [])
        drift.added = sorted(k for k in set(upstream) - set(mine) if k not in skipped)
        drift.removed = sorted(set(mine) - set(upstream))
        drift.changed = sorted(k for k in set(upstream) & set(mine) if upstream[k] != mine[k])
        drifts.append(drift)
    return drifts


def drift_markdown(drifts: list[Drift], commit: str) -> str:
    changed = [d for d in drifts if d.any]
    lines = [f"Upstream: [{SOURCE}]({REPO}/tree/{commit}) at `{commit[:12]}`.", ""]
    if not changed:
        lines.append(f"No drift in {len(drifts)} packages.")
        return "\n".join(lines)
    lines += ["| Package | Version | Licence | Added | Changed | Removed |", "|---|---|---|---|---|---|"]
    for d in changed:
        if d.missing_package:
            lines.append(f"| {d.package} | **removed upstream** | | | | |")
            continue
        version = f"{d.version_change[0]} → {d.version_change[1]}" if d.version_change else ""
        licence = f"**{d.license_change[0]} → {d.license_change[1]}**" if d.license_change else ""
        lines.append(f"| {d.package} | {version} | {licence} | {len(d.added)} | {len(d.changed)} | {len(d.removed)} |")
    if any(d.license_change for d in changed):
        lines += ["", "**A licence changed: check the new terms before merging.**"]
    if any(d.missing_package for d in changed):
        lines += ["", "**A package disappeared upstream: its sets stay until someone decides to remove them.**"]
    details = [
        f"- `{d.package}`: " + ", ".join([f"+{f}" for f in d.added] + [f"~{f}" for f in d.changed] + [f"-{f}" for f in d.removed])
        for d in changed
        if d.added or d.changed or d.removed
    ]
    if details:
        lines += ["", "<details><summary>Files</summary>", "", *details, "", "</details>"]
    return "\n".join(lines)
