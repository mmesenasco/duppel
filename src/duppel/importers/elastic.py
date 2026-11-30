"""Import pipeline test samples from the Elastic integrations repository.

Each Elastic package keeps vendor-format samples under
``packages/<package>/data_stream/<stream>/_dev/test/pipeline/`` together with the documents Elastic's
pipelines produce from them (``*-expected.json``). duppel copies the samples as sets and the expected
documents as ``reference/``: a third party's reading of the same records, useful to cross-check a
parser, not a specification.

The repository is fetched with a sparse, blob-less clone into ``.upstream/`` unless a checkout path is
given. Licence: per package ``LICENSE.txt`` when present, otherwise the repository default
(Elastic License 2.0).
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import yaml

REPO = "https://github.com/elastic/integrations"
DEFAULT_LICENSE = "Elastic-2.0"


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def ensure_checkout(dest: Path, packages: list[str]) -> Path:
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        _git("clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO, str(dest))
    patterns = []
    for pkg in packages:
        patterns += [
            f"/packages/{pkg}/data_stream/*/_dev/test/pipeline/*",
            f"/packages/{pkg}/LICENSE.txt",
            f"/packages/{pkg}/manifest.yml",
        ]
    _git("sparse-checkout", "set", "--no-cone", *patterns, cwd=dest)
    return dest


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


def _set_name(stream: str, file: Path) -> str:
    stem = file.name
    for suffix in (".log", ".json", ".txt"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
    stem = stem.removeprefix("test-")
    return f"elastic-{stream}-{stem}".replace("_", "-")


def import_packages(checkout: Path, packages: list[str], corpus: Path, integration_names: dict[str, str]) -> list[str]:
    """Copy the samples of each package into ``corpus``. Returns the set references written."""
    commit = _git("rev-parse", "HEAD", cwd=checkout)
    today = datetime.now(UTC).date().isoformat()
    written: list[str] = []
    for pkg in packages:
        pkg_dir = checkout / "packages" / pkg
        if not pkg_dir.is_dir():
            raise FileNotFoundError(f"package {pkg} not found in {checkout}")
        manifest = yaml.safe_load((pkg_dir / "manifest.yml").read_text()) if (pkg_dir / "manifest.yml").is_file() else {}
        integration = integration_names.get(pkg, pkg)
        licence = _license(pkg_dir)
        for test_dir in sorted(pkg_dir.glob("data_stream/*/_dev/test/pipeline")):
            stream = test_dir.parts[-4]
            for sample in sorted(test_dir.iterdir()):
                name = sample.name
                if not sample.is_file() or name.endswith("-expected.json") or name.endswith((".yml", ".yaml")):
                    continue
                if not name.endswith((".log", ".json", ".txt")):
                    continue
                set_dir = corpus / integration / _set_name(stream, sample)
                if set_dir.exists():
                    shutil.rmtree(set_dir)
                (set_dir / "reference").mkdir(parents=True)
                shutil.copy2(sample, set_dir / name)
                refs = []
                expected = sample.with_name(name + "-expected.json")
                if expected.is_file():
                    shutil.copy2(expected, set_dir / "reference" / expected.name)
                    refs.append(f"reference/{expected.name}")
                else:
                    (set_dir / "reference").rmdir()
                is_json = name.endswith(".json")
                meta = {
                    "integration": integration,
                    "description": f"Elastic pipeline test samples, package {pkg}, data stream {stream}, file {name}.",
                    "format": "json" if is_json else "lines",
                    "files": [name],
                    "provenance": {
                        "source": "elastic/integrations",
                        "url": f"{REPO}/tree/{commit}/packages/{pkg}/data_stream/{stream}/_dev/test/pipeline/{name}",
                        "package": pkg,
                        "package_version": str(manifest.get("version", "")),
                        "commit": commit,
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
                written.append(f"{integration}/{set_dir.name}")
    return written
