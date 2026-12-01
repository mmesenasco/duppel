"""Vendor releases against the corpus: which product versions the corpus covers, which exist.

``corpus/vendors.yaml`` lists, per product:

- ``integrations`` (and optionally ``sets``, a regex on set names) whose records the product writes;
- ``versions``: rules that read a set's product version from its name (``set``) or from a field of its
  reference documents (``reference``), each with a ``pattern`` and a ``version`` template;
- ``releases``: where release cycles are published, one of ``endoflife`` (an endoflife.date
  product), ``github`` (a repository whose release tags, read with ``git ls-remote``, match a ``tag``
  regex giving major and minor; pre-release tags simply do not match) or ``manual`` (a note: no
  machine-readable source);
- ``acknowledged``: the newest cycle someone has reviewed against the corpus.

``duppel corpus versions --write`` stamps ``product`` and ``product_version`` into each matching
``sample.yaml``; importers do the same after every import. ``duppel vendors check`` compares, per
product, the newest covered version with the newest release cycle, and exits 1 when a cycle newer
than both the corpus and ``acknowledged`` has appeared.
"""

from __future__ import annotations

import json
import re
import subprocess
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .corpus import SampleSet, load_corpus

VENDORS = "vendors.yaml"
USER_AGENT = "duppel"


class VendorError(ValueError):
    pass


@dataclass
class Cycle:
    cycle: str
    released: str = ""


@dataclass
class Product:
    key: str
    name: str
    integrations: list[str]
    releases: dict[str, Any]
    sets: str | None = None
    versions: list[dict[str, str]] = field(default_factory=list)
    acknowledged: str | None = None
    schema: str | None = None

    def matches(self, sample_set: SampleSet) -> bool:
        if sample_set.integration not in self.integrations:
            return False
        return self.sets is None or re.search(self.sets, sample_set.ref.split("/", 1)[1]) is not None


def version_key(version: str) -> tuple[int, ...]:
    """Numeric sort key: '7.4' -> (7, 4), 'R81' -> (81,), '2025' -> (2025,)."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


def load_vendors(corpus: Path) -> dict[str, Product]:
    path = corpus / VENDORS
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {}
    for key, entry in (data.get("products") or {}).items():
        releases = entry.get("releases") or {}
        if len([k for k in ("endoflife", "github", "manual") if k in releases]) != 1:
            raise VendorError(f"{VENDORS}: {key}: releases needs exactly one of endoflife, github, manual")
        if "github" in releases and "tag" not in releases:
            raise VendorError(f"{VENDORS}: {key}: a github source needs a tag regex")
        out[key] = Product(
            key=key,
            name=entry.get("name", key),
            integrations=list(entry.get("integrations") or []),
            releases=releases,
            sets=entry.get("sets"),
            versions=list(entry.get("versions") or []),
            acknowledged=None if entry.get("acknowledged") is None else str(entry["acknowledged"]),
            schema=entry.get("schema"),
        )
    return out


def _reference_values(sample_set: SampleSet, dotted: str) -> list[str]:
    values = []
    for name in sample_set.reference:
        try:
            doc = json.loads((sample_set.path / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for item in doc.get("expected") or [] if isinstance(doc, dict) else []:
            value: Any = item
            for part in dotted.split("."):
                value = value.get(part) if isinstance(value, dict) else None
            if value is not None:
                values.append(str(value))
    return values


def derive_version(product: Product, sample_set: SampleSet) -> str | None:
    """The product version a set represents, from the first rule that matches."""
    for rule in product.versions:
        candidates = [sample_set.ref.split("/", 1)[1]] if "set" in rule else _reference_values(sample_set, rule["reference"])
        pattern = rule.get("set") or rule["pattern"]
        found = [m.expand(rule["version"]) for c in candidates if (m := re.search(pattern, c))]
        if found:
            return max(found, key=version_key)
    return None


def apply_versions(corpus: Path, products: dict[str, Product] | None = None) -> list[str]:
    """Write ``product`` and ``product_version`` into matching sample.yaml files; return changed refs."""
    products = load_vendors(corpus) if products is None else products
    changed = []
    for ref, sample_set in load_corpus(corpus).items():
        product = next((p for p in products.values() if p.matches(sample_set)), None)
        if product is None:
            continue
        version = derive_version(product, sample_set)
        if sample_set.product == product.key and sample_set.product_version == version:
            continue
        meta_path = sample_set.path / "sample.yaml"
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
        meta["product"] = product.key
        if version is None:
            meta.pop("product_version", None)
        else:
            meta["product_version"] = version
        meta_path.write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
        changed.append(ref)
    return changed


# --- release sources -------------------------------------------------------------------------


Fetch = Callable[[str], Any]


def http_json(url: str) -> Any:
    """JSON from an https URL; ``git+<repo URL>`` returns the repository's tag names instead."""
    if url.startswith("git+"):
        out = subprocess.run(
            ["git", "ls-remote", "--tags", "--refs", url[4:]], capture_output=True, text=True, timeout=120, check=True
        ).stdout
        return [line.split("refs/tags/", 1)[1] for line in out.splitlines() if "refs/tags/" in line]
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (https URLs built from vendors.yaml)
        return json.load(resp)


def release_cycles(product: Product, fetch: Fetch = http_json) -> list[Cycle] | None:
    """Release cycles, newest first; None for a manual source."""
    src = product.releases
    if "endoflife" in src:
        rows = fetch(f"https://endoflife.date/api/{src['endoflife']}.json")
        pattern = re.compile(src.get("cycles", r"^\d"))
        cycles = [Cycle(str(r["cycle"]), str(r.get("releaseDate", ""))) for r in rows if pattern.search(str(r["cycle"]))]
    elif "github" in src:
        tags = fetch(f"git+https://github.com/{src['github']}.git")
        found = {".".join(g for g in m.groups() if g is not None) for t in tags if (m := re.search(src["tag"], t))}
        cycles = [Cycle(c) for c in found]
    else:
        return None
    return sorted(cycles, key=lambda c: version_key(c.cycle), reverse=True)


# --- check ------------------------------------------------------------------------------------


@dataclass
class Status:
    product: Product
    covered: list[str]
    undeclared_sets: int
    cycles: list[Cycle] | None
    error: str | None = None

    @property
    def newest_covered(self) -> str | None:
        return max(self.covered, key=version_key) if self.covered else None

    @property
    def latest(self) -> Cycle | None:
        return self.cycles[0] if self.cycles else None

    @property
    def behind(self) -> list[Cycle]:
        """Cycles newer than anything the corpus covers (all of them when nothing is declared)."""
        if not self.cycles:
            return []
        floor = self.newest_covered
        return [c for c in self.cycles if floor is None or version_key(c.cycle) > version_key(floor)][:5]

    @property
    def new_release(self) -> bool:
        """A cycle newer than both the corpus and what was acknowledged."""
        if not self.latest:
            return False
        marks = [v for v in (self.newest_covered, self.product.acknowledged) if v]
        return not marks or version_key(self.latest.cycle) > max(version_key(v) for v in marks)

    @property
    def state(self) -> str:
        if self.error:
            return "unreachable"
        if self.cycles is None:
            return "manual"
        if self.new_release:
            return "new release"
        return "behind" if self.behind else "current"


def check(corpus: Path, fetch: Fetch = http_json, products: dict[str, Product] | None = None) -> list[Status]:
    products = load_vendors(corpus) if products is None else products
    sets = load_corpus(corpus)
    out = []
    for product in products.values():
        mine = [s for s in sets.values() if product.matches(s)]
        covered = sorted({s.product_version for s in mine if s.product_version}, key=version_key)
        undeclared = sum(1 for s in mine if not s.product_version)
        try:
            cycles = release_cycles(product, fetch)
            out.append(Status(product, covered, undeclared, cycles))
        except Exception as exc:  # noqa: BLE001 (any network or format failure is reported, not fatal)
            out.append(Status(product, covered, undeclared, None, error=f"{type(exc).__name__}: {exc}"[:200]))
    return out


def check_markdown(statuses: list[Status]) -> str:
    lines = [
        "## Vendor releases",
        "",
        "| Product | State | Corpus covers | Sets without version | Newest release | Newer than the corpus | Acknowledged |",
        "|---|---|---|---:|---|---|---|",
    ]
    for s in statuses:
        released = f" ({s.latest.released})" if s.latest and s.latest.released else ""
        latest = (
            f"{s.latest.cycle}{released}"
            if s.latest
            else ("see " + s.product.releases.get("manual", "") if s.cycles is None and not s.error else "-")
        )
        state = f"**{s.state}**" if s.state in ("new release", "unreachable") else s.state
        lines.append(
            f"| {s.product.name} | {state} | {', '.join(s.covered) or 'undeclared'} | {s.undeclared_sets} | {latest} | "
            f"{', '.join(c.cycle for c in s.behind) or '-'} | {s.product.acknowledged or '-'} |"
        )
    errors = [s for s in statuses if s.error]
    if errors:
        lines += ["", "Unreachable sources (no conclusion drawn):", *[f"- {s.product.name}: {s.error}" for s in errors]]
    lines += [
        "",
        "A **new release** is a cycle newer than both the corpus and `acknowledged` in `corpus/vendors.yaml`. "
        "Review its format changes, add samples if they changed, then set `acknowledged` to that cycle.",
    ]
    return "\n".join(lines)
