"""What the corpus holds, per integration: sets, records, size, sources, licences, age."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .corpus import SampleSet


@dataclass
class IntegrationStats:
    integration: str
    sets: int = 0
    records: int = 0
    bytes: int = 0
    sources: Counter[str] = field(default_factory=Counter)
    licences: Counter[str] = field(default_factory=Counter)
    oldest_retrieved: str = ""
    newest_retrieved: str = ""
    package_versions: set[str] = field(default_factory=set)
    product_versions: set[str] = field(default_factory=set)
    labelled_sets: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "integration": self.integration,
            "sets": self.sets,
            "records": self.records,
            "bytes": self.bytes,
            "sources": dict(self.sources),
            "licences": dict(self.licences),
            "oldest_retrieved": self.oldest_retrieved,
            "newest_retrieved": self.newest_retrieved,
            "package_versions": sorted(self.package_versions),
            "product_versions": sorted(self.product_versions),
            "labelled_sets": self.labelled_sets,
        }


def corpus_stats(corpus: dict[str, SampleSet]) -> list[IntegrationStats]:
    out: dict[str, IntegrationStats] = {}
    for s in corpus.values():
        st = out.setdefault(s.integration, IntegrationStats(s.integration))
        st.sets += 1
        st.records += sum(1 for _ in s.records())
        st.bytes += sum((s.path / f).stat().st_size for f in s.files)
        st.sources[str(s.provenance.get("source"))] += 1
        st.licences[str(s.provenance.get("license"))] += 1
        retrieved = str(s.provenance.get("retrieved", ""))
        st.oldest_retrieved = min(filter(None, [st.oldest_retrieved, retrieved]), default="")
        st.newest_retrieved = max(st.newest_retrieved, retrieved)
        if s.provenance.get("package_version"):
            st.package_versions.add(str(s.provenance["package_version"]))
        if s.product_version:
            st.product_versions.add(str(s.product_version))
        if s.labels:
            st.labelled_sets += 1
    return [out[k] for k in sorted(out)]


def stats_markdown(stats: list[IntegrationStats]) -> str:
    lines = [
        "| Integration | Sets | Records | KiB | Sources | Licences | Retrieved | Product versions | Labelled sets |",
        "|---|---:|---:|---:|---|---|---|---|---:|",
    ]
    for s in stats:
        retrieved = (
            s.newest_retrieved if s.oldest_retrieved == s.newest_retrieved else f"{s.oldest_retrieved}…{s.newest_retrieved}"
        )
        versions = ", ".join(sorted(s.product_versions)) or "-"
        lines.append(
            f"| {s.integration} | {s.sets} | {s.records} | {s.bytes // 1024} | {', '.join(sorted(s.sources))} | "
            f"{', '.join(sorted(s.licences))} | {retrieved} | {versions} | {s.labelled_sets} |"
        )
    total_sets = sum(s.sets for s in stats)
    total_records = sum(s.records for s in stats)
    lines.append(
        f"| **{len(stats)} integrations** | {total_sets} | {total_records} | {sum(s.bytes for s in stats) // 1024} | | | | | |"
    )
    return "\n".join(lines)
