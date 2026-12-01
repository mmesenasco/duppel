from __future__ import annotations

from pathlib import Path

from duppel.corpus import load_corpus
from duppel.stats import corpus_stats, stats_markdown


def test_stats_per_integration(mini_corpus: Path) -> None:
    stats = corpus_stats(load_corpus(mini_corpus))
    assert [(s.integration, s.sets, s.records, s.labelled_sets) for s in stats] == [("acme_fw", 1, 3, 1), ("acme_idp", 1, 2, 0)]
    assert dict(stats[0].licences) == {"CC0-1.0": 1}
    assert "**2 integrations** | 2 | 5 |" in stats_markdown(stats)
