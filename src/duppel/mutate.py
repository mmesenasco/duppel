"""Malformed variants of real records, for robustness tests of a receiver's parsers.

Each mutation turns one record into one variant, or into nothing when it does not apply (``nesting``
needs a JSON object). Mutations are deterministic for a given random generator.

| Name | What the variant is |
|---|---|
| ``truncate`` | the record cut at a random point, as a lost packet or a full buffer leaves it |
| ``oversize`` | the record grown past ``size`` bytes (a JSON object gains a padding field) |
| ``control`` | NUL, an ANSI escape and a CR/LF followed by a forged line inserted at random points |
| ``unicode`` | right-to-left override, zero-width joiner, a homoglyph and an emoji inserted |
| ``quotes`` | an unbalanced double quote and a stray ``=`` inserted, as key=value parsers dislike |
| ``nesting`` | a JSON object wrapped in ``depth`` levels of objects |
"""

from __future__ import annotations

import json
import random
from typing import Any

MUTATIONS = ("truncate", "oversize", "control", "unicode", "quotes", "nesting")
DEFAULT_SIZE = 65_536
DEFAULT_DEPTH = 200
FORGED_LINE = "duppel forged line: user=admin action=login status=success"


class MutationError(ValueError):
    pass


def _insert(text: str, piece: str, rng: random.Random) -> str:
    at = rng.randint(0, len(text))
    return text[:at] + piece + text[at:]


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def mutate(record: str, name: str, rng: random.Random, *, size: int = DEFAULT_SIZE, depth: int = DEFAULT_DEPTH) -> str | None:
    """Return the variant of ``record`` for mutation ``name``, or None when it does not apply."""
    if name == "truncate":
        if len(record) < 2:
            return None
        return record[: rng.randint(1, len(record) - 1)]
    if name == "oversize":
        missing = size + 1 - len(record.encode("utf-8"))
        if missing <= 0:
            return record
        obj = _json_object(record)
        if obj is not None:
            obj["duppel_padding"] = "A" * missing
            return json.dumps(obj, separators=(",", ":"))
        return record + " duppel_padding=" + "A" * missing
    if name == "control":
        out = _insert(record, "\x00", rng)
        out = _insert(out, "\x1b[31m", rng)
        return out + "\r\n" + FORGED_LINE
    if name == "unicode":
        out = _insert(record, "‮", rng)
        out = _insert(out, "‍", rng)
        out = _insert(out, "аdmin", rng)  # Cyrillic a: looks like "admin"
        return _insert(out, "\U0001f525", rng)
    if name == "quotes":
        return _insert(_insert(record, '"', rng), "==", rng)
    if name == "nesting":
        obj = _json_object(record)
        if obj is None:
            return None
        text = json.dumps(obj, separators=(",", ":"))
        return '{"duppel":' * depth + text + "}" * depth
    raise MutationError(f"unknown mutation {name!r}; known: {', '.join(MUTATIONS)}")
