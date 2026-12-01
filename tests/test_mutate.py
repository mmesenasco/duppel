from __future__ import annotations

import json
import random

import pytest

from duppel.mutate import FORGED_LINE, MUTATIONS, MutationError, mutate

KV = 'date=2026-01-02 action="deny" srcip=203.0.113.9 msg="blocked"'
JS = '{"src_host": "192.0.2.4", "logtype": 4002}'


def test_each_mutation_changes_the_record_deterministically() -> None:
    for name in MUTATIONS:
        record = JS if name == "nesting" else KV
        first = mutate(record, name, random.Random(1))
        assert first is not None and first != record
        assert first == mutate(record, name, random.Random(1))


def test_truncate_is_a_strict_prefix() -> None:
    out = mutate(KV, "truncate", random.Random(3))
    assert out is not None and KV.startswith(out) and 0 < len(out) < len(KV)


def test_oversize_passes_the_limit_and_keeps_json_valid() -> None:
    kv = mutate(KV, "oversize", random.Random(0), size=1000)
    assert kv is not None and len(kv.encode()) > 1000 and kv.startswith(KV)
    js = mutate(JS, "oversize", random.Random(0), size=1000)
    assert js is not None and len(js.encode()) > 1000 and json.loads(js)["logtype"] == 4002


def test_control_forges_a_second_line() -> None:
    out = mutate(KV, "control", random.Random(0))
    assert out is not None and "\x00" in out and "\x1b[31m" in out and out.endswith("\r\n" + FORGED_LINE)


def test_nesting_applies_to_json_objects_only() -> None:
    assert mutate(KV, "nesting", random.Random(0)) is None
    out = mutate(JS, "nesting", random.Random(0), depth=5)
    assert out is not None and json.loads(out)["duppel"]["duppel"]["duppel"]["duppel"]["duppel"]["logtype"] == 4002


def test_unknown_mutation() -> None:
    with pytest.raises(MutationError):
        mutate(KV, "shuffle", random.Random(0))
