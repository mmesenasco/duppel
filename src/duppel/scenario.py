"""Scenarios: a timeline of records sent to named endpoints, with their ground-truth labels.

Example::

    name: vpn-bruteforce
    description: Thirty failed VPN logins from one address, then a successful one.
    seed: 7
    vars: {attacker: 198.51.100.66, user: alice}
    steps:
      - at: 0s
        to: firewall
        template: 'date={{date}} time={{time}} ... remip={{attacker}} action="ssl-login-fail" ...'
        repeat: 30
        every: 2s
        labels: {truth: malicious, technique: T1110.001}
      - at: 70s
        to: firewall
        sample: fortinet_fortigate/elastic-fortinet-7-4
        select: {contains: 'subtype="ips"', limit: 3}
        labels: {truth: malicious}

A step sends exactly one of: ``template`` (inline, with placeholders), ``sample`` (a corpus set,
or several with a glob such as ``fortinet_fortigate/*``) or ``file`` (a file produced at run time, for
example Suricata EVE output from a pcap). A ``silence`` step sends nothing: it marks a stretch of the
timeline where an endpoint stays quiet, and the run lasts at least until its end.

``publish: <feed>`` (or ``withdraw: <feed>``) puts ``item``, ``items`` or the JSON records of
``sample`` on a pull feed that duppel serves at a ``feed`` endpoint (see :mod:`duppel.feeds`);
``channel`` names the RSS channel. Placeholders work inside item values.

``mutate`` (a list of names from :mod:`duppel.mutate`) replaces each selected record with one
malformed variant per mutation, labelled ``mutation: <name>``; ``mutate_size`` and ``mutate_depth``
tune ``oversize`` and ``nesting``.

``retime: true`` (on the scenario or a step) moves the timestamps inside sample and file records to
the time each record is sent, keeping their format (see :mod:`duppel.retime`). ``pace: original``
spaces a step's records as their own timestamps were spaced, from the step's ``at``; ``max_gap``
shortens longer pauses. Together they replay a capture as if it were happening now.

Placeholders: scenario and step ``vars``, plus ``{{date}}`` (YYYY-MM-DD), ``{{time}}`` (HH:MM:SS),
``{{iso}}``, ``{{epoch}}``, ``{{epoch_ns}}``, ``{{seq}}`` (1-based within the step) and
``{{port}}`` (a random high port). Times are the planned send time of the message, in UTC, at the
run's speed.

Scenarios state what is sent and what it is. They never state how a receiver should react:
expectations belong to whoever tests a receiver.
"""

from __future__ import annotations

import fnmatch
import json
import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .corpus import SampleSet
from .feeds import FEEDS, FeedError, complete, dump
from .mutate import DEFAULT_DEPTH, DEFAULT_SIZE, MUTATIONS, mutate
from .retime import NS, anchor_ns, retime

_DURATION = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?\s*$")
_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, None: 1}
_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


class ScenarioError(ValueError):
    pass


def parse_duration(value: Any) -> float:
    if isinstance(value, int | float):
        return float(value)
    match = _DURATION.match(str(value))
    if not match:
        raise ScenarioError(f"bad duration {value!r}")
    return float(match.group(1)) * _UNITS[match.group(2)]


@dataclass
class Message:
    offset: float
    endpoint: str
    payload: str
    step: int
    labels: dict[str, Any] = field(default_factory=dict)
    origin: str = ""
    shift_s: float | None = None  # how far ``retime`` moved the record's timestamps
    feed: dict[str, str] | None = None  # feed steps: {"feed", "action", "channel"}


@dataclass
class Marker:
    """A stretch of the timeline with no messages from an endpoint."""

    kind: str
    endpoint: str
    start: float
    end: float
    step: int
    labels: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scenario:
    name: str
    description: str
    steps: list[dict[str, Any]]
    vars: dict[str, Any] = field(default_factory=dict)
    seed: int = 0
    retime: bool = False
    path: Path | None = None

    def endpoints(self) -> set[str]:
        return {step["to"] for step in self.steps}


def load_scenario(path: Path) -> Scenario:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    steps = raw.get("steps") or []
    if not raw.get("name") or not steps:
        raise ScenarioError(f"{path}: name and steps are required")
    for i, step in enumerate(steps):
        actions = [k for k in ("publish", "withdraw") if k in step]
        if actions:
            kinds = [k for k in ("item", "items", "sample") if k in step]
            others = ("template", "file", "silence", "mutate", "retime", "pace")
            if len(actions) != 1 or len(kinds) != 1 or any(k in step for k in others):
                raise ScenarioError(f"{path}: step {i}: publish or withdraw needs exactly one of item, items, sample")
            if step[actions[0]] not in FEEDS:
                raise ScenarioError(f"{path}: step {i}: unknown feed {step[actions[0]]!r}; known: {', '.join(FEEDS)}")
        else:
            kinds = [k for k in ("template", "sample", "file", "silence") if k in step]
            if len(kinds) != 1 or "item" in step or "items" in step:
                raise ScenarioError(f"{path}: step {i} needs exactly one of template, sample, file, silence")
        if not step.get("to"):
            raise ScenarioError(f"{path}: step {i} has no endpoint (to)")
        unknown = [m for m in step.get("mutate") or [] if m not in MUTATIONS]
        if unknown:
            raise ScenarioError(f"{path}: step {i} has unknown mutations {', '.join(unknown)}")
        if "pace" in step:
            if step["pace"] != "original":
                raise ScenarioError(f"{path}: step {i}: pace can only be 'original'")
            if "template" in step or "silence" in step or "every" in step or int(step.get("repeat", 1)) != 1:
                raise ScenarioError(f"{path}: step {i}: pace: original needs a sample or file step without every or repeat")
    return Scenario(
        name=raw["name"],
        description=raw.get("description", ""),
        steps=steps,
        vars=raw.get("vars") or {},
        seed=int(raw.get("seed", 0)),
        retime=bool(raw.get("retime", False)),
        path=path,
    )


def render_template(text: str, values: dict[str, Any]) -> str:
    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in values:
            raise ScenarioError(f"unknown placeholder {{{{{key}}}}}")
        return str(values[key])

    return _PLACEHOLDER.sub(repl, text)


def _select(records: list[str], select: dict[str, Any] | None) -> list[str]:
    if not select:
        return records
    out = records
    if "contains" in select:
        needles = select["contains"] if isinstance(select["contains"], list) else [select["contains"]]
        out = [r for r in out if all(n in r for n in needles)]
    if "lines" in select:
        wanted = set(select["lines"])
        out = [r for i, r in enumerate(out, 1) if i in wanted]
    if "limit" in select:
        out = out[: int(select["limit"])]
    return out


def _sample_records(
    index: int, ref: str, step: dict[str, Any], corpus: dict[str, SampleSet]
) -> list[tuple[str, str, dict[str, Any]]]:
    refs = sorted(r for r in corpus if fnmatch.fnmatchcase(r, ref)) if any(c in ref for c in "*?[") else [ref]
    if not refs or refs[0] not in corpus:
        raise ScenarioError(f"step {index}: unknown sample set {ref}")
    out: list[tuple[str, str, dict[str, Any]]] = []
    for r in refs:
        sample_set = corpus[r]
        out += [(rec, f"sample:{r}", sample_set.labels) for rec in _select(list(sample_set.records()), step.get("select"))]
    if not out:
        raise ScenarioError(f"step {index}: the selection of {ref} is empty")
    return out


def _sources(
    index: int, step: dict[str, Any], corpus: dict[str, SampleSet], base_dir: Path
) -> list[tuple[str, str, dict[str, Any]]]:
    """(record, origin, labels of the origin) for each record the step sends once."""
    if "template" in step:
        return [(str(step["template"]), "template", {})]
    if "item" in step or "items" in step:
        items = step["items"] if "items" in step else [step["item"]]
        if not isinstance(items, list) or not all(isinstance(it, dict) for it in items):
            raise ScenarioError(f"step {index}: item must be a mapping, items a list of mappings")
        return [(json.dumps(it), "item", {}) for it in items]
    if "sample" in step:
        return _sample_records(index, str(step["sample"]), step, corpus)
    file = (base_dir / step["file"]).resolve()
    if not file.is_file():
        raise ScenarioError(f"step {index}: file {file} does not exist")
    lines = [ln.rstrip("\r\n") for ln in file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [(ln, f"file:{step['file']}", {}) for ln in _select(lines, step.get("select"))]


def _original_pace(
    sources: list[tuple[str, str, dict[str, Any]]], at: float, year: int, max_gap: float | None
) -> list[tuple[float, tuple[str, str, dict[str, Any]]]]:
    """Offsets that space the records as their own timestamps were, in time order."""
    stamps: list[int | None] = [anchor_ns(record, year) for record, _, _ in sources]
    known = [t for t in stamps if t is not None]
    if not known:
        return [(at, src) for src in sources]
    last = min(known)
    times = []
    for t in stamps:
        last = t if t is not None else last
        times.append(last)
    ordered = sorted(zip(times, sources, strict=True), key=lambda item: item[0])
    out, offset, previous = [], at, ordered[0][0]
    for t, src in ordered:
        gap = (t - previous) / NS
        offset += min(gap, max_gap) if max_gap is not None else gap
        previous = t
        out.append((offset, src))
    return out


def _feed_payload(index: int, step: dict[str, Any], text: str, when: datetime) -> tuple[str, dict[str, str]]:
    """The item as published (defaults filled) or as withdrawn, and the feed it goes to."""
    action = "publish" if "publish" in step else "withdraw"
    feed = {"feed": step[action], "action": action, "channel": str(step.get("channel", "default"))}
    try:
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ScenarioError(f"step {index}: a feed item must be a JSON object")
        return dump(complete(feed["feed"], obj, when, feed["channel"]) if action == "publish" else obj), feed
    except (ValueError, FeedError) as exc:
        raise ScenarioError(f"step {index}: {exc}") from exc


def render_timeline(
    scenario: Scenario,
    corpus: dict[str, SampleSet],
    start: datetime,
    base_dir: Path | None = None,
    *,
    speed: float = 1.0,
    retime_all: bool = False,
) -> tuple[list[Message], list[Marker]]:
    """Expand a scenario into the ordered messages to send and the silence markers.

    ``speed`` is the run's speed: a message planned at offset ``t`` is sent at ``start + t / speed``,
    and its placeholders and retimed timestamps read that time. ``retime_all`` retimes every step.
    """

    def send_time(offset: float) -> datetime:
        return start + timedelta(seconds=offset / speed) if speed > 0 else start

    rng = random.Random(scenario.seed)
    base_dir = base_dir or (scenario.path.parent if scenario.path else Path.cwd())
    messages: list[Message] = []
    markers: list[Marker] = []
    for index, step in enumerate(scenario.steps):
        at = parse_duration(step.get("at", 0))
        labels = dict(step.get("labels") or {})
        if "silence" in step:
            markers.append(Marker("silence", step["to"], at, at + parse_duration(step["silence"]), index, labels))
            continue
        every = parse_duration(step.get("every", 0))
        repeat = int(step.get("repeat", 1))
        values = {**scenario.vars, **(step.get("vars") or {})}
        sources = _sources(index, step, corpus, base_dir)
        mutations = list(step.get("mutate") or [])
        size = int(step.get("mutate_size", DEFAULT_SIZE))
        depth = int(step.get("mutate_depth", DEFAULT_DEPTH))
        do_retime = retime_all or bool(step.get("retime", scenario.retime))
        paced = step.get("pace") == "original"
        if paced:
            max_gap = parse_duration(step["max_gap"]) if "max_gap" in step else None
            planned = _original_pace(sources, at, send_time(at).year, max_gap)
        else:
            planned = [(at, src) for _ in range(repeat) for src in sources]

        seq = 0  # messages of the step so far; without pace, message n goes out at at + n * every
        for paced_offset, (payload, origin, origin_labels) in planned:
            when = send_time(paced_offset if paced else at + every * seq)
            builtins = {
                "date": when.strftime("%Y-%m-%d"),
                "time": when.strftime("%H:%M:%S"),
                "iso": when.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "epoch": int(when.timestamp()),
                "epoch_ns": int(when.timestamp() * 1_000_000_000),
                "seq": seq + 1,
                "port": rng.randint(1024, 65535),
            }
            text = payload
            if origin in ("template", "item") or step.get("substitute"):
                text = render_template(payload, {**builtins, **values})
            feed = _feed_payload(index, step, text, when) if "publish" in step or "withdraw" in step else None
            if feed:
                text, feed = feed
            shift_s = None
            if do_retime and origin not in ("template", "item") and not feed:
                text, shift_s = retime(text, when)
            variants = [(text, {})] if not mutations else []
            for name in mutations:
                variant = mutate(text, name, rng, size=size, depth=depth)
                if variant is not None:
                    variants.append((variant, {"mutation": name}))
            for variant, extra in variants:
                messages.append(
                    Message(
                        offset=paced_offset if paced else at + every * seq,
                        endpoint=step["to"],
                        payload=variant,
                        step=index,
                        labels={**origin_labels, **labels, **extra},
                        origin=origin,
                        shift_s=shift_s,
                        feed=feed,
                    )
                )
                seq += 1
    messages.sort(key=lambda m: (m.offset, m.step))
    return messages, markers


def render(
    scenario: Scenario,
    corpus: dict[str, SampleSet],
    start: datetime,
    base_dir: Path | None = None,
    *,
    speed: float = 1.0,
    retime_all: bool = False,
) -> list[Message]:
    """Expand a scenario into the ordered list of messages to send."""
    return render_timeline(scenario, corpus, start, base_dir, speed=speed, retime_all=retime_all)[0]
