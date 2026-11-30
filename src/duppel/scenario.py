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

A step sends exactly one of: ``template`` (inline, with placeholders), ``sample`` (a corpus set)
or ``file`` (a file produced at run time, for example Suricata EVE output from a pcap).

Placeholders: scenario and step ``vars``, plus ``{{date}}`` (YYYY-MM-DD), ``{{time}}`` (HH:MM:SS),
``{{iso}}``, ``{{epoch}}``, ``{{epoch_ns}}``, ``{{seq}}`` (1-based within the step) and
``{{port}}`` (a random high port). Times are the planned send time of the message, in UTC.

Scenarios state what is sent and what it is. They never state how a receiver should react:
expectations belong to whoever tests a receiver.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .corpus import SampleSet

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


@dataclass
class Scenario:
    name: str
    description: str
    steps: list[dict[str, Any]]
    vars: dict[str, Any] = field(default_factory=dict)
    seed: int = 0
    path: Path | None = None

    def endpoints(self) -> set[str]:
        return {step["to"] for step in self.steps}


def load_scenario(path: Path) -> Scenario:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    steps = raw.get("steps") or []
    if not raw.get("name") or not steps:
        raise ScenarioError(f"{path}: name and steps are required")
    for i, step in enumerate(steps):
        kinds = [k for k in ("template", "sample", "file") if k in step]
        if len(kinds) != 1:
            raise ScenarioError(f"{path}: step {i} needs exactly one of template, sample, file")
        if not step.get("to"):
            raise ScenarioError(f"{path}: step {i} has no endpoint (to)")
    return Scenario(
        name=raw["name"],
        description=raw.get("description", ""),
        steps=steps,
        vars=raw.get("vars") or {},
        seed=int(raw.get("seed", 0)),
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


def render(
    scenario: Scenario,
    corpus: dict[str, SampleSet],
    start: datetime,
    base_dir: Path | None = None,
) -> list[Message]:
    """Expand a scenario into the ordered list of messages to send."""
    rng = random.Random(scenario.seed)
    base_dir = base_dir or (scenario.path.parent if scenario.path else Path.cwd())
    messages: list[Message] = []
    for index, step in enumerate(scenario.steps):
        at = parse_duration(step.get("at", 0))
        every = parse_duration(step.get("every", 0))
        repeat = int(step.get("repeat", 1))
        labels = dict(step.get("labels") or {})
        values = {**scenario.vars, **(step.get("vars") or {})}

        if "template" in step:
            payloads = [str(step["template"])] * repeat
            origin = "template"
        elif "sample" in step:
            ref = step["sample"]
            if ref not in corpus:
                raise ScenarioError(f"step {index}: unknown sample set {ref}")
            sample_set = corpus[ref]
            records = _select(list(sample_set.records()), step.get("select"))
            if not records:
                raise ScenarioError(f"step {index}: the selection of {ref} is empty")
            payloads = records * repeat
            labels = {**sample_set.labels, **labels}
            origin = f"sample:{ref}"
        else:
            file = (base_dir / step["file"]).resolve()
            if not file.is_file():
                raise ScenarioError(f"step {index}: file {file} does not exist")
            lines = [ln.rstrip("\r\n") for ln in file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            payloads = _select(lines, step.get("select")) * repeat
            origin = f"file:{step['file']}"

        for seq, payload in enumerate(payloads, 1):
            offset = at + every * (seq - 1)
            when = start + timedelta(seconds=offset)
            builtins = {
                "date": when.strftime("%Y-%m-%d"),
                "time": when.strftime("%H:%M:%S"),
                "iso": when.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "epoch": int(when.timestamp()),
                "epoch_ns": int(when.timestamp() * 1_000_000_000),
                "seq": seq,
                "port": rng.randint(1024, 65535),
            }
            text = render_template(payload, {**builtins, **values}) if origin == "template" else payload
            if step.get("substitute") and origin != "template":
                text = render_template(text, {**builtins, **values})
            messages.append(Message(offset=offset, endpoint=step["to"], payload=text, step=index, labels=labels, origin=origin))
    messages.sort(key=lambda m: (m.offset, m.step))
    return messages
