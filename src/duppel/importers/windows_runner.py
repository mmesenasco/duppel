"""Import Windows events recorded on a GitHub Actions runner by scripts/windows_activity.ps1.

The script leaves ``os.json`` (product, build, runner image), ``timeline.jsonl`` (step, UTC start and
end, labels) and ``channels/<channel>.xml`` (one ``<Event>`` per line). Each event goes to the step
whose window holds its ``TimeCreated``; events outside every step are dropped. One set per step and
channel: ``windows_xml/runner-<year>-<step>-<channel>``, at most ``per_set`` events, evenly spaced.

A runner keeps running its own agent while a step runs, so a step's window holds background events
too: sets carry ``truth: unknown`` and the simulated technique as ``simulation``. ``redact`` replaces
strings (an account or organisation name the runner may log) with ``redacted`` before writing.
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SOURCE = "generated/windows-runner"
INTEGRATION = "windows_xml"
TIME = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]+)['\"]")


class WindowsRunnerError(RuntimeError):
    pass


def _parse(stamp: str) -> datetime:
    stamp = stamp.replace("Z", "+00:00")
    # .NET writes seven fractional digits; Python accepts at most six
    stamp = re.sub(r"(\.\d{6})\d+", r"\1", stamp)
    when = datetime.fromisoformat(stamp)
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _spread(items: list[str], limit: int) -> list[str]:
    if len(items) <= limit:
        return items
    step = len(items) / limit
    return [items[int(i * step)] for i in range(limit)]


def _year(os_facts: dict[str, Any]) -> str:
    found = re.search(r"20\d\d", str(os_facts.get("product", ""))) or re.search(r"20\d\d", str(os_facts.get("image", "")))
    if not found:
        raise WindowsRunnerError(f"cannot tell the Windows Server release from {os_facts}")
    return found.group(0)


def import_windows_runner(out: Path, corpus: Path, *, per_set: int = 200, redact: list[str] | None = None) -> list[str]:
    os_facts = json.loads((out / "os.json").read_text(encoding="utf-8-sig"))
    year = _year(os_facts)
    steps = []
    for line in (out / "timeline.jsonl").read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            e = json.loads(line)
            steps.append((e["step"], _parse(e["start"]), _parse(e["end"]), e.get("labels") or {}))
    if not steps:
        raise WindowsRunnerError("timeline.jsonl has no steps")
    sysmon = (out / "sysmon.version").read_text(encoding="utf-8-sig").strip() if (out / "sysmon.version").is_file() else ""
    secrets = [r for r in (redact or []) if r]

    groups: dict[tuple[str, str], list[str]] = {}
    for channel_file in sorted((out / "channels").glob("*.xml")):
        channel = channel_file.stem
        for line in channel_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            m = TIME.search(line)
            if not line.startswith("<Event") or not m:
                continue
            when = _parse(m.group(1))
            step = next((s for s in steps if s[1] <= when <= s[2]), None)
            if step:
                for secret in secrets:
                    line = re.sub(re.escape(secret), "redacted", line, flags=re.IGNORECASE)
                groups.setdefault((step[0], channel), []).append(line)

    for old in (corpus / INTEGRATION).glob("runner-*"):
        shutil.rmtree(old)
    retrieved = datetime.now(UTC).date().isoformat()
    labels_of = {s[0]: s[3] for s in steps}
    written = []
    for (step_name, channel), events in sorted(groups.items()):
        name = f"runner-{year}-{step_name}-{channel}"
        set_dir = corpus / INTEGRATION / name
        set_dir.mkdir(parents=True, exist_ok=True)
        (set_dir / "events.xml").write_text("\n".join(_spread(events, per_set)) + "\n", encoding="utf-8")
        labels = {"truth": "unknown", "kind": "endpoint", "channel": channel, **labels_of[step_name]}
        meta = {
            "integration": INTEGRATION,
            "description": (
                f"{os_facts.get('product', 'Windows Server')} (build {os_facts.get('build', '?')}) {channel} events "
                f"during the step {step_name} on a GitHub Actions runner."
            ),
            "format": "lines",
            "files": ["events.xml"],
            "labels": labels,
            "provenance": {
                "source": SOURCE,
                "generator": "scripts/windows_activity.ps1",
                "os": os_facts,
                "sysmon": sysmon,
                "license": "Apache-2.0",
                "retrieved": retrieved,
                "notes": f"At most {per_set} events, evenly spaced; the runner's own activity shares the window.",
            },
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
        written.append(f"{INTEGRATION}/{name}")
    registry = load_registry(corpus)
    registry[SOURCE] = {"os": os_facts, "sysmon": sysmon, "steps": [s[0] for s in steps], "generated": retrieved}
    _save_registry(corpus, registry)
    return written
