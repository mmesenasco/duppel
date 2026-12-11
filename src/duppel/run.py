"""Run a scenario against a target and write the ground-truth manifest.

Run directory (``runs/<UTC timestamp>-<scenario>/``):

- ``manifest.jsonl``: one line per message actually sent (see docs/contract.md);
- ``run.json``: scenario, target endpoints, start and end, counts, silence markers, hook exit codes.

Hooks are shell commands from the target file. They receive the run through environment variables:
``DUPPEL_RUN_DIR``, ``DUPPEL_MANIFEST``, ``DUPPEL_SCENARIO``, ``DUPPEL_TARGET``, ``DUPPEL_STARTED_AT``.
``provision`` runs before sending (create sources, tokens, reset state); ``collect`` runs after
(query the receiver and compare it with the manifest). A non-zero exit of ``collect`` fails the run.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import __version__
from .corpus import SampleSet
from .emitters import Sender, open_sender
from .framing import wrap
from .scenario import Scenario, render_timeline
from .target import Target


class RunError(RuntimeError):
    pass


@dataclass
class RunResult:
    run_dir: Path
    sent: int
    failed: int
    collect_exit: int | None


def _hook(name: str, command: str, env: dict[str, str]) -> int:
    proc = subprocess.run(command, shell=True, env={**os.environ, **env}, check=False)  # noqa: S602
    return proc.returncode


def run(
    scenario: Scenario,
    target: Target,
    corpus: dict[str, SampleSet],
    runs_dir: Path,
    *,
    speed: float = 1.0,
    dry_run: bool = False,
    retime: bool = False,
) -> RunResult:
    """Send the scenario. ``speed`` > 1 compresses time; 0 sends everything at once.

    ``retime`` moves the timestamps inside every sample and file record to its send time.
    """
    missing = scenario.endpoints() - set(target.endpoints)
    if missing:
        raise RunError(f"the target has no endpoint named {', '.join(sorted(missing))}")

    started = datetime.now(UTC)
    run_dir = runs_dir / f"{started:%Y%m%dT%H%M%SZ}-{scenario.name}"
    run_dir.mkdir(parents=True, exist_ok=False)
    manifest_path = run_dir / "manifest.jsonl"
    env = {
        "DUPPEL_RUN_DIR": str(run_dir),
        "DUPPEL_MANIFEST": str(manifest_path),
        "DUPPEL_SCENARIO": scenario.name,
        "DUPPEL_TARGET": str(target.path or ""),
        "DUPPEL_STARTED_AT": started.isoformat(),
    }
    summary: dict[str, object] = {
        "duppel": __version__,
        "scenario": scenario.name,
        "started_at": started.isoformat(),
        "endpoints": {
            n: {"kind": e.kind, "host": e.host, "port": e.port, "url": e.url}
            for n, e in target.endpoints.items()
            if n in scenario.endpoints()
        },
        "dry_run": dry_run,
        "speed": speed,
        "retime": retime or scenario.retime,
    }

    if "provision" in target.hooks and not dry_run:
        code = _hook("provision", target.hooks["provision"], env)
        summary["provision_exit"] = code
        if code != 0:
            (run_dir / "run.json").write_text(json.dumps(summary, indent=2))
            raise RunError(f"provision hook failed with exit code {code}")

    messages, markers = render_timeline(scenario, corpus, started, speed=speed, retime_all=retime)
    senders: dict[str, Sender] = {}
    sent = failed = 0
    t0 = time.monotonic()
    with manifest_path.open("w", encoding="utf-8") as manifest:
        for number, msg in enumerate(messages, 1):
            ep = target.endpoints[msg.endpoint]
            if speed > 0:
                due = t0 + msg.offset / speed
                delay = due - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
            now = datetime.now(UTC)
            wire = (
                wrap(msg.payload, ep.header, pri=ep.pri, hostname=ep.hostname, app=ep.app, when=now)
                if ep.kind != "http"
                else msg.payload
            )
            error = None
            if not dry_run:
                try:
                    if msg.endpoint not in senders:
                        senders[msg.endpoint] = open_sender(ep)
                    senders[msg.endpoint].send(wire)
                    sent += 1
                except OSError as exc:
                    failed += 1
                    error = f"{type(exc).__name__}: {exc}"
            record = {
                "n": number,
                "sent_at": now.isoformat(timespec="microseconds"),
                "planned_offset_s": round(msg.offset, 3),
                "endpoint": msg.endpoint,
                "transport": ep.kind,
                "step": msg.step,
                "origin": msg.origin,
                "labels": msg.labels,
                "sha256": hashlib.sha256(wire.encode("utf-8")).hexdigest(),
                "payload": wire,
            }
            if msg.shift_s is not None:
                record["retime_shift_s"] = round(msg.shift_s, 6)
            if error:
                record["error"] = error
            manifest.write(json.dumps(record, ensure_ascii=False) + "\n")
        # a silence that outlasts the last message keeps the run open until it ends
        quiet_until = max((m.end for m in markers), default=0.0)
        if speed > 0 and not dry_run:
            delay = t0 + quiet_until / speed - time.monotonic()
            if delay > 0:
                time.sleep(delay)
    for sender in senders.values():
        sender.close()

    scale = speed if speed > 0 else float("inf")
    summary["markers"] = [
        {
            "kind": m.kind,
            "endpoint": m.endpoint,
            "step": m.step,
            "planned_start_offset_s": m.start,
            "planned_end_offset_s": m.end,
            "start": (started + timedelta(seconds=m.start / scale)).isoformat(),
            "end": (started + timedelta(seconds=m.end / scale)).isoformat(),
            "labels": m.labels,
        }
        for m in markers
    ]

    summary.update(
        {
            "finished_at": datetime.now(UTC).isoformat(),
            "messages": len(messages),
            "sent": sent,
            "failed": failed,
        }
    )
    collect_exit = None
    if "collect" in target.hooks and not dry_run:
        collect_exit = _hook("collect", target.hooks["collect"], env)
        summary["collect_exit"] = collect_exit
    (run_dir / "run.json").write_text(json.dumps(summary, indent=2))
    return RunResult(run_dir=run_dir, sent=sent, failed=failed, collect_exit=collect_exit)
