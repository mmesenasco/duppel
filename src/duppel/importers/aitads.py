"""Import labelled Wazuh alerts from the AIT Alert Data Set (AIT-ADS).

AIT-ADS (Austrian Institute of Technology, https://doi.org/10.5281/zenodo.8263181, CC BY 4.0) holds
the alerts Wazuh raised on eight testbeds of the AIT Log Data Set V2, each attacked by a multi-step
chain, and ``labels.csv`` with the time window of every attack phase. The Wazuh alerts include the
Suricata alerts Wazuh read from the testbeds' ``eve.json``.

For one scenario the importer writes, under ``corpus/wazuh/``:

- ``ait-ads-<scenario>-<phase>``: alerts raised inside an attack window, in time order, labelled
  ``truth: malicious`` with the phase and its ATT&CK technique; at most ``per_phase``, evenly spaced.
  The data set labels time windows, not alerts, so a rule only counts as attack evidence when it fires
  at least ``ENRICHMENT`` times more often per hour inside the windows than outside them: antivirus
  updates and cron jobs that happen to fall in a window stay out of the malicious sets. A phase that
  raised no such alert (offline password cracking, for one) gets no set: it is invisible to Wazuh;
- ``ait-ads-<scenario>-background``: alerts outside every window, at most ``per_rule`` per Wazuh rule
  and description,
  labelled ``truth: unknown`` (the data set labels attacks, not the absence of them).

Records are alerts as Wazuh writes them to ``alerts.json``, one JSON object per line.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import shutil
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .elastic import _save_registry, load_registry

SOURCE = "zenodo/ait-ads"
RECORD = "8263181"
API = f"https://zenodo.org/api/records/{RECORD}"
DOI = "10.5281/zenodo.8263181"
LICENCE = "CC-BY-4.0"
ATTRIBUTION = (
    "Landauer, M., Skopik, F., Wurzenberger, M. (2023). AIT Alert Data Set. AIT Austrian Institute of Technology. "
    f"https://doi.org/{DOI}"
)

# what each attack phase of AIT-LDSv2 is, in ATT&CK terms
PHASES: dict[str, tuple[str, str]] = {
    "network_scans": ("T1046", "discovery"),
    "service_scans": ("T1046", "discovery"),
    "dirb": ("T1595.003", "reconnaissance"),
    "wpscan": ("T1595.002", "reconnaissance"),
    "webshell": ("T1505.003", "persistence"),
    "cracking": ("T1110.002", "credential-access"),
    "reverse_shell": ("T1059.004", "execution"),
    "privilege_escalation": ("T1068", "privilege-escalation"),
    "service_stop": ("T1489", "impact"),
    "dnsteal": ("T1048", "exfiltration"),
}


ENRICHMENT = 10.0


class AitAdsError(RuntimeError):
    pass


@dataclass
class Window:
    phase: str
    start: float
    end: float


def _get_json(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 (fixed https URL)
        return json.load(resp)


def record_files() -> dict[str, dict[str, Any]]:
    """The files of the Zenodo record: name -> {size, checksum, url}."""
    meta = _get_json(API)
    return {f["key"]: {"size": f["size"], "checksum": f["checksum"], "url": f["links"]["self"]} for f in meta["files"]}


def fetch(dest: Path) -> tuple[Path, Path]:
    """Download ``ait_ads.zip`` and ``labels.csv`` into ``dest`` unless already there and intact."""
    dest.mkdir(parents=True, exist_ok=True)
    files = record_files()
    out = []
    for name in ("ait_ads.zip", "labels.csv"):
        path = dest / name
        algo, _, expected = files[name]["checksum"].partition(":")
        if not (path.is_file() and _digest(path, algo) == expected):
            with urllib.request.urlopen(files[name]["url"], timeout=600) as resp, path.open("wb") as fh:  # noqa: S310
                shutil.copyfileobj(resp, fh)
            if _digest(path, algo) != expected:
                raise AitAdsError(f"{name}: checksum mismatch after download")
        out.append(path)
    return out[0], out[1]


def _digest(path: Path, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def windows(labels_csv: Path, scenario: str) -> list[Window]:
    rows = csv.DictReader(io.StringIO(labels_csv.read_text(encoding="utf-8")))
    out = [Window(r["attack"], float(r["start"]), float(r["end"])) for r in rows if r["scenario"] == scenario]
    if not out:
        raise AitAdsError(f"labels.csv has no scenario {scenario!r}")
    return sorted(out, key=lambda w: w.start)


def _epoch(alert: dict[str, Any]) -> float | None:
    stamp = alert.get("@timestamp") or alert.get("timestamp")
    if not isinstance(stamp, str):
        return None
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _spread(items: list[str], limit: int) -> list[str]:
    """At most ``limit`` items, evenly spaced, first and order kept."""
    if len(items) <= limit:
        return items
    step = len(items) / limit
    return [items[int(i * step)] for i in range(limit)]


def import_scenario(
    archive: Path,
    labels_csv: Path,
    corpus: Path,
    scenario: str,
    *,
    per_phase: int = 300,
    per_rule: int = 3,
) -> list[str]:
    """Write the sets of one scenario; return their references."""
    wins = windows(labels_csv, scenario)
    phased: dict[str, list[tuple[str, str]]] = {w.phase: [] for w in wins}
    background: list[str] = []
    per_rule_seen: dict[str, int] = {}
    inside: dict[str, int] = {}
    outside: dict[str, int] = {}
    first = last = None
    with zipfile.ZipFile(archive) as zf, zf.open(f"{scenario}_wazuh.json") as raw:
        for line in io.TextIOWrapper(raw, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            alert = json.loads(line)
            when = _epoch(alert)
            if when is None:
                continue
            first = when if first is None else min(first, when)
            last = when if last is None else max(last, when)
            phase = next((w.phase for w in wins if w.start <= when < w.end), None)
            # Wazuh files every Suricata signature under one rule id: the description tells them apart
            rule_meta = alert.get("rule") or {}
            rule = f"{rule_meta.get('id', '?')}|{rule_meta.get('description', '')}"
            if phase:
                phased[phase].append((rule, line))
                inside[rule] = inside.get(rule, 0) + 1
                continue
            outside[rule] = outside.get(rule, 0) + 1
            if per_rule_seen.get(rule, 0) < per_rule:
                per_rule_seen[rule] = per_rule_seen.get(rule, 0) + 1
                background.append(line)

    span = max((last or 0) - (first or 0), 1.0)
    window_time = max(sum(min(w.end, last or w.end) - max(w.start, first or w.start) for w in wins), 1.0)
    quiet_time = max(span - window_time, 1.0)
    attack_rules = {rule for rule, n in inside.items() if n / window_time >= ENRICHMENT * outside.get(rule, 0) / quiet_time}

    integration = corpus / "wazuh"
    for old in integration.glob(f"ait-ads-{scenario}-*"):
        shutil.rmtree(old)
    provenance = {
        "source": SOURCE,
        "url": f"https://doi.org/{DOI}",
        "record": RECORD,
        "file": f"ait_ads.zip!{scenario}_wazuh.json",
        "sha256": _digest(archive),
        "license": LICENCE,
        "attribution": ATTRIBUTION,
        "retrieved": datetime.now(UTC).date().isoformat(),
        "notes": "Wazuh 4.x alerts from the AIT-LDSv2 testbeds (private testbed addresses); attack windows from labels.csv.",
    }
    written = []
    for name, lines, labels, description in [
        *[
            (
                f"ait-ads-{scenario}-{phase.replace('_', '-')}",
                _spread([line for rule, line in lines if rule in attack_rules], per_phase),
                {"truth": "malicious", "kind": "detection", "phase": phase, **_attack(phase)},
                f"Wazuh alerts raised during the {phase.replace('_', ' ')} phase of AIT-ADS scenario {scenario}.",
            )
            for phase, lines in phased.items()
        ],
        (
            f"ait-ads-{scenario}-background",
            background,
            {"truth": "unknown", "kind": "detection"},
            f"Wazuh alerts outside every attack window of AIT-ADS scenario {scenario}, at most {per_rule} per rule.",
        ),
    ]:
        if not lines:
            continue
        set_dir = integration / name
        set_dir.mkdir(parents=True, exist_ok=True)
        (set_dir / "alerts.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        meta = {
            "integration": "wazuh",
            "description": description,
            "format": "lines",
            "files": ["alerts.jsonl"],
            "labels": labels,
            "provenance": provenance,
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, allow_unicode=True))
        written.append(f"wazuh/{name}")
    _register(corpus, scenario, {**provenance, "_md5": _digest(archive, "md5")}, per_phase, per_rule)
    return written


def _attack(phase: str) -> dict[str, str]:
    if phase not in PHASES:
        return {}
    technique, tactic = PHASES[phase]
    return {"technique": technique, "tactic": tactic}


def _register(corpus: Path, scenario: str, provenance: dict[str, Any], per_phase: int, per_rule: int) -> None:
    registry = load_registry(corpus)
    entry = registry.setdefault(SOURCE, {"record": RECORD, "doi": DOI, "license": LICENCE, "scenarios": []})
    entry["sha256"] = provenance["sha256"]
    entry["md5"] = provenance.pop("_md5")
    entry["retrieved"] = provenance["retrieved"]
    entry["scenarios"] = [s for s in entry.get("scenarios", []) if s["scenario"] != scenario]
    entry["scenarios"].append({"scenario": scenario, "per_phase": per_phase, "per_rule": per_rule})
    entry["scenarios"].sort(key=lambda s: s["scenario"])
    _save_registry(corpus, registry)


def check_record(corpus: Path, files: dict[str, dict[str, Any]] | None = None) -> str | None:
    """None when the registered archive is still the one Zenodo serves, otherwise a Markdown line."""
    entry = load_registry(corpus).get(SOURCE)
    if not entry:
        return None
    files = files if files is not None else record_files()
    if "ait_ads.zip" not in files:
        return f"- **{SOURCE}**: record {RECORD} no longer lists ait_ads.zip"
    algo, _, checksum = files["ait_ads.zip"]["checksum"].partition(":")
    if checksum != entry.get(algo):
        return f"- {SOURCE}: ait_ads.zip changed on Zenodo (record {RECORD})"
    return None
