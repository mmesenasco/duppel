"""Capture Office 365 audit records from a test tenant, then sanitise and import them.

Three commands, run in this order (see docs/o365-tenant.md):

``duppel capture o365-mark DIR STEP [--technique T] [--tactic X]``
    Before each action in the tenant, note its name and time in ``DIR/timeline.jsonl``. The
    importer gives every record created between this mark and the next one the step's labels.

``duppel capture o365 DIR [--hours 24]``
    Pull the records the Office 365 Management Activity API holds for the last hours (at most
    seven days) for every content type, into ``DIR/raw/<content type>.jsonl``. Credentials come from
    the environment only: ``O365_TENANT_ID``, ``O365_CLIENT_ID``, ``O365_CLIENT_SECRET``. The raw
    files hold real names and addresses: keep ``DIR`` outside the repository or under ``.upstream/``.

``duppel import o365-capture DIR``
    Sanitise and write corpus sets ``o365/tenant-<date>-<step>-<workload>``: public IPs to
    documentation ranges (and the literals of ``sanitize.local.yaml``), every ``*.onmicrosoft.com``
    and listed custom domain to example domains, every e-mail address to ``userN@…``, the tenant id
    and every other GUID to a stable fake GUID (Microsoft's well-known first-party application ids,
    ``…-0000-0ff1-ce00-…``, are kept), and credential-shaped strings to ``REDACTED-<kind>``.
    Writes ``DIR/review.txt`` with the distinct values of the fields that most often carry names,
    for the read-through no tool replaces.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .importers.elastic import _save_registry, load_registry
from .sanitize import Sanitizer
from .secrets import redact

CONTENT_TYPES = ("Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General", "DLP.All")
LOGIN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
API = "https://manage.office.com/api/v1.0/{tenant}/activity/feed"
SOURCE = "lab/o365-tenant"
GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+'-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
ONMICROSOFT = re.compile(r"\b[A-Za-z0-9-]+\.onmicrosoft\.com\b", re.IGNORECASE)
REVIEW_FIELDS = ("UserId", "UserKey", "ObjectId", "Actor", "Target", "ModifiedProperties", "Parameters", "SourceFileName")


class CaptureError(RuntimeError):
    pass


# --- marks ------------------------------------------------------------------------------------


def mark(out: Path, step: str, labels: dict[str, str], now: datetime | None = None) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    entry = {"step": step, "start": (now or datetime.now(UTC)).isoformat(), "labels": labels}
    with (out / "timeline.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


# --- pull -------------------------------------------------------------------------------------

Http = Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], bytes]]


def http(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310 (Microsoft endpoints)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()


def _credentials() -> tuple[str, str, str]:
    values = [os.environ.get(k, "") for k in ("O365_TENANT_ID", "O365_CLIENT_ID", "O365_CLIENT_SECRET")]
    if not all(values):
        raise CaptureError("set O365_TENANT_ID, O365_CLIENT_ID and O365_CLIENT_SECRET in the environment")
    return values[0], values[1], values[2]


def token(tenant: str, client: str, secret: str, call: Http = http) -> str:
    body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client,
            "client_secret": secret,
            "scope": "https://manage.office.com/.default",
        }
    ).encode()
    status, _, data = call("POST", LOGIN.format(tenant=tenant), {"Content-Type": "application/x-www-form-urlencoded"}, body)
    if status != 200:
        raise CaptureError(f"token request failed ({status}): {data[:300].decode(errors='replace')}")
    return str(json.loads(data)["access_token"])


def pull(out: Path, hours: int = 24, call: Http = http, now: datetime | None = None) -> dict[str, int]:
    """Start the subscriptions if needed and download every content blob of the last ``hours``."""
    tenant, client, secret = _credentials()
    hours = max(1, min(hours, 7 * 24))
    auth = {"Authorization": f"Bearer {token(tenant, client, secret, call)}"}
    base = API.format(tenant=tenant)
    end = now or datetime.now(UTC)
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for content_type in CONTENT_TYPES:
        status, _, data = call(
            "POST", f"{base}/subscriptions/start?contentType={content_type}&PublisherIdentifier={tenant}", auth, b""
        )
        if status not in (200, 400):  # 400: AF20024, the subscription is already enabled
            raise CaptureError(f"cannot start {content_type} ({status}): {data[:300].decode(errors='replace')}")
        records: list[str] = []
        window_end = end
        while window_end > end - timedelta(hours=hours):  # the API serves at most 24 hours per request
            window_start = max(window_end - timedelta(hours=24), end - timedelta(hours=hours))
            fmt = "%Y-%m-%dT%H:%M:%S"
            url: str | None = (
                f"{base}/subscriptions/content?contentType={content_type}&PublisherIdentifier={tenant}"
                f"&startTime={window_start.strftime(fmt)}&endTime={window_end.strftime(fmt)}"
            )
            while url:
                status, headers, data = call("GET", url, auth, None)
                if status == 429:
                    time.sleep(10)
                    continue
                if status != 200:
                    raise CaptureError(f"cannot list {content_type} ({status}): {data[:300].decode(errors='replace')}")
                for blob in json.loads(data or b"[]"):
                    s2, _, content = call("GET", f"{blob['contentUri']}?PublisherIdentifier={tenant}", auth, None)
                    if s2 == 200:
                        records += [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in json.loads(content)]
                url = {k.lower(): v for k, v in headers.items()}.get("nextpageuri")
            window_end = window_start
        (raw / f"{content_type}.jsonl").write_text("\n".join(records) + ("\n" if records else ""), encoding="utf-8")
        counts[content_type] = len(records)
    (out / "capture.json").write_text(
        json.dumps({"tenant_id": tenant, "captured_at": end.isoformat(), "hours": hours, "counts": counts}, indent=2)
    )
    return counts


# --- sanitise and import ----------------------------------------------------------------------


def _fake_guid(value: str) -> str:
    h = hashlib.sha256(value.lower().encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"


@dataclass
class O365Sanitizer:
    base: Sanitizer
    domains: list[str]

    def __post_init__(self) -> None:
        self.users: dict[str, str] = {}
        self.domain_map: dict[str, str] = {}

    def _domain(self, domain: str) -> str:
        key = domain.lower()
        if key in self.domain_map.values():
            return key  # already a replacement: a later pass must not map it again
        if key not in self.domain_map:
            n = len(self.domain_map) + 1
            self.domain_map[key] = "example.onmicrosoft.com" if key.endswith(".onmicrosoft.com") and n == 1 else f"example{n}.com"
        return self.domain_map[key]

    def line(self, text: str) -> str:
        text = redact(self.base.line(text))[0]

        def email(m: re.Match[str]) -> str:
            local, _, domain = m.group(0).rpartition("@")
            key = m.group(0).lower()
            if key not in self.users:
                self.users[key] = f"user{len(self.users) + 1}@{self._domain(domain)}"
            return self.users[key]

        text = EMAIL.sub(email, text)
        text = ONMICROSOFT.sub(lambda m: self._domain(m.group(0)), text)
        for domain in self.domains:
            text = re.sub(re.escape(domain), self._domain(domain), text, flags=re.IGNORECASE)
        return GUID.sub(lambda m: m.group(0) if "-0000-0ff1-ce00-" in m.group(0).lower() else _fake_guid(m.group(0)), text)


def _parse(stamp: str) -> datetime:
    when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _review_values(value: Any, out: set[str]) -> None:
    if isinstance(value, dict):
        for v in value.values():
            _review_values(v, out)
    elif isinstance(value, list):
        for v in value:
            _review_values(v, out)
    elif isinstance(value, str) and value.strip():
        out.add(value[:200])


def import_capture(
    out: Path, corpus: Path, *, rules: Path | None = None, domains: list[str] | None = None, per_set: int = 500
) -> list[str]:
    meta = json.loads((out / "capture.json").read_text(encoding="utf-8"))
    sanitizer = O365Sanitizer(Sanitizer.from_file(rules), list(domains or []))
    marks = []
    if (out / "timeline.jsonl").is_file():
        for line in (out / "timeline.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                e = json.loads(line)
                marks.append((e["step"], _parse(e["start"]), e.get("labels") or {}))
    marks.sort(key=lambda m: m[1])
    captured = _parse(meta["captured_at"])

    def step_of(when: datetime) -> tuple[str, dict[str, str]]:
        current = ("background", {})
        for name, start, labels in marks:
            if start <= when <= captured:
                current = (name, labels)
        return current

    groups: dict[tuple[str, str], list[str]] = {}
    labels_of: dict[str, dict[str, str]] = {"background": {}}
    review: dict[str, set[str]] = {f: set() for f in REVIEW_FIELDS}
    for raw in sorted((out / "raw").glob("*.jsonl")):
        for line in raw.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            step, labels = step_of(_parse(str(record.get("CreationTime", meta["captured_at"]))))
            labels_of[step] = labels
            clean = sanitizer.line(line)
            parsed = json.loads(clean)
            for f in REVIEW_FIELDS:
                if f in parsed:
                    _review_values(parsed[f], review[f])
            groups.setdefault((step, str(record.get("Workload", "unknown"))), []).append(clean)

    day = captured.strftime("%Y%m%d")
    for old in (corpus / "o365").glob(f"tenant-{day}-*"):
        shutil.rmtree(old)
    written = []
    for (step, workload), records in sorted(groups.items()):
        if len(records) > per_set:
            stride = len(records) / per_set
            records = [records[int(i * stride)] for i in range(per_set)]
        name = f"tenant-{day}-{_slug(step)}-{_slug(workload)}"
        set_dir = corpus / "o365" / name
        set_dir.mkdir(parents=True, exist_ok=True)
        (set_dir / "audit.json").write_text("\n".join(records) + "\n", encoding="utf-8")
        labels = {"truth": "unknown", "kind": "cloud-audit", **labels_of.get(step, {})}
        sample = {
            "integration": "o365",
            "description": f"Office 365 {workload} audit records from a test tenant, step {step}, captured {captured.date()}.",
            "format": "lines",
            "files": ["audit.json"],
            "labels": labels,
            "provenance": {
                "source": SOURCE,
                "license": "Apache-2.0",
                "retrieved": captured.date().isoformat(),
                "notes": (
                    "Captured from the Office 365 Management Activity API of a test tenant and sanitised by "
                    "duppel import o365-capture (addresses, domains, e-mail addresses, GUIDs); read through before committing."
                ),
            },
        }
        (set_dir / "sample.yaml").write_text(yaml.safe_dump(sample, sort_keys=False, allow_unicode=True))
        written.append(f"o365/{name}")
    with (out / "review.txt").open("w", encoding="utf-8") as fh:
        fh.write("Distinct values of fields that often carry names, after sanitising. Look for anything real.\n\n")
        for f, values in review.items():
            fh.write(f"== {f} ({len(values)})\n" + "".join(f"{v}\n" for v in sorted(values)) + "\n")
    registry = load_registry(corpus)
    registry[SOURCE] = {"captured": captured.date().isoformat(), "counts": meta.get("counts", {}), "sets": len(written)}
    _save_registry(corpus, registry)
    return written
