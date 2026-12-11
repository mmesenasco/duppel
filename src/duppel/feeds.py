"""Pull feeds a receiver polls, served by duppel while a scenario runs.

A scenario step publishes an item on a feed at a point of the timeline, or withdraws it::

    - at: 10m
      to: intel                       # an endpoint of kind ``feed`` in the target file
      publish: kev
      item: {cveID: CVE-2024-3400, vendorProject: Palo Alto Networks, product: PAN-OS}
      labels: {truth: malicious}
    - at: 30m
      to: intel
      withdraw: crowdsec
      item: {value: 198.51.100.66}

Items are written with the fields that matter; every other field of the real format gets a plain
default, filled at the time of publication. Records of a corpus set can be published too
(``sample: ti_misp/...``): each JSON record is one item.

| Feed | Real format | Item key |
|---|---|---|
| ``kev`` | CISA Known Exploited Vulnerabilities catalog (JSON) | ``cveID`` |
| ``epss`` | FIRST EPSS API v1 and daily CSV | ``cve`` (a new score replaces the old one) |
| ``rss`` | RSS 2.0 channel, one per ``channel`` name | ``guid`` (else ``link``) |
| ``misp`` | MISP ``attributes/restSearch`` and ``events/restSearch`` | ``uuid`` |
| ``taxii`` | TAXII 2.1 collection of STIX 2.1 objects | ``id`` |
| ``crowdsec`` | CrowdSec Local API decisions (``/v1/decisions/stream``) | ``value`` |

Paths and behaviour are in :mod:`duppel.feedserver`.
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

FEEDS = ("kev", "epss", "rss", "misp", "taxii", "crowdsec")
NAMESPACE = uuid.UUID("6f1b8f8e-2b4c-4c6e-9d0f-6475707065ce")
TAXII_COLLECTION = "365fed99-08fa-fdcd-a1b3-fb247eb41d01"
STIX_PATTERNS = {
    "ipv4-addr": "[ipv4-addr:value = '{v}']",
    "ipv6-addr": "[ipv6-addr:value = '{v}']",
    "domain-name": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
    "md5": "[file:hashes.MD5 = '{v}']",
}
MISP_CATEGORIES = {"ip-dst": "Network activity", "ip-src": "Network activity", "domain": "Network activity"}


class FeedError(ValueError):
    pass


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _uuid(*parts: object) -> str:
    return str(uuid.uuid5(NAMESPACE, "/".join(str(p) for p in parts)))


def _parse_duration(text: str) -> timedelta:
    total, number = 0.0, ""
    for ch in text:
        if ch.isdigit() or ch == ".":
            number += ch
        elif ch in "hms" and number:
            total += float(number) * {"h": 3600, "m": 60, "s": 1}[ch]
            number = ""
        else:
            raise FeedError(f"bad duration {text!r}")
    if number:
        raise FeedError(f"bad duration {text!r}")
    return timedelta(seconds=total)


def go_duration(delta: timedelta) -> str:
    """A duration as CrowdSec writes it: ``3h59m58.5s``."""
    seconds = max(delta.total_seconds(), 0.0)
    hours, rest = divmod(int(seconds), 3600)
    minutes, secs = divmod(rest, 60)
    frac = seconds - int(seconds)
    out = f"{hours}h" if hours else ""
    out += f"{minutes}m" if hours or minutes else ""
    return out + (f"{secs + frac:.3f}".rstrip("0").rstrip(".") or "0") + "s"


def complete(feed: str, item: dict[str, Any], when: datetime, channel: str = "default") -> dict[str, Any]:
    """The item as the feed serves it, with defaults for the fields not given."""
    item = dict(item)
    if feed == "kev":
        if "cveID" not in item:
            raise FeedError("a kev item needs cveID")
        vendor, product = item.get("vendorProject", "Example Vendor"), item.get("product", "Example Product")
        return {
            "cveID": item["cveID"],
            "vendorProject": vendor,
            "product": product,
            "vulnerabilityName": item.get("vulnerabilityName", f"{vendor} {product} Vulnerability"),
            "dateAdded": item.get("dateAdded", when.strftime("%Y-%m-%d")),
            "shortDescription": item.get("shortDescription", f"{vendor} {product} contains a vulnerability."),
            "requiredAction": item.get(
                "requiredAction",
                "Apply mitigations per vendor instructions, follow applicable guidance, or discontinue use of the "
                "product if mitigations are unavailable.",
            ),
            "dueDate": item.get("dueDate", (when + timedelta(days=21)).strftime("%Y-%m-%d")),
            "knownRansomwareCampaignUse": item.get("knownRansomwareCampaignUse", "Unknown"),
            "notes": item.get("notes", ""),
            "cwes": item.get("cwes", []),
        }
    if feed == "epss":
        if "cve" not in item:
            raise FeedError("an epss item needs cve")
        return {
            "cve": item["cve"],
            "epss": f"{float(item.get('epss', 0.5)):.9f}",
            "percentile": f"{float(item.get('percentile', 0.9)):.9f}",
            "date": item.get("date", when.strftime("%Y-%m-%d")),
        }
    if feed == "rss":
        if "title" not in item:
            raise FeedError("an rss item needs title")
        link = item.get("link", f"https://advisories.example/{_uuid('rss', channel, item['title'])}")
        return {
            "title": item["title"],
            "link": link,
            "description": item.get("description", item["title"]),
            "guid": item.get("guid", link),
            "pubDate": item.get("pubDate", format_datetime(when.astimezone(UTC), usegmt=True)),
            "category": item.get("category", []),
        }
    if feed == "misp":
        event = {}
        if isinstance(item.get("Event"), dict):  # a record of MISP's own API: one attribute per event
            event = dict(item["Event"])
            attribute = event.pop("Attribute", {})
            item = {**(attribute[0] if isinstance(attribute, list) and attribute else attribute or {})}
        if "value" not in item:
            raise FeedError("a misp item needs value")
        kind = item.get("type", "ip-dst")
        event_id = str(item.get("event_id", event.get("id", "1")))
        return {
            "id": str(item.get("id", "")),
            "event_id": event_id,
            "object_id": str(item.get("object_id", "0")),
            "object_relation": item.get("object_relation"),
            "category": item.get("category", MISP_CATEGORIES.get(kind, "Payload delivery")),
            "type": kind,
            "value": item["value"],
            "to_ids": bool(item.get("to_ids", True)),
            "uuid": item.get("uuid", _uuid("misp", kind, item["value"])),
            "timestamp": str(item.get("timestamp", int(when.timestamp()))),
            "distribution": str(item.get("distribution", "5")),
            "sharing_group_id": str(item.get("sharing_group_id", "0")),
            "comment": item.get("comment", ""),
            "deleted": bool(item.get("deleted", False)),
            "disable_correlation": bool(item.get("disable_correlation", False)),
            "first_seen": item.get("first_seen"),
            "last_seen": item.get("last_seen"),
            "Event": {
                "id": event_id,
                "org_id": str(event.get("org_id", "1")),
                "orgc_id": str(event.get("orgc_id", "1")),
                "distribution": str(event.get("distribution", "3")),
                "info": item.get("event_info", event.get("info", "duppel scenario event")),
                "uuid": event.get("uuid", _uuid("misp-event", event_id)),
            },
        }
    if feed == "taxii":
        if item.get("type") and item.get("spec_version"):  # a STIX object as is
            obj = dict(item)
        else:
            if "value" not in item:
                raise FeedError("a taxii item needs value (or a whole STIX object)")
            kind = item.get("ioc_type", "ipv4-addr")
            if kind not in STIX_PATTERNS:
                raise FeedError(f"taxii ioc_type must be one of {', '.join(STIX_PATTERNS)}")
            obj = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": item.get("id", f"indicator--{_uuid('taxii', kind, item['value'])}"),
                "name": item.get("name", item["value"]),
                "pattern": STIX_PATTERNS[kind].format(v=str(item["value"]).replace("'", "\\'")),
                "pattern_type": "stix",
                "indicator_types": item.get("indicator_types", ["malicious-activity"]),
                "confidence": int(item.get("confidence", 80)),
                "labels": item.get("labels", []),
            }
        obj.setdefault("created", _iso(when))
        obj.setdefault("modified", obj["created"])
        if obj.get("type") == "indicator":
            obj.setdefault("valid_from", obj["created"])
        if "id" not in obj:
            raise FeedError("a STIX object needs an id")
        return obj
    if feed == "crowdsec":
        if "value" not in item:
            raise FeedError("a crowdsec item needs value")
        return {
            "uuid": item.get("uuid", _uuid("crowdsec", item["value"], _iso(when))),
            "origin": item.get("origin", "crowdsec"),
            "type": item.get("type", "ban"),
            "scope": item.get("scope", "Ip"),
            "value": item["value"],
            "duration": item.get("duration", "4h"),
            "scenario": item.get("scenario", "crowdsecurity/ssh-bf"),
            "simulated": bool(item.get("simulated", False)),
        }
    raise FeedError(f"unknown feed {feed!r}; known: {', '.join(FEEDS)}")


def key(feed: str, item: dict[str, Any]) -> str:
    """The identity of an item: a later publication with the same key replaces it."""
    field_name = {"kev": "cveID", "epss": "cve", "rss": "guid", "misp": "uuid", "taxii": "id", "crowdsec": "value"}[feed]
    if field_name not in item and feed == "rss" and "link" in item:
        return str(item["link"])
    if field_name not in item and feed in ("misp", "taxii"):
        return str(complete(feed, item, datetime.now(UTC))[field_name])
    if field_name not in item:
        raise FeedError(f"a {feed} item to withdraw needs {field_name}")
    return str(item[field_name])


@dataclass
class Entry:
    feed: str
    channel: str
    key: str
    item: dict[str, Any]
    published: datetime
    seq: int
    withdrawn: datetime | None = None


@dataclass
class FeedState:
    """Everything published on one feed endpoint so far. Thread-safe."""

    entries: list[Entry] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    _seq: int = 0
    known: dict[str, dict[int, Entry]] = field(default_factory=dict)  # crowdsec: decisions each bouncer has

    def publish(self, feed: str, item: dict[str, Any], when: datetime, channel: str = "default") -> Entry:
        with self.lock:
            self._seq += 1
            k = key(feed, item)
            for old in self.entries:
                if old.feed == feed and old.channel == channel and old.key == k and old.withdrawn is None:
                    old.withdrawn = when
            if feed == "misp" and not item.get("id"):
                item = {**item, "id": str(self._seq)}
            if feed == "crowdsec":
                item = {**item, "id": self._seq}
            entry = Entry(feed, channel, k, item, when, self._seq)
            self.entries.append(entry)
            return entry

    def withdraw(self, feed: str, item: dict[str, Any], when: datetime, channel: str = "default") -> int:
        with self.lock:
            self._seq += 1
            k, n = key(feed, item), 0
            for entry in self.entries:
                if entry.feed == feed and entry.channel == channel and entry.key == k and entry.withdrawn is None:
                    entry.withdrawn, n = when, n + 1
            return n

    def current(self, feed: str, now: datetime, channel: str | None = None) -> list[Entry]:
        with self.lock:
            return [
                e
                for e in self.entries
                if e.feed == feed and (channel is None or e.channel == channel) and e.withdrawn is None and not _expired(e, now)
            ]

    def crowdsec_stream(self, api_key: str, startup: bool, now: datetime) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """New and deleted decisions since this bouncer's last pull (all active ones on startup)."""
        with self.lock:
            active = [e for e in self.entries if e.feed == "crowdsec" and e.withdrawn is None and not _expired(e, now)]
            known = None if startup else self.known.get(api_key)
            if known is None:
                self.known[api_key] = {e.seq: e for e in active}
                return [decision(e, now) for e in active], []
            live = {e.seq for e in active}
            new = [e for e in active if e.seq not in known]
            gone = [e for seq, e in known.items() if seq not in live]
            self.known[api_key] = {e.seq: e for e in active}
            return [decision(e, now) for e in new], [decision(e, now) for e in gone]

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            return [{"feed": e.feed, "channel": e.channel, "key": e.key, "seq": e.seq} for e in self.entries]


def _expired(entry: Entry, now: datetime) -> bool:
    if entry.feed != "crowdsec":
        return False
    return entry.published + _parse_duration(str(entry.item["duration"])) <= now


def decision(entry: Entry, now: datetime) -> dict[str, Any]:
    """A CrowdSec decision with its remaining duration."""
    item = entry.item
    left = entry.published + _parse_duration(str(item["duration"])) - now
    out = {k: v for k, v in item.items() if k != "duration"}
    out["duration"] = go_duration(left)
    return {"id": out.pop("id"), **out}


def dump(item: dict[str, Any]) -> str:
    return json.dumps(item, ensure_ascii=False, sort_keys=False, separators=(",", ":"))
