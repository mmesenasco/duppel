"""Syslog headers and stream framing.

A record from the corpus is a message body. Depending on how the real device sends it, the body
travels with an RFC 3164 or RFC 5424 header, or as is (some samples already carry ``<PRI>``).
Over TCP, messages are separated by a newline or by octet counting (RFC 6587).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

_HAS_PRI = re.compile(r"^<\d{1,3}>")

HEADERS = ("none", "rfc3164", "rfc5424")
TCP_FRAMING = ("lf", "octet")


def has_pri(record: str) -> bool:
    return bool(_HAS_PRI.match(record))


def wrap(
    record: str,
    header: str = "none",
    *,
    pri: int = 134,
    hostname: str = "device",
    app: str = "-",
    when: datetime | None = None,
) -> str:
    """Return the message with the requested syslog header.

    A record that already starts with ``<PRI>`` is returned unchanged: it was captured with its header.
    """
    if header not in HEADERS:
        raise ValueError(f"unknown syslog header {header!r}")
    if header == "none" or has_pri(record):
        return record
    when = when or datetime.now(UTC)
    if header == "rfc3164":
        stamp = f"{when:%b} {when.day:2d} {when:%H:%M:%S}"
        tag = f" {app}:" if app != "-" else ""
        return f"<{pri}>{stamp} {hostname}{tag} {record}"
    stamp = when.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return f"<{pri}>1 {stamp} {hostname} {app} - - - {record}"


def frame(message: str, transport: str, tcp_framing: str = "lf") -> bytes:
    """Encode one message for the wire."""
    data = message.encode("utf-8")
    if transport == "udp":
        return data
    if tcp_framing not in TCP_FRAMING:
        raise ValueError(f"unknown TCP framing {tcp_framing!r}")
    if tcp_framing == "octet":
        return str(len(data)).encode("ascii") + b" " + data
    return data + b"\n"
