"""Make captured logs safe to publish.

- Public IPv4 addresses become addresses in the documentation ranges (RFC 5737), deterministically:
  the same input address always maps to the same output, so sequences and correlations survive.
- IPv6 addresses outside 2001:db8::/32 become addresses inside it (RFC 3849).
- Private, loopback, link-local and documentation addresses are kept by default (``keep_private``),
  because lab captures need their internal topology; pass ``keep_private=False`` to map them too
  (they go to 10.255.0.0/16 to stay private-looking).
- Extra literal or regex replacements come from a local file that is never committed
  (``sanitize.local.yaml``): device names, serial numbers, real domains, account names.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_V4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# candidates: runs of hex digits and colons with at least two colons; ipaddress decides (times and MACs fail)
_V6 = re.compile(r"(?<![0-9A-Fa-f:])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}(?![0-9A-Fa-f:.])")

DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC_V6 = ipaddress.ip_network("2001:db8::/32")


def _digest(text: str) -> int:
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big")


@dataclass
class Sanitizer:
    keep_private: bool = True
    replacements: list[tuple[re.Pattern[str], str]] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_file(cls, path: Path | None, keep_private: bool = True) -> Sanitizer:
        rules: list[tuple[re.Pattern[str], str]] = []
        if path and path.is_file():
            spec = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            for item in spec.get("literal", []):
                rules.append((re.compile(re.escape(item["find"])), item["replace"]))
            for item in spec.get("regex", []):
                rules.append((re.compile(item["find"]), item["replace"]))
        return cls(keep_private=keep_private, replacements=rules)

    def _v4(self, text: str) -> str:
        try:
            ip = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if any(ip in net for net in DOC_V4):
            return text
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            if self.keep_private or ip.is_loopback or ip.is_unspecified:
                return text
            h = _digest("p" + text)
            out = f"10.255.{(h >> 8) % 256}.{1 + h % 254}"
        else:
            h = _digest(text)
            net = DOC_V4[h % 3]
            out = str(net.network_address + 1 + (h >> 8) % 254)
        return self.mapping.setdefault(text, out)

    def _v6(self, text: str) -> str:
        try:
            ip = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if ip in DOC_V6 or ip.is_loopback or ip.is_unspecified:
            return text
        if (ip.is_private or ip.is_link_local) and self.keep_private:
            return text
        h = _digest(text)
        out = str(DOC_V6.network_address + (h % (1 << 96)))
        return self.mapping.setdefault(text, out)

    def line(self, text: str) -> str:
        for pattern, repl in self.replacements:
            text = pattern.sub(repl, text)
        text = _V4.sub(lambda m: self._v4(m.group(0)), text)
        text = _V6.sub(lambda m: self._v6(m.group(0)), text)
        return text


def find_forbidden(root: Path, terms: list[str], skip_dirs: tuple[str, ...] = (".git", ".venv", "runs")) -> list[str]:
    """Return ``path:line`` for every occurrence of a forbidden term (case-insensitive).

    The terms come from the environment, never from a file in the repository.
    """
    terms = [t.strip().lower() for t in terms if t.strip()]
    hits: list[str] = []
    if not terms:
        return hits
    for path in root.rglob("*"):
        if not path.is_file() or any(part in skip_dirs for part in path.relative_to(root).parts):
            continue
        rel = path.relative_to(root).as_posix()
        if any(t in rel.lower() for t in terms):
            hits.append(f"{rel}: in the path")
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if any(t in low for t in terms):
                hits.append(f"{rel}:{number}")
    return hits
