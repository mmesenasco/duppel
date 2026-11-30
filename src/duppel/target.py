"""The target: where the receiving system listens, and optional hooks around a run.

duppel knows nothing about the receiving system. A target file lists named endpoints; scenarios send
to endpoint names, so the same scenario runs against any receiver.

Values may use ``${VAR}`` to read environment variables (tokens, hosts).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .framing import HEADERS, TCP_FRAMING

KINDS = ("udp", "tcp", "tls", "http")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class TargetError(ValueError):
    pass


def expand(value: Any) -> Any:
    if isinstance(value, str):

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise TargetError(f"environment variable {name} is not set")
            return os.environ[name]

        return _VAR.sub(repl, value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


@dataclass
class Endpoint:
    name: str
    kind: str
    host: str | None = None
    port: int | None = None
    url: str | None = None
    header: str = "none"
    tcp_framing: str = "lf"
    hostname: str = "device"
    app: str = "-"
    pri: int = 134
    tls_insecure: bool = False
    tls_ca: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    hmac_secret: str | None = None
    hmac_header: str = "X-Signature"
    batch: bool = False


@dataclass
class Target:
    endpoints: dict[str, Endpoint]
    hooks: dict[str, str] = field(default_factory=dict)
    path: Path | None = None


def _endpoint(name: str, spec: dict[str, Any]) -> Endpoint:
    kind = spec.get("kind")
    if kind not in KINDS:
        raise TargetError(f"endpoint {name}: kind must be one of {', '.join(KINDS)}")
    ep = Endpoint(
        name=name,
        kind=kind,
        host=spec.get("host"),
        port=int(spec["port"]) if spec.get("port") is not None else None,
        url=spec.get("url"),
        header=spec.get("header", "none"),
        tcp_framing=spec.get("tcp_framing", "lf"),
        hostname=spec.get("hostname", "device"),
        app=spec.get("app", "-"),
        pri=int(spec.get("pri", 134)),
        tls_insecure=bool(spec.get("tls_insecure", False)),
        tls_ca=spec.get("tls_ca"),
        headers=dict(spec.get("headers") or {}),
        hmac_secret=spec.get("hmac_secret"),
        hmac_header=spec.get("hmac_header", "X-Signature"),
        batch=bool(spec.get("batch", False)),
    )
    if kind == "http":
        if not ep.url:
            raise TargetError(f"endpoint {name}: http needs url")
    elif not ep.host or not ep.port:
        raise TargetError(f"endpoint {name}: {kind} needs host and port")
    if ep.header not in HEADERS:
        raise TargetError(f"endpoint {name}: header must be one of {', '.join(HEADERS)}")
    if ep.tcp_framing not in TCP_FRAMING:
        raise TargetError(f"endpoint {name}: tcp_framing must be one of {', '.join(TCP_FRAMING)}")
    return ep


def load_target(path: Path) -> Target:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    spec = expand(raw)
    endpoints = {name: _endpoint(name, ep or {}) for name, ep in (spec.get("endpoints") or {}).items()}
    if not endpoints:
        raise TargetError(f"{path}: no endpoints")
    hooks = {k: v for k, v in (spec.get("hooks") or {}).items() if v}
    unknown = set(hooks) - {"provision", "collect"}
    if unknown:
        raise TargetError(f"{path}: unknown hooks {', '.join(sorted(unknown))}")
    return Target(endpoints=endpoints, hooks=hooks, path=path)
