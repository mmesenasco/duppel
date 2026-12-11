#!/usr/bin/env python3
"""Touch the decoy services of a running OpenCanary, one labelled step per service.

    python scripts/canary_activity.py config <conf file> [--high-ports] [--log FILE]
    opencanaryd --dev            # reads the conf file (./opencanary.conf or /etc/opencanaryd/)
    python scripts/canary_activity.py drive <out dir> [--high-ports] [--loopback-prefix 127.0.0]

``config`` writes an OpenCanary configuration from the package's own defaults with the services
below enabled and a JSON file log. ``drive`` logs in to each service from its own source address
and writes ``<out dir>/timeline.jsonl``: per step its labels and ``match`` (``src_host``), which
``duppel import generated`` uses to label OpenCanary's log lines.

Addresses are documentation ranges (RFC 5737), added to the loopback interface by the caller;
``--loopback-prefix`` maps them onto 127.0.0.0/8 for a local run without root. Standard ports need
root; ``--high-ports`` moves every service above 1024. Credentials are invented.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ftplib
import http.client
import json
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

# SSH stays off 22, which the host's own sshd holds; 2222 is also where exposed decoys often listen
PORTS = {"ftp": 21, "http": 80, "ssh": 2222, "telnet": 23, "mysql": 3306, "redis": 6379, "httpproxy": 8080, "git": 9418}
HIGH = {"ftp": 2121, "http": 8081, "ssh": 2222, "telnet": 2323, "mysql": 3307, "redis": 6380, "httpproxy": 8082, "git": 9418}
SOURCES = {
    "ftp": "198.51.100.80",
    "http": "198.51.100.81",
    "ssh": "198.51.100.82",
    "telnet": "198.51.100.83",
    "mysql": "198.51.100.84",
    "redis": "198.51.100.85",
    "httpproxy": "198.51.100.86",
    "git": "198.51.100.87",
}
CANARY = "192.0.2.50"
CREDENTIALS = [("admin", "admin"), ("root", "Winter2026!"), ("backup", "backup123")]


def _map(address: str, prefix: str | None) -> str:
    return f"{prefix}.{address.rsplit('.', 1)[1]}" if prefix else address


def write_config(path: Path, ports: dict[str, int], log: str, listen: str = "") -> None:
    settings = json.loads(resources.files("opencanary").joinpath("data/settings.json").read_text())
    for key in [k for k in settings if k.endswith(".enabled")]:
        settings[key] = False
    for service, port in ports.items():
        settings[f"{service}.enabled"] = True
        settings[f"{service}.port"] = port
    settings["device.node_id"] = "opencanary-range"
    settings["device.listen_addr"] = listen
    settings["logger"]["kwargs"]["handlers"] = {"file": {"class": "logging.FileHandler", "filename": log}}
    path.write_text(json.dumps(settings, indent=2))


def _connect(src: str, dst: str, port: int) -> socket.socket:
    sock = socket.socket()
    sock.settimeout(5)
    sock.bind((src, 0))
    sock.connect((dst, port))
    return sock


def ftp_step(src: str, dst: str, port: int) -> None:
    for user, password in CREDENTIALS:
        client = ftplib.FTP(timeout=5, source_address=(src, 0))
        client.connect(dst, port)
        with contextlib.suppress(ftplib.all_errors):
            client.login(user, password)
        client.close()


def http_step(src: str, dst: str, port: int) -> None:
    conn = http.client.HTTPConnection(dst, port, timeout=5, source_address=(src, 0))
    conn.request("GET", "/index.html", headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    conn.getresponse().read()
    for user, password in CREDENTIALS:
        body = f"username={user}&password={password}"
        conn.request("POST", "/index.html", body, {"Content-Type": "application/x-www-form-urlencoded"})
        conn.getresponse().read()
    conn.close()


def ssh_step(src: str, dst: str, port: int) -> None:
    import paramiko

    for user, password in CREDENTIALS:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507 - a decoy
        with contextlib.suppress(Exception):  # every login fails by design
            client.connect(
                dst, port, user, password, sock=_connect(src, dst, port), allow_agent=False, look_for_keys=False, timeout=5
            )
        client.close()


def telnet_step(src: str, dst: str, port: int) -> None:
    for user, password in CREDENTIALS:
        sock = _connect(src, dst, port)
        try:
            for text in (user, password):
                time.sleep(0.5)
                sock.recv(4096)
                sock.sendall(text.encode() + b"\r\n")
            time.sleep(0.5)
        except OSError:
            pass
        sock.close()


def mysql_step(src: str, dst: str, port: int) -> None:
    import pymysql

    for user, password in CREDENTIALS:
        with contextlib.suppress(pymysql.MySQLError):
            pymysql.connect(host=dst, port=port, user=user, password=password, bind_address=src, connect_timeout=5)


def redis_step(src: str, dst: str, port: int) -> None:
    sock = _connect(src, dst, port)
    for command in (b"AUTH backup123", b"INFO", b"CONFIG GET *", b"KEYS *"):
        sock.sendall(command + b"\r\n")
        time.sleep(0.3)
        try:
            sock.recv(4096)
        except OSError:
            break
    sock.close()


def httpproxy_step(src: str, dst: str, port: int) -> None:
    for user, password in CREDENTIALS:
        conn = http.client.HTTPConnection(dst, port, timeout=5, source_address=(src, 0))
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        conn.request("GET", "http://intranet.example/", headers={"Proxy-Authorization": f"Basic {token}"})
        conn.getresponse().read()
        conn.close()


def git_step(src: str, dst: str, port: int) -> None:
    request = f"git-upload-pack /infrastructure.git\0host={dst}\0".encode()
    sock = _connect(src, dst, port)
    sock.sendall(f"{len(request) + 4:04x}".encode() + request)
    time.sleep(0.5)
    sock.close()


STEPS: list[tuple[str, Callable[[str, str, int], None], dict[str, Any]]] = [
    ("ftp-login", ftp_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("http-login", http_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("ssh-login", ssh_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("telnet-login", telnet_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("mysql-login", mysql_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("redis-commands", redis_step, {"technique": "T1046", "tactic": "discovery"}),
    ("httpproxy-login", httpproxy_step, {"technique": "T1110.001", "tactic": "credential-access"}),
    ("git-clone", git_step, {"technique": "T1213", "tactic": "collection"}),
]


def drive(out: Path, ports: dict[str, int], prefix: str | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    dst = _map(CANARY, prefix)
    with (out / "timeline.jsonl").open("w", encoding="utf-8") as timeline:
        for name, action, labels in STEPS:
            service = name.split("-")[0]
            src = _map(SOURCES[service], prefix)
            start = datetime.now(UTC).timestamp()
            try:
                action(src, dst, ports[service])
                error = None
            except Exception as exc:  # noqa: BLE001 - recorded, the other steps still run
                error = f"{type(exc).__name__}: {exc}"
            entry = {
                "step": name,
                "start": start,
                "end": datetime.now(UTC).timestamp(),
                "labels": {"truth": "malicious", "kind": "deception", **labels},
                "match": {"src_host": src},
            }
            timeline.write(json.dumps(entry) + "\n")
            print(f"{name}: {error or 'done'}", flush=True)
            time.sleep(1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("config")
    c.add_argument("path")
    c.add_argument("--high-ports", action="store_true")
    c.add_argument("--log", default="/var/tmp/opencanary.log")
    c.add_argument("--listen", default="", help="address the decoys listen on (default: all)")
    d = sub.add_parser("drive")
    d.add_argument("out")
    d.add_argument("--high-ports", action="store_true")
    d.add_argument("--loopback-prefix")
    args = parser.parse_args()
    ports = HIGH if args.high_ports else PORTS
    if args.cmd == "config":
        write_config(Path(args.path), ports, args.log, args.listen)
    else:
        drive(Path(args.out), ports, args.loopback_prefix)


if __name__ == "__main__":
    main()
