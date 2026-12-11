"""A neutral receiver: records everything it gets, one JSON line per message.

MQTT: the sink acknowledges a publisher's session and records each message with its topic; it is
not a broker and forwards nothing.

Used by duppel's own tests and CI, and to see exactly what a scenario puts on the wire.
TCP accepts newline-delimited and octet-counted framing (detected per message).
"""

from __future__ import annotations

import json
import socket
import socketserver
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO

from .mqtt import serve_client


class _Recorder:
    def __init__(self, out: IO[str]) -> None:
        self.out = out
        self.lock = threading.Lock()
        self.count = 0

    def record(self, transport: str, peer: str, payload: bytes, **extra: str) -> None:
        line = {
            "received_at": datetime.now(UTC).isoformat(timespec="microseconds"),
            "transport": transport,
            "peer": peer,
            **extra,
            "payload": payload.decode("utf-8", errors="replace"),
        }
        with self.lock:
            self.out.write(json.dumps(line, ensure_ascii=False) + "\n")
            self.out.flush()
            self.count += 1


def _read_tcp_messages(rfile: IO[bytes]) -> list[bytes]:
    data = rfile.read()
    messages: list[bytes] = []
    i = 0
    while i < len(data):
        j = i
        while j < len(data) and data[j : j + 1].isdigit():
            j += 1
        if j > i and j < len(data) and data[j : j + 1] == b" ":
            size = int(data[i:j])
            messages.append(data[j + 1 : j + 1 + size])
            i = j + 1 + size
            continue
        end = data.find(b"\n", i)
        if end == -1:
            end = len(data)
        if data[i:end].strip():
            messages.append(data[i:end].rstrip(b"\r"))
        i = end + 1
    return messages


class Sink:
    """UDP, TCP and HTTP listeners on localhost (or any address) writing to one file."""

    def __init__(
        self, out_path: Path, host: str = "127.0.0.1", udp: int = 0, tcp: int = 0, http: int = 0, mqtt: int | None = None
    ):
        self.out = out_path.open("a", encoding="utf-8")
        self.rec = _Recorder(self.out)
        self.servers: list[socketserver.BaseServer] = []
        self.ports: dict[str, int] = {}
        rec = self.rec

        if udp is not None:

            class U(socketserver.BaseRequestHandler):
                def handle(self) -> None:
                    data, _ = self.request
                    rec.record("udp", self.client_address[0], data)

            server = socketserver.ThreadingUDPServer((host, udp), U)
            self.servers.append(server)
            self.ports["udp"] = server.server_address[1]

        if tcp is not None:

            class T(socketserver.StreamRequestHandler):
                def handle(self) -> None:
                    for msg in _read_tcp_messages(self.rfile):
                        rec.record("tcp", self.client_address[0], msg)

            server = socketserver.ThreadingTCPServer((host, tcp), T)
            server.daemon_threads = True
            self.servers.append(server)
            self.ports["tcp"] = server.server_address[1]

        if http is not None:

            class H(BaseHTTPRequestHandler):
                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length", 0))
                    rec.record("http", self.client_address[0], self.rfile.read(length))
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return None

            server = ThreadingHTTPServer((host, http), H)
            self.servers.append(server)
            self.ports["http"] = server.server_address[1]

        if mqtt is not None:

            class M(socketserver.BaseRequestHandler):
                def handle(self) -> None:
                    peer = self.client_address[0]
                    serve_client(self.request, lambda topic, body: rec.record("mqtt", peer, body, topic=topic))

            server = socketserver.ThreadingTCPServer((host, mqtt), M)
            server.daemon_threads = True
            self.servers.append(server)
            self.ports["mqtt"] = server.server_address[1]

        self.threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in self.servers]

    def start(self) -> Sink:
        for thread in self.threads:
            thread.start()
        return self

    def stop(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.out.close()

    @property
    def count(self) -> int:
        return self.rec.count


def wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    """Small helper for tests and compose health checks."""
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"{host}:{port} is not listening")
