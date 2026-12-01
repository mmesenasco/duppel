#!/usr/bin/env python3
"""Generate labelled industrial traffic between software endpoints, for capture.

    sudo python scripts/ot_traffic.py <output dir> [--loopback-prefix 127.0.0]

Runs a Modbus/TCP server (pymodbus, BSD-3) and an EtherNet/IP server (cpppo, GPLv3+) on a PLC
address and drives them from three clients: an HMI that polls, an engineering station that writes,
and an unknown host that scans and writes. Every step is appended to ``timeline.jsonl`` with its
UTC start and end, client and server addresses, protocol and labels; ``duppel import labelled``
later gives each engine record the labels of the step it belongs to.

Addresses are documentation ranges (RFC 5737), added to the loopback interface by the caller
(see .github/workflows/ot-samples.yml); ``--loopback-prefix`` maps them onto 127.0.0.0/8 instead,
for a quick local run without root. Modbus needs port 502 and EtherNet/IP port 44818, the ports
the engines recognise, so a real run needs root.

The traffic says nothing about any vendor's register map: it exercises the protocol functions
that engines report (function codes, exceptions, identity requests), which are the same on every
device.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PLC, HMI, ENG, ROGUE = "192.0.2.50", "192.0.2.10", "192.0.2.11", "198.51.100.66"


class Timeline:
    def __init__(self, path: Path, addr: Callable[[str], str]) -> None:
        self.path = path
        self.addr = addr
        path.write_text("")

    @contextmanager
    def step(self, name: str, protocol: str, client: str, labels: dict[str, Any]) -> Iterator[None]:
        start = time.time()
        try:
            yield
        finally:
            end = time.time()
            entry = {
                "step": name,
                "protocol": protocol,
                "client": self.addr(client),
                "server": self.addr(PLC),
                "start": start,
                "end": end,
                "start_iso": datetime.fromtimestamp(start, UTC).isoformat(),
                "labels": labels,
            }
            with self.path.open("a") as fh:
                fh.write(json.dumps(entry) + "\n")
            print(f"{name}: {end - start:.1f}s", file=sys.stderr)
            time.sleep(3)  # keep steps apart: the importer allows 1 s of slack on each side


@contextmanager
def source(ip: str) -> Iterator[None]:
    """Make every socket created inside the block bind to ``ip`` before connecting or sending."""
    original_connect, original_sendto = socket.socket.connect, socket.socket.sendto

    def bind_once(sock: socket.socket) -> None:
        try:
            if sock.getsockname()[1] == 0 and sock.family == socket.AF_INET:
                sock.bind((ip, 0))
        except OSError:
            pass

    def connect(self: socket.socket, address: Any) -> Any:
        bind_once(self)
        return original_connect(self, address)

    def sendto(self: socket.socket, *args: Any) -> Any:
        bind_once(self)
        return original_sendto(self, *args)

    socket.socket.connect = connect  # type: ignore[method-assign]
    socket.socket.sendto = sendto  # type: ignore[method-assign]
    try:
        yield
    finally:
        socket.socket.connect = original_connect  # type: ignore[method-assign]
        socket.socket.sendto = original_sendto  # type: ignore[method-assign]


# --- Modbus ------------------------------------------------------------------------------------


def start_modbus_server(host: str, port: int) -> None:
    import logging
    import warnings

    logging.getLogger("pymodbus").setLevel(logging.CRITICAL)  # unknown unit ids are expected: they answer with exceptions
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    from pymodbus.datastore import ModbusDeviceContext, ModbusSequentialDataBlock, ModbusServerContext
    from pymodbus.pdu.device import ModbusDeviceIdentification
    from pymodbus.server import StartAsyncTcpServer

    device = ModbusDeviceContext(
        di=ModbusSequentialDataBlock(1, [0] * 100),
        co=ModbusSequentialDataBlock(1, [0] * 100),
        hr=ModbusSequentialDataBlock(1, list(range(100))),
        ir=ModbusSequentialDataBlock(1, [7] * 100),
    )
    context = ModbusServerContext(devices={1: device}, single=False)
    identity = ModbusDeviceIdentification(
        info_name={"VendorName": "duppel", "ProductCode": "DP-PLC", "MajorMinorRevision": "1.0", "ProductName": "test PLC"}
    )

    def run() -> None:
        asyncio.run(StartAsyncTcpServer(context=context, identity=identity, address=(host, port)))

    threading.Thread(target=run, daemon=True).start()
    for _ in range(50):
        try:
            socket.create_connection((host, port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Modbus server did not start")


def modbus_steps(tl: Timeline, addr: Callable[[str], str], port: int) -> None:
    from pymodbus.client import ModbusTcpClient
    from pymodbus.pdu.diag_message import RestartCommunicationsOptionRequest

    def client(ip: str) -> ModbusTcpClient:
        with source(addr(ip)):
            c = ModbusTcpClient(addr(PLC), port=port, timeout=2)
            c.connect()
        return c

    base = {"protocol": "modbus"}
    with tl.step("modbus-hmi-polling", "modbus", HMI, {**base, "truth": "benign", "kind": "ot-poll"}):
        c = client(HMI)
        for _ in range(20):
            c.read_holding_registers(0, count=10, device_id=1)
            c.read_coils(0, count=8, device_id=1)
            time.sleep(0.2)
        c.close()
    with tl.step("modbus-engineering-write", "modbus", ENG, {**base, "truth": "benign", "kind": "ot-write"}):
        c = client(ENG)
        c.write_register(10, 55, device_id=1)
        c.read_holding_registers(10, count=1, device_id=1)
        c.close()
    with tl.step(
        "modbus-unknown-host-discovery",
        "modbus",
        ROGUE,
        {**base, "truth": "malicious", "kind": "ot-discovery", "technique": "T0888", "tactic": "discovery"},
    ):
        c = client(ROGUE)
        c.read_device_information(read_code=1, object_id=0, device_id=1)
        for unit in range(1, 8):  # unit id sweep: only unit 1 exists
            c.read_holding_registers(0, count=1, device_id=unit)
        c.close()
    with tl.step(
        "modbus-unknown-host-write",
        "modbus",
        ROGUE,
        {**base, "truth": "malicious", "kind": "ot-write", "technique": "T0836", "tactic": "impair-process-control"},
    ):
        c = client(ROGUE)
        c.write_registers(0, [999, 999, 999, 999], device_id=1)
        c.write_coil(0, True, device_id=1)
        c.close()
    with tl.step(
        "modbus-unknown-host-restart",
        "modbus",
        ROGUE,
        {**base, "truth": "malicious", "kind": "ot-restart", "technique": "T0816", "tactic": "inhibit-response-function"},
    ):
        c = client(ROGUE)
        c.execute(False, RestartCommunicationsOptionRequest(dev_id=1))
        c.close()
    with tl.step(
        "modbus-unknown-host-out-of-range",
        "modbus",
        ROGUE,
        {**base, "truth": "suspicious", "kind": "ot-exception", "technique": "T0888", "tactic": "discovery"},
    ):
        c = client(ROGUE)
        for address in (5000, 9000, 65000):  # beyond the register map: exception responses
            c.read_holding_registers(address, count=10, device_id=1)
        c.close()


# --- EtherNet/IP -------------------------------------------------------------------------------


# cpppo answers identity requests as a real controller by default; a neutral identity avoids
# samples that name a vendor's product
ENIP_IDENTITY = """[Identity]
Vendor Number = 0
Device Type = 14
Product Code Number = 1
Product Revision = 257
Serial Number = 1
Product Name = duppel test PLC
"""


def start_enip_server(host: str, port: int, workdir: Path) -> subprocess.Popen[bytes]:
    config = workdir / "enip-identity.cfg"
    config.write_text(ENIP_IDENTITY)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "cpppo.server.enip",
            "--config",
            str(config),
            "--address",
            f"{host}:{port}",
            "Setpoint=REAL[10]",
            "Running=BOOL[4]",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        try:
            socket.create_connection((host, port), timeout=0.2).close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("EtherNet/IP server did not start")


def enip(ip: str, addr: Callable[[str], str], port: int, *args: str) -> None:
    """Run cpppo's client in this process, bound to ``ip``."""
    from cpppo.server.enip import client as enip_client

    with source(addr(ip)), suppress(SystemExit):
        enip_client.main(["--address", f"{addr(PLC)}:{port}", *args])


def enip_steps(tl: Timeline, addr: Callable[[str], str], port: int) -> None:
    base = {"protocol": "enip"}
    with tl.step("enip-hmi-polling", "enip", HMI, {**base, "truth": "benign", "kind": "ot-poll"}):
        for _ in range(10):
            enip(HMI, addr, port, "Setpoint[0-3]", "Running[0-1]")
            time.sleep(0.2)
    with tl.step("enip-engineering-write", "enip", ENG, {**base, "truth": "benign", "kind": "ot-write"}):
        enip(ENG, addr, port, "Setpoint[0]=(REAL)42.5")
    with tl.step(
        "enip-unknown-host-discovery",
        "enip",
        ROGUE,
        {**base, "truth": "malicious", "kind": "ot-discovery", "technique": "T0888", "tactic": "discovery"},
    ):
        enip(ROGUE, addr, port, "--list-identity", "--list-services", "--list-interfaces")
        enip(ROGUE, addr, port, "--udp", "--list-identity")
    with tl.step(
        "enip-unknown-host-write",
        "enip",
        ROGUE,
        {**base, "truth": "malicious", "kind": "ot-write", "technique": "T0836", "tactic": "impair-process-control"},
    ):
        enip(ROGUE, addr, port, "Setpoint[0-3]=(REAL)999,999,999,999", "Running[0]=(BOOL)0")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out")
    parser.add_argument("--loopback-prefix", help="map addresses onto this /24 of 127.0.0.0/8 (no root)")
    parser.add_argument("--modbus-port", type=int, default=502)
    parser.add_argument("--enip-port", type=int, default=44818)
    args = parser.parse_args()

    mapping = {PLC: "50", HMI: "10", ENG: "11", ROGUE: "66"}

    def addr(ip: str) -> str:
        return f"{args.loopback_prefix}.{mapping[ip]}" if args.loopback_prefix else ip

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tl = Timeline(out / "timeline.jsonl", addr)
    start_modbus_server(addr(PLC), args.modbus_port)
    modbus_steps(tl, addr, args.modbus_port)
    server = start_enip_server(addr(PLC), args.enip_port, out)
    try:
        enip_steps(tl, addr, args.enip_port)
    finally:
        server.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
