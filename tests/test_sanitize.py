from __future__ import annotations

import ipaddress
from pathlib import Path

from duppel.sanitize import DOC_V4, DOC_V6, Sanitizer, find_forbidden


def _in_doc(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return ip in DOC_V6 if ip.version == 6 else any(ip in n for n in DOC_V4)


def test_public_addresses_map_to_documentation_ranges_deterministically() -> None:
    s = Sanitizer()
    out = s.line("src=8.8.8.8 dst=8.8.8.8 other=1.1.1.1 lan=10.0.0.5 doc=192.0.2.1 v6=2a00:1450:4001::1")
    fields = dict(part.split("=", 1) for part in out.split())
    assert fields["src"] == fields["dst"] != "8.8.8.8"
    assert _in_doc(fields["src"]) and _in_doc(fields["other"]) and _in_doc(fields["v6"])
    assert fields["lan"] == "10.0.0.5" and fields["doc"] == "192.0.2.1"
    assert Sanitizer().line("x=8.8.8.8") == f"x={fields['src']}"


def test_private_addresses_can_be_mapped_too() -> None:
    out = Sanitizer(keep_private=False).line("lan=10.20.30.40")
    assert out.startswith("lan=10.255.") and out != "lan=10.20.30.40"


def test_local_replacements(tmp_path: Path) -> None:
    rules = tmp_path / "sanitize.local.yaml"
    rules.write_text("literal:\n  - {find: MYDEVICE01, replace: FGT-RANGE}\nregex:\n  - {find: 'sn=\\w+', replace: sn=SERIAL}\n")
    assert Sanitizer.from_file(rules).line('devname="MYDEVICE01" sn=FG100X123') == 'devname="FGT-RANGE" sn=SERIAL'


def test_forbidden_terms(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("fine\nhas Secretname inside\n")
    (tmp_path / "secretname.md").write_text("ok")
    hits = find_forbidden(tmp_path, ["secretname"])
    assert "a.txt:2" in hits and "secretname.md: in the path" in hits
    assert find_forbidden(tmp_path, []) == []
