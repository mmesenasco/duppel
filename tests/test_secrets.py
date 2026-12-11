from __future__ import annotations

from pathlib import Path

from duppel.cli import main
from duppel.secrets import fix, redact, scan

KEY = "AIza" + "SyD" + "x" * 32  # built at run time: no key-shaped literal in the repository


def test_redact_keeps_the_record_around_the_token() -> None:
    text, n = redact(f'{{"uri":"/complete/search?q=&sugkey={KEY}","host":"www.google.com"}}')
    assert n == 1 and text == '{"uri":"/complete/search?q=&sugkey=REDACTED-google-api-key","host":"www.google.com"}'
    jwt_example = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmno"
    assert redact(jwt_example) == (jwt_example, 0)  # example tokens and hashes are left alone


def test_scan_fix_and_cli(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    s = tmp_path / "corpus" / "zeek" / "set"
    s.mkdir(parents=True)
    (s / "http.log").write_text(f'{{"uri":"/x?key={KEY}"}}\n{{"uri":"/y"}}\n')
    (s / "sample.yaml").write_text("description: a key-shaped note is not scanned here\n")
    found = scan([tmp_path / "corpus"])
    assert [(f.path.name, f.line, f.kind) for f in found] == [("http.log", 1, "google-api-key")]
    assert main(["check-secrets", str(tmp_path / "corpus")]) == 1
    assert KEY not in capsys.readouterr().out  # reports where, never what
    assert fix([tmp_path / "corpus"]) == {s / "http.log": 1}
    assert main(["check-secrets", str(tmp_path / "corpus")]) == 0


def test_google_oauth_token() -> None:
    token = "ya" + "29." + "Gl0f" + "x" * 40  # built at run time: no token-shaped literal in the tree
    text, n = redact(f"GET /tax?oauth_token={token} HTTP/1.1")
    assert n == 1 and text == "GET /tax?oauth_token=REDACTED-google-oauth-token HTTP/1.1"
