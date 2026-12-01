# CLAUDE.md — working rules for this repository

## What this is
duppel replays real-format security telemetry (syslog, webhooks, mocked pull APIs) at a receiver and
writes a ground-truth manifest of what it sent. See `README.md` and `docs/`.

## Non-negotiable
- **duppel is receiver-agnostic.** No code, configuration, documentation, test, scenario, commit
  message or branch name may name or describe a specific system that consumes duppel's output, or
  contain its code. Receivers are "the receiver" or "the target". Anything receiver-specific (target
  files, hooks, expectations) lives in the receiver's own repository (`docs/connecting.md`).
- Forbidden terms are not listed here. CI reads them from the `DUPPEL_FORBIDDEN` secret and
  `duppel check-forbidden --require` fails on any hit. Never write them down in the repository, not
  even in a denylist.
- **Scenarios describe what is sent and what it is** (labels), never how a receiver should react.
- **Nothing private goes in.** Lab captures enter the corpus only through `duppel sanitize` plus a
  read-through: no real public IPs, device names, serial numbers, domains, account names or tokens.
  `sanitize.local.yaml` (the real values) is git-ignored and must stay so.
- **No credentials in the corpus or mocks,** not even public or dead ones: `duppel check-secrets`
  must pass; importers' output goes through `duppel check-secrets --fix`.
- **Every corpus set has provenance:** `source`, `license`, `retrieved` (and `url`, `commit` when
  imported). Any licence is acceptable; it must be recorded. Packet captures are never committed.

## Conventions
- Python ≥ 3.12, standard library first; dependencies welcome when they save real work, with their
  licence noted in the PR.
- `ruff format`, `ruff check`, `pytest` and `duppel corpus validate` pass before every push.
- English for code, docs and commit messages.
- Test fixtures use documentation addresses (RFC 5737, RFC 3849).
- Branches `feat/…`, `fix/…`, `docs/…`, `chore/…`; never push to `main`, open a PR.

## Commands
```bash
uv venv -p 3.13 .venv && uv pip install -p .venv/bin/python -e ".[dev]"
.venv/bin/ruff format src tests && .venv/bin/ruff check src tests && .venv/bin/pytest -q
.venv/bin/duppel corpus validate
.venv/bin/duppel corpus check-upstream            # drift against upstream samples (exit 1 on drift)
.venv/bin/duppel import elastic --registered --update && .venv/bin/duppel mock o365
.venv/bin/duppel corpus versions --write && .venv/bin/duppel vendors check   # exit 1 on a new vendor release
.venv/bin/duppel vendors o365-schema               # Office 365 record types vs corpus/o365-record-types.yaml
.venv/bin/duppel check-secrets                     # credential-shaped strings (exit 1); --fix masks them
DUPPEL_FORBIDDEN=... .venv/bin/duppel check-forbidden --require
```
