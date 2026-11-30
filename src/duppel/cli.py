"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import yaml

from . import __version__
from .corpus import load_corpus, validate_corpus
from .run import RunError, run
from .sanitize import Sanitizer, find_forbidden
from .scenario import ScenarioError, load_scenario, render
from .sink import Sink
from .target import TargetError, load_target

ROOT = Path(os.environ.get("DUPPEL_ROOT", Path.cwd()))


def _corpus_dir(args: argparse.Namespace) -> Path:
    return Path(args.corpus) if getattr(args, "corpus", None) else ROOT / "corpus"


def cmd_corpus_list(args: argparse.Namespace) -> int:
    sets = load_corpus(_corpus_dir(args))
    for ref, s in sets.items():
        if args.integration and s.integration != args.integration:
            continue
        count = sum(1 for _ in s.records())
        print(f"{ref}\t{count}\t{s.provenance.get('license')}\t{s.provenance.get('source')}")
    return 0


def cmd_corpus_validate(args: argparse.Namespace) -> int:
    problems = validate_corpus(_corpus_dir(args))
    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print(f"corpus is valid ({len(load_corpus(_corpus_dir(args)))} sets)")
    return 1 if problems else 0


def cmd_corpus_show(args: argparse.Namespace) -> int:
    s = load_corpus(_corpus_dir(args))[args.set]
    for i, record in enumerate(s.records(), 1):
        if args.limit and i > args.limit:
            break
        print(record)
    return 0


def cmd_import_elastic(args: argparse.Namespace) -> int:
    from .importers.elastic import ensure_checkout, import_packages, registered_packages

    corpus = _corpus_dir(args)
    packages = list(args.package or [])
    if args.registered:
        packages = sorted(set(packages) | set(registered_packages(corpus)))
    if not packages:
        print("error: name at least one --package, or use --registered", file=sys.stderr)
        return 1
    checkout = (
        Path(args.checkout)
        if args.checkout
        else ensure_checkout(ROOT / ".upstream" / "elastic-integrations", packages, update=args.update)
    )
    names = dict(item.split("=", 1) for item in args.rename)
    report = import_packages(checkout, packages, corpus, names, with_reference=not args.no_reference)
    for ref in report.written:
        print(ref)
    for item in report.skipped:
        print(f"skipped: {item}", file=sys.stderr)
    print(
        f"{len(report.written)} sets written from {len(packages)} packages, {len(report.skipped)} files skipped", file=sys.stderr
    )
    return 0


def cmd_check_upstream(args: argparse.Namespace) -> int:
    from .importers.elastic import check_upstream, checkout_commit, drift_markdown, ensure_checkout, registered_packages

    corpus = _corpus_dir(args)
    packages = registered_packages(corpus)
    if not packages:
        print("no registered packages", file=sys.stderr)
        return 0
    checkout = (
        Path(args.checkout)
        if args.checkout
        else ensure_checkout(ROOT / ".upstream" / "elastic-integrations", packages, update=True)
    )
    drifts = check_upstream(checkout, corpus)
    report = drift_markdown(drifts, checkout_commit(checkout))
    if args.report:
        Path(args.report).write_text(report + "\n")
    print(report)
    return 1 if any(d.any for d in drifts) else 0


def cmd_sanitize(args: argparse.Namespace) -> int:
    local = Path(args.rules) if args.rules else ROOT / "sanitize.local.yaml"
    sanitizer = Sanitizer.from_file(local, keep_private=not args.map_private)
    src = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")  # noqa: SIM115
    dst = sys.stdout if args.output == "-" else open(args.output, "w", encoding="utf-8")  # noqa: SIM115
    for line in src:
        dst.write(sanitizer.line(line))
    if args.show_mapping:
        print(json.dumps(sanitizer.mapping, indent=2), file=sys.stderr)
    return 0


def cmd_check_forbidden(args: argparse.Namespace) -> int:
    terms = [t for t in os.environ.get(args.env, "").split(",") if t.strip()]
    if not terms:
        print(f"{args.env} is empty: nothing to check", file=sys.stderr)
        return 0 if not args.require else 1
    hits = find_forbidden(Path(args.path), terms)
    for hit in hits:
        print(f"forbidden term at {hit}", file=sys.stderr)
    return 1 if hits else 0


def cmd_scenario_list(args: argparse.Namespace) -> int:
    for path in sorted((ROOT / "scenarios").glob("*.yaml")):
        sc = load_scenario(path)
        print(
            f"{sc.name}\t{', '.join(sorted(sc.endpoints()))}\t{sc.description.strip().splitlines()[0] if sc.description else ''}"
        )
    return 0


def _scenario_path(name: str) -> Path:
    path = Path(name)
    return path if path.suffix in (".yaml", ".yml") else ROOT / "scenarios" / f"{name}.yaml"


def cmd_scenario_render(args: argparse.Namespace) -> int:
    sc = load_scenario(_scenario_path(args.scenario))
    for msg in render(sc, load_corpus(_corpus_dir(args)), datetime.now(UTC)):
        print(json.dumps({"offset": msg.offset, "to": msg.endpoint, "labels": msg.labels, "payload": msg.payload}))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    sc = load_scenario(_scenario_path(args.scenario))
    target = load_target(Path(args.target))
    result = run(sc, target, load_corpus(_corpus_dir(args)), Path(args.runs), speed=args.speed, dry_run=args.dry_run)
    print(f"{result.sent} sent, {result.failed} failed; manifest in {result.run_dir / 'manifest.jsonl'}")
    if result.failed:
        return 2
    if result.collect_exit not in (None, 0):
        return 3
    return 0


def cmd_sink(args: argparse.Namespace) -> int:
    sink = Sink(Path(args.out), host=args.host, udp=args.udp, tcp=args.tcp, http=args.http).start()
    print(f"sink listening on {args.host}: {sink.ports}; writing {args.out}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sink.stop()
    return 0


def cmd_mock_o365(args: argparse.Namespace) -> int:
    from .mocks import o365

    corpus = load_corpus(_corpus_dir(args))
    sets = [corpus[ref] for ref in args.set] if args.set else [s for s in corpus.values() if s.integration == "o365"]
    config = o365.build_config(sets, tenant=args.tenant)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=1_000_000))
    print(f"records per content type: {o365.summary(sets)}; written {args.out}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="duppel", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("corpus", help="inspect the sample corpus").add_subparsers(dest="sub", required=True)
    x = c.add_parser("list")
    x.add_argument("--integration")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_corpus_list)
    x = c.add_parser("validate")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_corpus_validate)
    x = c.add_parser("check-upstream", help="compare imported sets with the current upstream (exit 1 on drift)")
    x.add_argument("--checkout", help="up-to-date checkout of elastic/integrations")
    x.add_argument("--report", help="also write the Markdown report to this file")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_check_upstream)
    x = c.add_parser("show")
    x.add_argument("set")
    x.add_argument("--limit", type=int, default=0)
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_corpus_show)

    i = sub.add_parser("import", help="import third-party samples").add_subparsers(dest="sub", required=True)
    x = i.add_parser("elastic", help="Elastic integrations pipeline test samples")
    x.add_argument("--package", action="append", help="package name; repeat for several")
    x.add_argument("--registered", action="store_true", help="also every package in corpus/imports.yaml")
    x.add_argument("--update", action="store_true", help="move the cached checkout to the latest upstream commit")
    x.add_argument("--checkout", help="existing checkout of elastic/integrations")
    x.add_argument("--rename", action="append", default=[], help="package=integration")
    x.add_argument("--no-reference", action="store_true", help="do not copy the expected documents")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_elastic)

    x = sub.add_parser("sanitize", help="make a capture safe to publish")
    x.add_argument("input")
    x.add_argument("output")
    x.add_argument("--rules", help="local replacements file (default sanitize.local.yaml)")
    x.add_argument("--map-private", action="store_true", help="also map private addresses")
    x.add_argument("--show-mapping", action="store_true")
    x.set_defaults(func=cmd_sanitize)

    x = sub.add_parser("check-forbidden", help="fail if a forbidden term appears in the tree")
    x.add_argument("--path", default=".")
    x.add_argument("--env", default="DUPPEL_FORBIDDEN", help="environment variable with comma-separated terms")
    x.add_argument("--require", action="store_true", help="fail when the variable is empty")
    x.set_defaults(func=cmd_check_forbidden)

    s = sub.add_parser("scenario", help="scenarios").add_subparsers(dest="sub", required=True)
    s.add_parser("list").set_defaults(func=cmd_scenario_list)
    x = s.add_parser("render", help="print the messages a scenario would send")
    x.add_argument("scenario")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_scenario_render)

    x = sub.add_parser("run", help="send a scenario to a target and write the manifest")
    x.add_argument("scenario")
    x.add_argument("--target", required=True)
    x.add_argument("--runs", default=str(ROOT / "runs"))
    x.add_argument("--speed", type=float, default=1.0, help=">1 compresses time, 0 sends at once")
    x.add_argument("--dry-run", action="store_true")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_run)

    x = sub.add_parser("sink", help="neutral receiver that records everything")
    x.add_argument("--out", default="sink.jsonl")
    x.add_argument("--host", default="0.0.0.0")
    x.add_argument("--udp", type=int, default=5514)
    x.add_argument("--tcp", type=int, default=5514)
    x.add_argument("--http", type=int, default=8088)
    x.set_defaults(func=cmd_sink)

    m = sub.add_parser("mock", help="generate mock server configurations").add_subparsers(dest="sub", required=True)
    x = m.add_parser("o365", help="Office 365 Management Activity API (elastic/stream rules)")
    x.add_argument("--set", action="append", help="corpus sets to serve (default: every o365 set)")
    x.add_argument("--tenant", default="duppel-tenant")
    x.add_argument("--out", default=str(ROOT / "mocks" / "o365" / "config.yml"))
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_mock_o365)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ScenarioError, TargetError, RunError, KeyError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
