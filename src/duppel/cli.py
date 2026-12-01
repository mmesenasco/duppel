"""Command line interface."""

from __future__ import annotations

import argparse
import fnmatch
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
from .score import ScoreError
from .sink import Sink
from .target import TargetError, load_target
from .vendors import VendorError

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
    from .vendors import apply_versions

    apply_versions(corpus)
    return 0


def cmd_check_upstream(args: argparse.Namespace) -> int:
    from .importers import aitads
    from .importers.elastic import check_upstream, checkout_commit, drift_markdown, ensure_checkout, registered_packages

    corpus = _corpus_dir(args)
    packages = registered_packages(corpus)
    parts: list[str] = []
    drifted = False
    if packages:
        checkout = (
            Path(args.checkout)
            if args.checkout
            else ensure_checkout(ROOT / ".upstream" / "elastic-integrations", packages, update=True)
        )
        drifts = check_upstream(checkout, corpus)
        parts.append(drift_markdown(drifts, checkout_commit(checkout)))
        drifted = any(d.any for d in drifts)
    if not args.skip_records:
        line = aitads.check_record(corpus)
        if line:
            parts.append("## Other sources\n\n" + line)
            drifted = True
    report = "\n\n".join(parts) or "no registered sources"
    if args.report:
        Path(args.report).write_text(report + "\n")
    print(report)
    return 1 if drifted else 0


def cmd_import_ait_ads(args: argparse.Namespace) -> int:
    from .importers import aitads

    corpus = _corpus_dir(args)
    if args.archive and args.labels:
        archive, labels = Path(args.archive), Path(args.labels)
    else:
        archive, labels = aitads.fetch(ROOT / ".upstream" / "ait-ads")
    scenarios = list(args.scenario or [])
    if args.registered:
        registered = aitads.load_registry(corpus).get(aitads.SOURCE, {}).get("scenarios", [])
        scenarios = sorted(set(scenarios) | {s["scenario"] for s in registered})
    if not scenarios:
        print("error: name at least one --scenario, or use --registered", file=sys.stderr)
        return 1
    for name in scenarios:
        for ref in aitads.import_scenario(archive, labels, corpus, name, per_phase=args.per_phase, per_rule=args.per_rule):
            print(ref)
    from .vendors import apply_versions

    apply_versions(corpus)
    return 0


def cmd_import_engines(args: argparse.Namespace) -> int:
    from .importers.engines import import_engines
    from .vendors import apply_versions

    corpus = _corpus_dir(args)
    for ref in import_engines(Path(args.output), corpus, per_type=args.per_type):
        print(ref)
    apply_versions(corpus)
    return 0


def cmd_import_labelled(args: argparse.Namespace) -> int:
    from .importers.labelled import import_labelled
    from .vendors import apply_versions

    corpus = _corpus_dir(args)
    for ref in import_labelled(Path(args.output), corpus, prefix=args.prefix, source=args.source):
        print(ref)
    apply_versions(corpus)
    return 0


def cmd_import_windows_runner(args: argparse.Namespace) -> int:
    from .importers.windows_runner import import_windows_runner
    from .vendors import apply_versions

    corpus = _corpus_dir(args)
    redact = [v for name in args.redact_env or [] for v in [os.environ.get(name, "")] if v]
    for ref in import_windows_runner(Path(args.output), corpus, per_set=args.per_set, redact=redact):
        print(ref)
    apply_versions(corpus)
    return 0


def cmd_import_attack_data(args: argparse.Namespace) -> int:
    from .importers import attackdata
    from .vendors import apply_versions

    corpus = _corpus_dir(args)
    checkout = Path(args.checkout) if args.checkout else attackdata.ensure_checkout(ROOT / ".upstream" / "attack_data")
    written, skipped = attackdata.import_attack_data(
        checkout, corpus, since=args.since, max_sets=args.max_sets, per_set=args.per_set
    )
    for ref in written:
        print(ref)
    for item in skipped:
        print(f"skipped: {item}", file=sys.stderr)
    apply_versions(corpus)
    return 0


def cmd_corpus_versions(args: argparse.Namespace) -> int:
    from .vendors import apply_versions, load_vendors

    corpus = _corpus_dir(args)
    if args.write:
        for ref in apply_versions(corpus):
            print(f"updated {ref}")
        return 0
    products = load_vendors(corpus)
    for ref, sample_set in load_corpus(corpus).items():
        product = next((p for p in products.values() if p.matches(sample_set)), None)
        if product:
            print(f"{ref}\t{product.key}\t{sample_set.product_version or '-'}")
    return 0


def _fortios_schema_report(corpus: Path, baseline: str, target: str) -> str:
    from .fortios_schema import compare, compare_markdown, corpus_logids

    sets = [s for s in load_corpus(corpus).values() if s.product == "fortios"]
    extra = [p.read_text(encoding="utf-8") for p in (ROOT / "scenarios").glob("*.yaml")]
    full = [v if v.count(".") >= 2 else f"{v}.0" for v in (baseline, target)]
    return compare_markdown(compare(corpus_logids(sets, extra), full[0], full[1]), full[0], full[1])


def cmd_vendors_check(args: argparse.Namespace) -> int:
    from .vendors import check, check_markdown

    corpus = _corpus_dir(args)
    statuses = check(corpus)
    parts = [check_markdown(statuses)]
    if args.fortios_schema:
        fortios = next((s for s in statuses if s.product.schema == "fortios"), None)
        if fortios and fortios.latest and fortios.newest_covered and fortios.behind:
            parts.append(_fortios_schema_report(corpus, fortios.newest_covered, fortios.latest.cycle))
    report = "\n\n".join(parts)
    if args.report:
        Path(args.report).write_text(report + "\n")
    print(report)
    return 1 if any(s.new_release for s in statuses) else 0


def cmd_vendors_fortios_schema(args: argparse.Namespace) -> int:
    report = _fortios_schema_report(_corpus_dir(args), args.baseline, args.target)
    if args.report:
        Path(args.report).write_text(report + "\n")
    print(report)
    return 0


def cmd_corpus_stats(args: argparse.Namespace) -> int:
    from .stats import corpus_stats, stats_markdown

    stats = corpus_stats(load_corpus(_corpus_dir(args)))
    print(json.dumps([s.as_dict() for s in stats], indent=2) if args.json else stats_markdown(stats))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    from .score import OUTCOMES, score_markdown, score_run

    result = score_run(Path(args.run_dir), Path(args.results) if args.results else None)
    print(json.dumps(result.as_dict(), indent=2) if args.json else score_markdown(result, sets=args.sets))
    fail_on = [o for o in (args.fail_on or "").split(",") if o]
    unknown = [o for o in fail_on if o not in OUTCOMES]
    if unknown:
        print(f"error: unknown outcome {', '.join(unknown)}", file=sys.stderr)
        return 1
    return 4 if any(result.total.counts.get(o, 0) for o in fail_on) else 0


def cmd_scenario_sweep(args: argparse.Namespace) -> int:
    corpus = load_corpus(_corpus_dir(args))
    refs = sorted(r for r in corpus if fnmatch.fnmatchcase(r, args.pattern))
    if not refs:
        print(f"error: no corpus set matches {args.pattern}", file=sys.stderr)
        return 1
    name = args.name or "sweep-" + args.pattern.split("/")[0].replace("*", "all")
    step: dict[str, object] = {"at": "0s", "to": args.to, "sample": args.pattern, "every": args.every}
    if args.mutate:
        step["mutate"] = args.mutate.split(",")
    scenario = {
        "name": name,
        "description": f"Every record of {len(refs)} corpus sets matching {args.pattern}, for coverage runs.",
        "steps": [step],
    }
    print(yaml.safe_dump(scenario, sort_keys=False), end="")
    return 0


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
    x = c.add_parser("versions", help="product and product version of each set, per corpus/vendors.yaml")
    x.add_argument("--write", action="store_true", help="stamp them into sample.yaml")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_corpus_versions)
    x = c.add_parser("stats", help="sets, records, sources and licences per integration")
    x.add_argument("--json", action="store_true")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_corpus_stats)
    x = c.add_parser("check-upstream", help="compare imported sets with the current upstream (exit 1 on drift)")
    x.add_argument("--checkout", help="up-to-date checkout of elastic/integrations")
    x.add_argument("--skip-records", action="store_true", help="do not query data set records (Zenodo)")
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
    x = i.add_parser("engines", help="Suricata and Zeek output from scripts/generate-engines.sh")
    x.add_argument("output", help="the script's output directory")
    x.add_argument("--per-type", type=int, default=200, help="at most this many records per event type or log")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_engines)
    x = i.add_parser("labelled", help="engine output for generated traffic, labelled per timeline step")
    x.add_argument("output", help="directory with timeline.jsonl and the engines' output")
    x.add_argument("--prefix", default="ot", help="set name prefix")
    x.add_argument("--source", default="generated/ot", help="provenance source and registry key")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_labelled)
    x = i.add_parser("windows-runner", help="Windows events from scripts/windows_activity.ps1 on a runner")
    x.add_argument("output", help="the script's output directory")
    x.add_argument("--per-set", type=int, default=200)
    x.add_argument("--redact-env", action="append", help="environment variable whose value is replaced with 'redacted'")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_windows_runner)
    x = i.add_parser("attack-data", help="recent Windows XML event logs from splunk/attack_data (Apache-2.0)")
    x.add_argument("--checkout", help="tree-only checkout of splunk/attack_data with the YAML files")
    x.add_argument("--since", default="2025-01-01", help="tests dated on or after this day")
    x.add_argument("--max-sets", type=int, default=60)
    x.add_argument("--per-set", type=int, default=200)
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_attack_data)
    x = i.add_parser("ait-ads", help="labelled Wazuh alerts from the AIT Alert Data Set (Zenodo, CC BY 4.0)")
    x.add_argument("--scenario", action="append", help="testbed scenario, e.g. russellmitchell; repeat for several")
    x.add_argument("--registered", action="store_true", help="also every scenario in corpus/imports.yaml")
    x.add_argument("--per-phase", type=int, default=300, help="at most this many alerts per attack phase")
    x.add_argument("--per-rule", type=int, default=3, help="background alerts kept per Wazuh rule")
    x.add_argument("--archive", help="local ait_ads.zip (with --labels: no download)")
    x.add_argument("--labels", help="local labels.csv")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_import_ait_ads)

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
    x = s.add_parser("sweep", help="print a scenario that sends every record of the matching sets")
    x.add_argument("pattern", help="corpus set glob, e.g. 'fortinet_fortigate/*'")
    x.add_argument("--to", required=True, help="endpoint name")
    x.add_argument("--every", default="10ms", help="spacing between records")
    x.add_argument("--mutate", help="comma-separated mutations, e.g. truncate,control")
    x.add_argument("--name")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_scenario_sweep)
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

    v = sub.add_parser("vendors", help="vendor releases against the corpus").add_subparsers(dest="vendors_cmd", required=True)
    x = v.add_parser("check", help="newest covered version vs newest release cycle (exit 1 on a new release)")
    x.add_argument("--fortios-schema", action="store_true", help="also compare FortiOS log fields when the corpus is behind")
    x.add_argument("--report", help="also write the Markdown report to this file")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_vendors_check)
    x = v.add_parser("fortios-schema", help="FortiOS log fields of the corpus logids, documented in two versions")
    x.add_argument("--baseline", required=True, help="e.g. 7.4 or 7.4.0")
    x.add_argument("--target", required=True, help="e.g. 8.0")
    x.add_argument("--report")
    x.add_argument("--corpus")
    x.set_defaults(func=cmd_vendors_fortios_schema)

    x = sub.add_parser("score", help="coverage of a run from the receiver's results.jsonl (exit 4 on --fail-on)")
    x.add_argument("run_dir")
    x.add_argument("--results", help="results file (default <run_dir>/results.jsonl)")
    x.add_argument("--sets", action="store_true", help="also one row per corpus set")
    x.add_argument("--json", action="store_true")
    x.add_argument("--fail-on", help="comma-separated outcomes that fail the command, e.g. rejected,unreported")
    x.set_defaults(func=cmd_score)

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
    except (ScenarioError, TargetError, RunError, ScoreError, VendorError, KeyError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
