"""Command-line interface: fetch, evaluate, report, variants."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__, corpus, oracle, report
from .evaluate import RULE_COLUMNS, cmd_payload_pair, evaluate
from .transforms import TRANSFORMS, Tier, make_variant, model_equivalent

SUMMARY = "summary.json"
RULES = "rules.csv"
LIVE = "live_verification.json"
CROSSCHECK = "crosscheck.json"


def _write_json(path: Path, data: object) -> None:
    # Same bytes on every platform, so results can be compared across systems.
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(data, indent=2, sort_keys=False) + "\n")


def cmd_fetch(args: argparse.Namespace) -> int:
    path = corpus.fetch(Path(args.corpus_dir), force=args.force)
    print(f"SigmaHQ {corpus.SIGMA_RELEASE} at commit {corpus.SIGMA_COMMIT}")
    print(f"content digest verified: {corpus.SIGMA_CONTENT_SHA256}")
    print(f"archive: {path.as_posix()}")
    print(f"rules are licensed under the {corpus.SIGMA_LICENSE}: {corpus.SIGMA_LICENSE_URL}")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    live = args.verify == "live"
    if live and not oracle.IS_WINDOWS:
        print("--verify live needs Windows (real shell32, UCRT and cmd.exe)", file=sys.stderr)
        return 2
    result = evaluate(corpus.archive_path(Path(args.corpus_dir)), live=live)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / SUMMARY, result.summary)
    with (out / RULES).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RULE_COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(result.rule_rows)
    if live:
        _write_json(out / LIVE, result.live)
    print(report.render(result.summary))
    print(report.render_live(result.live))
    if not result.ok:
        print("live verification FAILED for some variants; see the JSON output", file=sys.stderr)
        return 1
    if args.expect:
        names = [SUMMARY, RULES, *([LIVE] if live else [])]
        differing = [
            name
            for name in names
            if (out / name).read_bytes() != (Path(args.expect) / name).read_bytes()
        ]
        if differing:
            print(f"results differ from {args.expect}: {', '.join(differing)}", file=sys.stderr)
            return 1
        print(f"Reproduced {args.expect}/ byte for byte: {', '.join(names)}")
    return 0


def cmd_crosscheck(args: argparse.Namespace) -> int:
    try:
        from .crosscheck import crosscheck
    except ImportError:
        print("crosscheck needs pysigma-backend-sqlite (pip install -e .[dev])", file=sys.stderr)
        return 2
    try:
        data = crosscheck(corpus.archive_path(Path(args.corpus_dir))).as_dict()
    except ImportError:
        print("crosscheck needs pysigma-backend-sqlite (pip install -e .[dev])", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / CROSSCHECK, data)
    print(f"reference implementation: {data['reference']}")
    print(f"rules compared: {data['rules_compared']}")
    print(f"rules the reference could not convert or run: {len(data['rules_not_convertible'])}")
    print(f"verdicts compared: {data['verdicts_compared']}")
    print(f"disagreements: {data['disagreements']}")
    print(
        "disagreements on a command line with non-ASCII characters: "
        f"{data['disagreements_with_non_ascii_command_line']}"
    )
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    directory = Path(args.results)
    summary = json.loads((directory / SUMMARY).read_text(encoding="utf-8"))
    if args.rule:
        with (directory / RULES).open(encoding="utf-8", newline="") as handle:
            rows = [r for r in csv.DictReader(handle) if r["rule_id"] == args.rule]
        if not rows:
            print(f"rule {args.rule} is not in the results", file=sys.stderr)
            return 1
        for row in rows:
            print(report.render_rule(row))
        return 0
    print(report.render(summary, markdown=args.markdown))
    live_path = directory / LIVE
    if live_path.exists():
        print(report.render_live(json.loads(live_path.read_text(encoding="utf-8"))))
    return 0


def cmd_variants(args: argparse.Namespace) -> int:
    event = {"CommandLine": args.command_line, "Image": args.image or ""}
    print(f"original        {args.command_line}")
    status = 0
    for transform in TRANSFORMS:
        variant = make_variant(transform, event)
        if variant.command_line is None:
            print(f"{transform.name:<15} not applicable: {variant.reason}")
            continue
        shown = variant.command_line.replace("\t", "<TAB>")
        if transform.tier is Tier.UNVERIFIED:
            verdict = "NOT VERIFIED (depends on the program)"
        else:
            assert model_equivalent(transform, args.command_line, variant.command_line)
            verdict = "equivalent (parser models)"
            if args.live:
                verdict = _live_verdict(transform.tier, args.command_line, variant.command_line)
                status |= "MISMATCH" in verdict
        print(f"{transform.name:<15} {shown}\n{'':<15} -> {verdict}")
    return status


def _live_verdict(tier: Tier, original: str, variant: str) -> str:
    if tier is Tier.ARGV:
        same = oracle.argv_pairs_confirmed([(original, variant)])[(original, variant)]
    else:
        pair = cmd_payload_pair(original, variant)
        same = oracle.cmd_payloads_confirmed([pair])[pair]
    return "equivalent (real Windows parsers)" if same else "MISMATCH on the real parsers"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigrob",
        description="Robustness of Sigma process-creation rules against "
        "parser-verified equivalent command lines.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    fetch = sub.add_parser("fetch", help="download and verify the pinned SigmaHQ corpus")
    fetch.add_argument("--corpus-dir", default=str(corpus.DEFAULT_CORPUS_DIR))
    fetch.add_argument("--force", action="store_true", help="download again")
    fetch.set_defaults(func=cmd_fetch)

    run = sub.add_parser("evaluate", help="run the full evaluation")
    run.add_argument("--corpus-dir", default=str(corpus.DEFAULT_CORPUS_DIR))
    run.add_argument("--out", default="out", help="directory for summary.json and rules.csv")
    run.add_argument(
        "--verify",
        choices=["model", "live"],
        default="model",
        help="model: parser models only (any platform). live: also replay every "
        "verified variant through the real Windows parsers (Windows only).",
    )
    run.add_argument(
        "--expect",
        metavar="DIR",
        help="fail unless the output is byte-identical to the results stored in DIR",
    )
    run.set_defaults(func=cmd_evaluate)

    cross = sub.add_parser("crosscheck", help="compare every verdict with pySigma's SQLite backend")
    cross.add_argument("--corpus-dir", default=str(corpus.DEFAULT_CORPUS_DIR))
    cross.add_argument("--out", default="out")
    cross.set_defaults(func=cmd_crosscheck)

    rep = sub.add_parser("report", help="print the tables of a finished evaluation")
    rep.add_argument("--results", default="results")
    rep.add_argument("--markdown", action="store_true")
    rep.add_argument("--rule", help="show one rule by id, with hardening notes")
    rep.set_defaults(func=cmd_report)

    var = sub.add_parser("variants", help="show the variants of one command line")
    var.add_argument("command_line")
    var.add_argument("--image", help=r"program image, for example C:\Windows\System32\reg.exe")
    var.add_argument("--live", action="store_true", help="check on the real Windows parsers")
    var.set_defaults(func=cmd_variants)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "live", False) and not oracle.IS_WINDOWS:
        print("--live needs Windows", file=sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except corpus.CorpusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
