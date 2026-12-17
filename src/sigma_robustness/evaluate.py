"""The evaluation: which rules stop firing under which transformation class.

The run is deterministic. Everything except the `live_verification` block of
the result is identical on every platform; that block records what the real
Windows parsers said and is only filled in on Windows with `--verify live`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__, corpus, oracle, synth
from .matcher import CompiledRule, UnsupportedRule, compile_rule
from .transforms import (
    TRANSFORMS,
    Evidence,
    Tier,
    argv_evidence,
    make_variant,
)
from .winargs import canonical_command_line, split_cmd_payload

SETS = ("regression", "derived")
SET_LABEL = {
    "regression": "SigmaHQ regression samples (independent of this tool)",
    "derived": "events built from the rule's own strings (biased)",
}


@dataclass
class Trial:
    """One trigger event of one rule under one transformation class."""

    transform: str
    reason: str
    variant: str | None = None
    evaded: bool = False


@dataclass
class Trigger:
    event: dict[str, Any]
    evidence: Evidence
    trials: list[Trial] = field(default_factory=list)
    # Does the rule still fire when the log pipeline re-serialises argv?
    fires_normalised: bool | None = None


@dataclass
class RuleRun:
    rule: corpus.RuleFile
    compiled: CompiledRule
    triggers: dict[str, list[Trigger]] = field(default_factory=dict)
    regression_baseline_misses: int = 0


def _with_command_line(event: dict[str, Any], command_line: str) -> dict[str, Any]:
    changed = dict(event)
    changed["CommandLine"] = command_line
    return changed


def _trigger(compiled: CompiledRule, event: dict[str, Any]) -> Trigger:
    trigger = Trigger(event, argv_evidence(event))
    command_line = event.get("CommandLine")
    if isinstance(command_line, str) and command_line.strip():
        normalised = _with_command_line(event, canonical_command_line(command_line))
        trigger.fires_normalised = compiled.matches(normalised)
    for transform in TRANSFORMS:
        variant = make_variant(transform, event)
        trial = Trial(transform.name, variant.reason, variant.command_line)
        if variant.command_line is not None:
            trial.evaded = not compiled.matches(_with_command_line(event, variant.command_line))
        trigger.trials.append(trial)
    return trigger


def run_rules(loaded: corpus.Corpus) -> tuple[list[RuleRun], dict[str, str]]:
    runs: list[RuleRun] = []
    unsupported: dict[str, str] = {}
    for rule in loaded.rules:
        try:
            compiled = compile_rule(rule.text)
        except UnsupportedRule as exc:
            unsupported[rule.rule_id] = str(exc)
            continue
        run = RuleRun(rule, compiled)
        case = loaded.regression.get(rule.rule_id)
        if case is not None:
            hits = [dict(e) for e in case.events if compiled.matches(e)]
            run.regression_baseline_misses = len(case.events) - len(hits)
            run.triggers["regression"] = [_trigger(compiled, e) for e in hits]
        run.triggers["derived"] = [_trigger(compiled, e) for e in synth.synthesize(compiled)]
        runs.append(run)
    return runs, unsupported


# --- aggregation -------------------------------------------------------------


def _rule_outcome(triggers: Iterable[Trigger], transform: str) -> tuple[str, Counter[str]]:
    """full / partial / none / not-applicable for one rule and class."""
    applicable = evaded = 0
    reasons: Counter[str] = Counter()
    for trigger in triggers:
        trial = next(t for t in trigger.trials if t.transform == transform)
        if trial.variant is None:
            reasons[trial.reason] += 1
            continue
        applicable += 1
        evaded += trial.evaded
    if applicable == 0:
        return "not-applicable", reasons
    if evaded == 0:
        return "none", reasons
    return ("full" if evaded == applicable else "partial"), reasons


def _class_table(
    runs: list[RuleRun], set_name: str, keep: Callable[[Trigger], bool]
) -> dict[str, dict[str, Any]]:
    table: dict[str, dict[str, Any]] = {}
    for transform in TRANSFORMS:
        counts: Counter[str] = Counter()
        reasons: Counter[str] = Counter()
        pairs = pairs_evaded = 0
        for run in runs:
            triggers = [t for t in run.triggers.get(set_name, []) if keep(t)]
            if not triggers:
                continue
            outcome, why = _rule_outcome(triggers, transform.name)
            counts[outcome] += 1
            reasons.update(why)
            for trigger in triggers:
                trial = next(t for t in trigger.trials if t.transform == transform.name)
                if trial.variant is not None:
                    pairs += 1
                    pairs_evaded += trial.evaded
        applicable = counts["full"] + counts["partial"] + counts["none"]
        table[transform.name] = {
            "tier": transform.tier.value,
            "rules_with_trigger": sum(counts.values()),
            "rules_applicable": applicable,
            "rules_not_applicable": counts["not-applicable"],
            "rules_evaded_full": counts["full"],
            "rules_evaded_partial": counts["partial"],
            "rules_not_evaded": counts["none"],
            "event_pairs_applicable": pairs,
            "event_pairs_evaded": pairs_evaded,
            "not_applicable_reasons": dict(sorted(reasons.items())),
        }
    return table


def _any_argv_evasion(run: RuleRun, set_name: str) -> str:
    """Worst outcome of a rule over the four argv-verified classes."""
    outcomes = {
        _rule_outcome(run.triggers.get(set_name, []), t.name)[0]
        for t in TRANSFORMS
        if t.tier is Tier.ARGV
    }
    for outcome in ("full", "partial", "none"):
        if outcome in outcomes:
            return outcome
    return "not-applicable"


def _normalisation(runs: list[RuleRun], set_name: str) -> dict[str, int]:
    pairs = still = 0
    rules_lost: set[str] = set()
    for run in runs:
        for trigger in run.triggers.get(set_name, []):
            if trigger.fires_normalised is None:
                continue
            pairs += 1
            still += trigger.fires_normalised
            if not trigger.fires_normalised:
                rules_lost.add(run.rule.rule_id)
    return {
        "event_pairs_with_command_line": pairs,
        "event_pairs_still_firing": still,
        "event_pairs_lost": pairs - still,
        "rules_losing_a_trigger": len(rules_lost),
    }


def _set_summary(runs: list[RuleRun], set_name: str) -> dict[str, Any]:
    with_trigger = [r for r in runs if r.triggers.get(set_name)]
    reads_cmdline = [
        r for r in with_trigger if any(t.fires_normalised is not None for t in r.triggers[set_name])
    ]
    worst = Counter(_any_argv_evasion(r, set_name) for r in with_trigger)
    return {
        "description": SET_LABEL[set_name],
        "rules_with_trigger": len(with_trigger),
        "trigger_events": sum(len(r.triggers[set_name]) for r in with_trigger),
        "rules_whose_trigger_has_a_command_line": len(reads_cmdline),
        "any_argv_verified_class": {
            "rules_evaded_full": worst["full"],
            "rules_evaded_partial": worst["partial"],
            "rules_not_evaded": worst["none"],
            "rules_not_applicable": worst["not-applicable"],
        },
        "by_class": _class_table(runs, set_name, lambda _t: True),
        "by_class_confirmed_programs": _class_table(
            runs, set_name, lambda t: t.evidence is Evidence.CONFIRMED
        ),
        "normalisation": _normalisation(runs, set_name),
    }


def _agreement(runs: list[RuleRun]) -> dict[str, dict[str, int]]:
    """On rules that have both inputs, do the two inputs give the same verdict?"""
    out: dict[str, dict[str, int]] = {}
    for transform in TRANSFORMS:
        both = same = 0
        for run in runs:
            if not run.triggers.get("regression") or not run.triggers.get("derived"):
                continue
            a = _rule_outcome(run.triggers["regression"], transform.name)[0]
            b = _rule_outcome(run.triggers["derived"], transform.name)[0]
            if "not-applicable" in (a, b):
                continue
            both += 1
            same += (a == "none") == (b == "none")
        out[transform.name] = {"rules_compared": both, "same_verdict": same}
    return out


HARDENING = {
    "quote-insert": "Keywords are split by empty quote pairs. Match on a command line "
    "re-serialised from argv, or anchor on Image/OriginalFileName plus telemetry the "
    "caller does not control.",
    "quote-wrap": "A keyword is only matched together with the space next to it. Drop the "
    "space from the value or match on a command line re-serialised from argv.",
    "space-pad": "A value spans several arguments with single spaces. Split it into one "
    "`contains|all` item per argument.",
    "tab-separator": "A value relies on a space as separator. Split it into one "
    "`contains|all` item per argument or normalise whitespace before matching.",
    "cmd-caret": "cmd.exe removes carets before running the payload. Match on the child "
    "process the payload starts instead of the cmd.exe command line.",
    "cmd-envvar": "cmd.exe expands variables before running the payload. Match on the child "
    "process the payload starts instead of the cmd.exe command line.",
    "option-char": "Not verified here. If the program accepts both option characters, use "
    "the `windash` modifier.",
    "case-swap": "Not verified here. The rule compares case-sensitively (regular expression "
    "without the `i` flag, or `cased`).",
}


RULE_COLUMNS = [
    "rule_id",
    "title",
    "author",
    "level",
    "url",
    "input",
    "trigger_events",
    *(t.name for t in TRANSFORMS),
]


def _rule_rows(run: RuleRun) -> list[dict[str, str]]:
    """One row per rule and input set; title, author and link keep the rule attributed."""
    rows = []
    for set_name in SETS:
        triggers = run.triggers.get(set_name, [])
        if not triggers:
            continue
        row = {
            "rule_id": run.rule.rule_id,
            "title": run.rule.title,
            "author": run.rule.author,
            "level": run.rule.level,
            "url": run.rule.url,
            "input": set_name,
            "trigger_events": str(len(triggers)),
        }
        for transform in TRANSFORMS:
            row[transform.name] = _rule_outcome(triggers, transform.name)[0]
        rows.append(row)
    return rows


# --- live verification -------------------------------------------------------


def _verified_pairs(runs: list[RuleRun]) -> dict[Tier, set[tuple[str, str]]]:
    pairs: dict[Tier, set[tuple[str, str]]] = {Tier.ARGV: set(), Tier.CMD: set()}
    tier_of = {t.name: t.tier for t in TRANSFORMS}
    for run in runs:
        for triggers in run.triggers.values():
            for trigger in triggers:
                for trial in trigger.trials:
                    tier = tier_of[trial.transform]
                    if trial.variant is not None and tier in pairs:
                        pairs[tier].add((str(trigger.event["CommandLine"]), trial.variant))
    return pairs


def cmd_payload_pair(original: str, variant: str) -> tuple[str, str]:
    """The /c payload of a cmd.exe command line and of its rewritten form."""
    split = split_cmd_payload(original)
    assert split is not None
    end = len(variant) - len(split.close_quote)
    return split.payload, variant[len(split.head) + len(split.open_quote) : end]


def live_verification(runs: list[RuleRun]) -> dict[str, Any]:
    """Replay every verified-tier variant of the run through the real parsers."""
    pairs = _verified_pairs(runs)
    argv_pairs = sorted(pairs[Tier.ARGV])
    failures: list[dict[str, str]] = []
    for pair, confirmed in oracle.argv_pairs_confirmed(argv_pairs).items():
        if not confirmed:
            failures.append({"tier": Tier.ARGV.value, "original": pair[0], "variant": pair[1]})

    cmd_pairs = sorted(pairs[Tier.CMD])
    payloads = {pair: cmd_payload_pair(*pair) for pair in cmd_pairs}
    confirmed_payloads = oracle.cmd_payloads_confirmed(payloads.values())
    for pair, payload_pair in payloads.items():
        if not confirmed_payloads[payload_pair]:
            failures.append({"tier": Tier.CMD.value, "original": pair[0], "variant": pair[1]})
    with oracle.probe_dir() as directory:
        command_position = oracle.cmd_runs_careted_command(directory)
    return {
        "mode": "live",
        "argv_variants_checked": len(argv_pairs),
        "argv_variants_confirmed": len(argv_pairs)
        - sum(f["tier"] == Tier.ARGV.value for f in failures),
        "argv_parsers": [
            "shell32 CommandLineToArgvW (in process, literal strings)",
            "UCRT startup code (probe process, content-free skeletons)",
        ],
        "cmd_variants_checked": len(cmd_pairs),
        "cmd_variants_confirmed": len(cmd_pairs)
        - sum(f["tier"] == Tier.CMD.value for f in failures),
        "cmd_caret_in_command_position": command_position,
        "failures": failures,
    }


@dataclass
class Evaluation:
    summary: dict[str, Any]
    rule_rows: list[dict[str, str]]
    live: dict[str, Any]

    @property
    def ok(self) -> bool:
        return not self.live.get("failures")


def evaluate(archive: Path, *, live: bool) -> Evaluation:
    loaded = corpus.load(archive)
    runs, unsupported = run_rules(loaded)
    regression_referenced = sum(1 for r in loaded.rules if r.regression_tests_path)
    summary: dict[str, Any] = {
        "tool_version": __version__,
        "corpus": {
            "repository": corpus.SIGMA_REPO,
            "release": corpus.SIGMA_RELEASE,
            "commit": corpus.SIGMA_COMMIT,
            "content_sha256": corpus.SIGMA_CONTENT_SHA256,
            "license": corpus.SIGMA_LICENSE,
            "license_url": corpus.SIGMA_LICENSE_URL,
        },
        "denominators": {
            "rule_files_in_maintained_rule_sets": loaded.total_rule_files,
            "windows_process_creation_rules": len(loaded.rules),
            "rules_evaluated": len(runs),
            "rules_unsupported_by_evaluator": len(unsupported),
            "rules_referencing_regression_data": regression_referenced,
            "rules_with_usable_regression_events": len(loaded.regression),
            "regression_events_not_matching_their_rule": sum(
                r.regression_baseline_misses for r in runs
            ),
            "rules_without_derived_event": sum(1 for r in runs if not r.triggers.get("derived")),
            "rules_without_any_trigger": len(unsupported)
            + sum(1 for r in runs if not any(r.triggers.get(name) for name in SETS)),
        },
        "transforms": [
            {"name": t.name, "tier": t.tier.value, "summary": t.summary} for t in TRANSFORMS
        ],
        "sets": {name: _set_summary(runs, name) for name in SETS},
        "regression_vs_derived_agreement": _agreement(runs),
        "unsupported_rules": dict(sorted(unsupported.items())),
        "regression_problems": dict(sorted(loaded.regression_problems.items())),
    }
    rows = [row for run in sorted(runs, key=lambda r: r.rule.rule_id) for row in _rule_rows(run)]
    verification = (
        live_verification(runs)
        if live
        else {"mode": "model-only", "note": "real Windows parsers not consulted in this run"}
    )
    return Evaluation(summary, rows, verification)
