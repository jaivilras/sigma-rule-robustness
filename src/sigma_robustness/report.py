"""Plain-text and Markdown rendering of an evaluation summary."""

from __future__ import annotations

from typing import Any

from .evaluate import HARDENING, SETS


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def _table(headers: list[str], rows: list[list[str]], markdown: bool) -> list[str]:
    if markdown:
        lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        return lines
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]

    def fmt(row: list[str]) -> str:
        rest = [c.rjust(w) for c, w in zip(row[1:], widths[1:], strict=True)]
        cells = [row[0].ljust(widths[0]), *rest]
        return "  ".join(cells).rstrip()

    return [fmt(headers), "  ".join("-" * w for w in widths), *(fmt(r) for r in rows)]


def class_rows(table: dict[str, dict[str, Any]], scope: int) -> list[list[str]]:
    rows = []
    for name, row in table.items():
        evaded = row["rules_evaded_full"] + row["rules_evaded_partial"]
        applicable = row["rules_applicable"]
        rows.append(
            [
                name,
                row["tier"],
                str(applicable),
                str(row["rules_evaded_full"]),
                str(row["rules_evaded_partial"]),
                pct(evaded, applicable),
                pct(evaded, scope),
            ]
        )
    return rows


CLASS_HEADERS = [
    "class",
    "tier",
    "applicable rules",
    "evaded (all triggers)",
    "evaded (some)",
    "% of applicable",
    "% of all in scope",
]


def render(summary: dict[str, Any], *, markdown: bool = False) -> str:
    den = summary["denominators"]
    scope = den["windows_process_creation_rules"]
    corpus = summary["corpus"]
    out: list[str] = []

    def heading(text: str) -> None:
        out.extend(["", f"### {text}" if markdown else text.upper(), ""])

    out.append(f"SigmaHQ {corpus['release']} (commit {corpus['commit'][:12]}), {corpus['license']}")
    heading("Denominators")
    out.extend(
        _table(
            ["quantity", "rules"],
            [
                ["rule files in rules/, rules-emerging-threats/, rules-threat-hunting/",
                 str(den["rule_files_in_maintained_rule_sets"])],
                ["in scope: Windows process_creation rules", str(scope)],
                ["evaluated (parsed by pySigma and supported)", str(den["rules_evaluated"])],
                ["with SigmaHQ regression events that fire the rule",
                 str(summary["sets"]["regression"]["rules_with_trigger"])],
                ["with an event derived from the rule itself",
                 str(summary["sets"]["derived"]["rules_with_trigger"])],
                ["no trigger event of either kind",
                 str(den["rules_without_any_trigger"])],
            ],
            markdown,
        )
    )  # fmt: skip
    for name in SETS:
        data = summary["sets"][name]
        heading(f"Input: {data['description']}")
        worst = data["any_argv_verified_class"]
        evaded = worst["rules_evaded_full"] + worst["rules_evaded_partial"]
        applicable = evaded + worst["rules_not_evaded"]
        out.append(
            f"{data['rules_with_trigger']} rules, {data['trigger_events']} trigger events. "
            f"Evaded by at least one argv-verified class: {evaded} of {applicable} applicable "
            f"rules ({pct(evaded, applicable)}), which is {pct(evaded, scope)} of the "
            f"{scope} rules in scope."
        )
        out.append("")
        out.extend(_table(CLASS_HEADERS, class_rows(data["by_class"], scope), markdown))
        confirmed = {
            name: row
            for name, row in data["by_class_confirmed_programs"].items()
            if row["tier"] == "argv-verified"
        }
        out.append("")
        out.append(
            "Same classes, only trigger events whose program has published per-binary "
            "evidence of accepting quote insertion:"
        )
        out.append("")
        out.extend(_table(CLASS_HEADERS, class_rows(confirmed, scope), markdown))
        norm = data["normalisation"]
        out.append("")
        out.append(
            "Matching on a command line re-serialised from argv: "
            f"{norm['event_pairs_still_firing']} of {norm['event_pairs_with_command_line']} "
            f"rule/event pairs still fire ({norm['event_pairs_lost']} lost, in "
            f"{norm['rules_losing_a_trigger']} rules)."
        )
    heading("Do the two inputs agree (rules that have both)")
    out.extend(
        _table(
            ["class", "rules compared", "same verdict"],
            [
                [name, str(row["rules_compared"]), str(row["same_verdict"])]
                for name, row in summary["regression_vs_derived_agreement"].items()
            ],
            markdown,
        )
    )
    return "\n".join(out).strip() + "\n"


def render_live(live: dict[str, Any]) -> str:
    if live.get("mode") != "live":
        return "Live verification: not run (real Windows parsers not consulted).\n"
    return (
        "Live verification against the real Windows parsers:\n"
        f"  argv-verified variants confirmed: {live['argv_variants_confirmed']} of "
        f"{live['argv_variants_checked']}\n"
        f"  cmd-verified variants confirmed:  {live['cmd_variants_confirmed']} of "
        f"{live['cmd_variants_checked']}\n"
        f"  carets in command position still start the program: "
        f"{live['cmd_caret_in_command_position']}\n"
    )


def render_rule(row: dict[str, str]) -> str:
    lines = [
        f"{row['title']}",
        f"  id {row['rule_id']}  level {row['level']}  author {row['author']}",
        f"  {row['url']}",
        f"  input: {row['input']} ({row['trigger_events']} trigger events)",
    ]
    fragile = []
    for name in HARDENING:
        outcome = row.get(name, "")
        lines.append(f"    {name:<14} {outcome}")
        if outcome in ("full", "partial"):
            fragile.append(name)
    for name in fragile:
        lines.append(f"  hardening ({name}): {HARDENING[name]}")
    return "\n".join(lines) + "\n"
