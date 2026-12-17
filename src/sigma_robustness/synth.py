"""Rule-derived trigger events.

For rules without published sample events, build the smallest event that
satisfies the rule from the rule's own strings. This is a biased input and is
always reported apart from the independent SigmaHQ regression samples: the
command line contains exactly the substrings the rule looks for, so it says
how a rule reacts when its own keywords are rewritten, not how it performs on
a command line somebody actually ran.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import (
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaString,
    SpecialChars,
)

from .matcher import CompiledRule

MAX_CANDIDATES = 64
COMMAND_LINE_FIELDS = {"CommandLine", "ParentCommandLine"}
_IMAGE_OF = {"CommandLine": "Image", "ParentCommandLine": "ParentImage"}
_DEFAULT_DIR = "C:\\Windows\\System32"


@dataclass(frozen=True)
class Need:
    """One positive requirement on a field: literal pieces around wildcards."""

    field: str
    pieces: tuple[str, ...]
    open_start: bool
    open_end: bool
    number: bool = False


def _need(field: str, value: SigmaString) -> Need | None:
    pieces: list[str] = [""]
    for part in value.s:
        if isinstance(part, str):
            pieces[-1] += part
        elif part == SpecialChars.WILDCARD_SINGLE:
            pieces[-1] += "x"
        elif part == SpecialChars.WILDCARD_MULTI:
            pieces.append("")
        else:
            return None
    return Need(field, tuple(p for p in pieces if p), pieces[0] == "", pieces[-1] == "")


def _leaf(field: str, value: Any) -> Iterator[list[Need]]:
    if isinstance(value, SigmaExpansion):
        for alternative in value.values:
            yield from _leaf(field, alternative)
    elif isinstance(value, SigmaString):
        need = _need(field, value)
        if need is not None:
            yield [need]
    elif isinstance(value, SigmaNumber):
        yield [Need(field, (str(value.number),), False, False, number=True)]
    elif isinstance(value, SigmaNull) or (isinstance(value, SigmaExists) and not value.exists):
        yield []
    # Regular expressions and other value types are not synthesised.


def _candidates(node: Any) -> Iterator[list[Need]]:
    if isinstance(node, ConditionAND):
        # Bound each child so that the product stays small on wide rules.
        options = [list(itertools.islice(_candidates(arg), 8)) for arg in node.args]
        for combo in itertools.product(*options):
            yield [need for part in combo for need in part]
    elif isinstance(node, ConditionOR):
        for arg in node.args:
            yield from _candidates(arg)
    elif isinstance(node, ConditionNOT):
        yield []  # filters are not built in; the final check rejects bad candidates
    elif isinstance(node, ConditionFieldEqualsValueExpression):
        yield from _leaf(node.field, node.value)


def _field_value(field: str, needs: list[Need], event: dict[str, Any]) -> Any:
    if needs[0].number and len(needs) == 1:
        text = needs[0].pieces[0]
        return float(text) if "." in text else int(text)
    filler = " " if field in COMMAND_LINE_FIELDS else "x"
    exact = [n for n in needs if not n.open_start and not n.open_end]
    if exact:
        return filler.join(exact[0].pieces)
    starts = [filler.join(n.pieces) for n in needs if not n.open_start]
    ends = [filler.join(n.pieces) for n in needs if not n.open_end]
    middles: list[str] = []
    for need in needs:
        if need.open_start and need.open_end:
            text = filler.join(need.pieces)
            if text and not any(text in other for other in middles):
                middles.append(text)
    start = starts[0] if starts else ""
    end = ends[0] if ends else ""
    if field in COMMAND_LINE_FIELDS:
        if not start:
            # A logged command line starts with the program as it was typed.
            image = str(event.get(_IMAGE_OF[field]) or event.get("OriginalFileName") or "")
            start = image.rsplit("\\", 1)[-1] or "program.exe"
        return " ".join(part for part in [start, *middles, end] if part)
    if not start and (end.startswith("\\") or middles):
        start = _DEFAULT_DIR if end.startswith("\\") or not middles else "C:"
    body = "".join(m if m.startswith("\\") or not start else "\\" + m for m in middles)
    if body and end and not body.endswith("\\") and not end.startswith("\\"):
        body += "\\x"
    return start + body + end


def _build(needs: list[Need]) -> dict[str, Any]:
    grouped: dict[str, list[Need]] = {}
    for need in needs:
        grouped.setdefault(need.field, []).append(need)
    event: dict[str, Any] = {}
    # Images first: command lines borrow their program name.
    for field in sorted(grouped, key=lambda f: (f in COMMAND_LINE_FIELDS, f)):
        event[field] = _field_value(field, grouped[field], event)
    return event


def synthesize(compiled: CompiledRule, limit: int = 4) -> list[dict[str, Any]]:
    """Up to `limit` distinct minimal events, built from the rule's strings, that it matches.

    Several events cover several ways of triggering the same rule (its OR
    branches), in the order the rule lists them.
    """
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for condition in compiled.rule.detection.parsed_condition:
        for needs in itertools.islice(_candidates(condition.parsed), MAX_CANDIDATES):
            if not needs:
                continue
            event = _build(needs)
            key = repr(sorted(event.items()))
            if key in seen:
                continue
            seen.add(key)
            if compiled.matches(event):
                found.append(event)
                if len(found) >= limit:
                    return found
    return found
