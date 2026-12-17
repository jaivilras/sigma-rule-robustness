"""In-memory evaluation of Sigma rules against flat events.

Rule parsing, modifier expansion (contains, all, windash, base64offset, ...)
and condition parsing are delegated to pySigma, the reference implementation.
This module only interprets the resulting condition tree against one event.

Semantics implemented here, and checked in tests against SigmaHQ's own
regression samples and against pySigma's SQLite backend:

* plain string values compare case-insensitively; `cased` values and regular
  expressions compare case-sensitively (regex flags i, m, s are honoured);
* `*` and `?` wildcards match any run of characters and any single character;
* a comparison on a field the event does not carry is false, so its negation
  is true; `null` matches a missing or null field.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

Event = Mapping[str, Any]
Predicate = Callable[[Event], bool]


class UnsupportedRule(Exception):
    """The rule uses a construct this evaluator does not implement."""


@dataclass(frozen=True)
class CompiledRule:
    rule: SigmaRule
    predicate: Predicate
    fields: frozenset[str]

    def matches(self, event: Event) -> bool:
        return self.predicate(event)


def sigma_string_regex(value: SigmaString) -> re.Pattern[str]:
    parts: list[str] = []
    for part in value.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise UnsupportedRule(f"string part {part!r}")
    flags = re.DOTALL
    if not isinstance(value, SigmaCasedString):
        flags |= re.IGNORECASE
    return re.compile("".join(parts), flags)


def _regex(value: SigmaRegularExpression) -> re.Pattern[str]:
    flags = 0
    for flag in value.flags:
        if flag == SigmaRegularExpressionFlag.IGNORECASE:
            flags |= re.IGNORECASE
        elif flag == SigmaRegularExpressionFlag.MULTILINE:
            flags |= re.MULTILINE
        elif flag == SigmaRegularExpressionFlag.DOTALL:
            flags |= re.DOTALL
    source = value.regexp
    pattern = source if isinstance(source, str) else str(source)
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise UnsupportedRule(f"regular expression not valid for Python re: {exc}") from exc


def _text(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return "true" if raw else "false"
    return str(raw)


def _number(raw: Any) -> float | None:
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


_COMPARE: dict[str, Callable[[float, float], bool]] = {
    "LT": lambda a, b: a < b,
    "LTE": lambda a, b: a <= b,
    "GT": lambda a, b: a > b,
    "GTE": lambda a, b: a >= b,
    "NEQ": lambda a, b: a != b,
}


def _value_test(value: Any) -> Callable[[Any, Event], bool]:
    """Build a test of one raw field value (never called for a missing field)."""
    if isinstance(value, SigmaExpansion):
        # windash and similar modifiers expand one value into alternatives.
        tests = [_value_test(v) for v in value.values]
        return lambda raw, e: any(t(raw, e) for t in tests)
    if isinstance(value, SigmaString):
        pattern = sigma_string_regex(value)
        return lambda raw, _e: (s := _text(raw)) is not None and pattern.fullmatch(s) is not None
    if isinstance(value, SigmaRegularExpression):
        rx = _regex(value)
        return lambda raw, _e: (s := _text(raw)) is not None and rx.search(s) is not None
    if isinstance(value, SigmaNumber):
        number = float(value.number)
        return lambda raw, _e: _number(raw) == number
    if isinstance(value, SigmaBool):
        wanted = "true" if value.boolean else "false"
        return lambda raw, _e: (s := _text(raw)) is not None and s.lower() == wanted
    if isinstance(value, SigmaCompareExpression):
        op = _COMPARE[value.op.name]
        bound = float(value.number.number)
        return lambda raw, _e: (n := _number(raw)) is not None and op(n, bound)
    if isinstance(value, SigmaCIDRExpression):
        network = ipaddress.ip_network(value.cidr, strict=False)

        def in_network(raw: Any, _e: Event) -> bool:
            try:
                return ipaddress.ip_address(str(raw)) in network
            except ValueError:
                return False

        return in_network
    if isinstance(value, SigmaFieldReference):
        other = value.field
        return lambda raw, e: (
            other in e
            and (a := _text(raw)) is not None
            and (b := _text(e[other])) is not None
            and a.lower() == b.lower()
        )
    raise UnsupportedRule(f"value type {type(value).__name__}")


def _compile(node: Any, fields: set[str]) -> Predicate:
    if isinstance(node, ConditionAND):
        children = [_compile(arg, fields) for arg in node.args]
        return lambda e: all(child(e) for child in children)
    if isinstance(node, ConditionOR):
        children = [_compile(arg, fields) for arg in node.args]
        return lambda e: any(child(e) for child in children)
    if isinstance(node, ConditionNOT):
        child = _compile(node.args[0], fields)
        return lambda e: not child(e)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        name = node.field
        value = node.value
        fields.add(name)
        if isinstance(value, SigmaNull):
            return lambda e: e.get(name) is None
        if isinstance(value, SigmaExists):
            wanted = bool(value.exists)
            return lambda e: (name in e) == wanted
        test = _value_test(value)
        return lambda e: name in e and test(e[name], e)
    if isinstance(node, ConditionValueExpression):
        # Keyword search: the value may appear in any field.
        value = node.value
        if isinstance(value, SigmaExpansion):
            alternatives = [_compile(ConditionValueExpression(v), fields) for v in value.values]
            return lambda e: any(alt(e) for alt in alternatives)
        if isinstance(value, SigmaString):
            # Keywords are substring searches unless the author wrote wildcards.
            pattern = sigma_string_regex(value)
            return lambda e: any(
                (s := _text(v)) is not None and pattern.search(s) is not None for v in e.values()
            )
        test = _value_test(value)
        return lambda e: any(test(v, e) for v in e.values())
    raise UnsupportedRule(f"condition node {type(node).__name__}")


def compile_rule(text: str) -> CompiledRule:
    """Parse a rule with pySigma and compile its condition to a predicate."""
    try:
        rule = SigmaRule.from_yaml(text)
        conditions = [cond.parsed for cond in rule.detection.parsed_condition]
    except SigmaError as exc:
        raise UnsupportedRule(f"pySigma rejected the rule: {type(exc).__name__}") from exc
    if not conditions:
        raise UnsupportedRule("rule has no condition")
    fields: set[str] = set()
    predicates = [_compile(cond, fields) for cond in conditions]
    # Several conditions in one rule are alternatives.
    return CompiledRule(rule, lambda e: any(p(e) for p in predicates), frozenset(fields))
