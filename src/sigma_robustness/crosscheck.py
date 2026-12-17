"""Differential check of the evaluator against pySigma's SQLite backend.

The SQLite backend is an independent path from a rule to a verdict: pySigma
turns the rule into SQL and SQLite decides. Every verdict the evaluation
relies on (trigger events, their variants, their normalised forms) is
recomputed that way and compared with this project's evaluator, together with
every rule against every SigmaHQ regression event.

Needs the optional `pysigma-backend-sqlite` package (installed by `.[dev]`).
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import corpus
from .evaluate import RuleRun, run_rules
from .winargs import canonical_command_line

TABLE = "logs"


@dataclass
class CrossCheck:
    rules_compared: int = 0
    rules_not_convertible: dict[str, str] = field(default_factory=dict)
    verdicts_compared: int = 0
    disagreements: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "reference": "pySigma SQLite backend",
            "rules_compared": self.rules_compared,
            "rules_not_convertible": dict(sorted(self.rules_not_convertible.items())),
            "verdicts_compared": self.verdicts_compared,
            "disagreements": len(self.disagreements),
            "disagreement_examples": [
                {
                    "rule_id": d["rule_id"],
                    "title": d["title"],
                    "this_tool": d["this_tool"],
                    "sqlite_backend": d["sqlite_backend"],
                    "command_line": d["event"].get("CommandLine"),
                }
                for d in self.disagreements[:20]
            ],
            "disagreements_with_non_ascii_command_line": sum(
                not str(d["event"].get("CommandLine", "")).isascii() for d in self.disagreements
            ),
        }


def _regexp(pattern: str, value: Any) -> bool:
    return value is not None and re.search(pattern, str(value)) is not None


def _events_of(run: RuleRun) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for triggers in run.triggers.values():
        for trigger in triggers:
            events.append(trigger.event)
            command_line = trigger.event.get("CommandLine")
            if isinstance(command_line, str) and command_line.strip():
                normalised = canonical_command_line(command_line)
                events.append({**trigger.event, "CommandLine": normalised})
            events.extend(
                {**trigger.event, "CommandLine": trial.variant}
                for trial in trigger.trials
                if trial.variant is not None
            )
    return events


def crosscheck(archive: Path) -> CrossCheck:
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError

    loaded = corpus.load(archive)
    runs, _ = run_rules(loaded)
    shared = [dict(e) for case in loaded.regression.values() for e in case.events]

    rows: dict[str, int] = {}
    stored: list[dict[str, Any]] = []

    def row_id(event: dict[str, Any]) -> int:
        key = json.dumps(event, sort_keys=True, default=str)
        if key not in rows:
            rows[key] = len(stored) + 1
            stored.append(event)
        return rows[key]

    shared_ids = [row_id(e) for e in shared]
    per_rule = {run.rule.rule_id: [row_id(e) for e in _events_of(run)] for run in runs}

    columns = sorted({name for event in stored for name in event} | {"CommandLine", "Image"})
    db = sqlite3.connect(":memory:")
    db.create_function("REGEXP", 2, _regexp, deterministic=True)
    # Sigma compares strings case-insensitively unless a rule says otherwise.
    db.execute(
        f"CREATE TABLE {TABLE} (id INTEGER PRIMARY KEY, "
        + ", ".join(f'"{c}" TEXT COLLATE NOCASE' for c in columns)
        + ")"
    )
    db.execute("PRAGMA case_sensitive_like = OFF")
    placeholders = ", ".join("?" for _ in columns)
    db.executemany(
        f"INSERT INTO {TABLE} VALUES (?, {placeholders})",
        [
            (i, *(None if (v := e.get(c)) is None else str(v) for c in columns))
            for i, e in enumerate(stored, start=1)
        ],
    )

    backend = sqliteBackend()
    result = CrossCheck()
    prefix = f"SELECT * FROM {TABLE} WHERE "
    for run in runs:
        rule_id = run.rule.rule_id
        try:
            queries = backend.convert(SigmaCollection.from_yaml(run.rule.text))
        except SigmaError as exc:
            result.rules_not_convertible[rule_id] = type(exc).__name__
            continue
        if len(queries) != 1 or not queries[0].startswith(prefix):
            result.rules_not_convertible[rule_id] = "unexpected query shape"
            continue
        ids = sorted(set(per_rule[rule_id]) | set(shared_ids))
        db.execute("CREATE TEMP TABLE wanted (id INTEGER PRIMARY KEY)")
        db.executemany("INSERT INTO wanted VALUES (?)", [(i,) for i in ids])
        sql = (
            f"SELECT id FROM {TABLE} WHERE id IN (SELECT id FROM wanted) "
            f"AND ({queries[0][len(prefix) :]})"
        )
        try:
            reference = {row[0] for row in db.execute(sql)}
        except sqlite3.Error as exc:
            result.rules_not_convertible[rule_id] = f"SQLite: {type(exc).__name__}"
            continue
        finally:
            db.execute("DROP TABLE wanted")
        result.rules_compared += 1
        for i in ids:
            mine = run.compiled.matches(stored[i - 1])
            result.verdicts_compared += 1
            if mine != (i in reference):
                result.disagreements.append(
                    {
                        "rule_id": rule_id,
                        "title": run.rule.title,
                        "this_tool": mine,
                        "sqlite_backend": i in reference,
                        "event": stored[i - 1],
                    }
                )
    return result


def disagreement_rules(result: CrossCheck) -> Counter[str]:
    return Counter(d["rule_id"] for d in result.disagreements)
