"""Checks on the pinned SigmaHQ corpus. Skipped until `sigrob fetch` has run."""

from __future__ import annotations

from pathlib import Path

import pytest

from sigma_robustness import corpus
from sigma_robustness.matcher import compile_rule

pytestmark = pytest.mark.corpus


@pytest.fixture(scope="module")
def loaded(archive: Path) -> corpus.Corpus:
    return corpus.load(archive)


def test_every_rule_in_scope_is_supported(loaded: corpus.Corpus) -> None:
    assert len(loaded.rules) == 1414
    for rule in loaded.rules:
        compile_rule(rule.text)


def test_evaluator_reproduces_sigmahq_regression_expectations(loaded: corpus.Corpus) -> None:
    """SigmaHQ states how often each sample must fire its rule; so must we."""
    assert len(loaded.regression) == 134 and not loaded.regression_problems
    for rule in loaded.rules:
        case = loaded.regression.get(rule.rule_id)
        if case is None:
            continue
        hits = sum(compile_rule(rule.text).matches(event) for event in case.events)
        if case.expected_matches is None:
            assert hits >= 1, rule.path
        else:
            assert hits == case.expected_matches, rule.path


def test_evaluator_agrees_with_the_sqlite_backend(archive: Path) -> None:
    pytest.importorskip("sigma.backends.sqlite")
    from sigma_robustness.crosscheck import crosscheck

    result = crosscheck(archive)
    assert result.rules_compared >= 1410
    assert result.verdicts_compared > 200_000
    # SQLite's LIKE folds case for ASCII only. That is the single known
    # difference, so every disagreement must involve a non-ASCII command line.
    for item in result.disagreements:
        assert not str(item["event"].get("CommandLine", "")).isascii(), item
    assert len(result.disagreements) < 20
