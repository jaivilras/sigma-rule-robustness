"""End-to-end run on a tiny corpus written for this test (no SigmaHQ content)."""

from __future__ import annotations

import csv
import json
import zipfile
from pathlib import Path

import pytest

from sigma_robustness import cli, corpus, synth
from sigma_robustness.evaluate import evaluate
from sigma_robustness.matcher import compile_rule

RULE = """
title: {title}
id: {rule_id}
status: test
author: Test Author
level: high
logsource:
    category: process_creation
    product: windows
detection:
{detection}
"""

FRAGILE = RULE.format(
    title="Account added with one literal string",
    rule_id="00000000-0000-4000-8000-000000000001",
    detection="""    selection:
        Image|endswith: '\\net.exe'
        CommandLine|contains: 'user /add'
    condition: selection
regression_tests_path: regression_data/rules/windows/process_creation/fragile/info.yml
""",
)
PER_TOKEN = RULE.format(
    title="Account added, one value per argument",
    rule_id="00000000-0000-4000-8000-000000000002",
    detection="""    selection:
        Image|endswith: '\\net.exe'
        CommandLine|contains|all: ['user', 'add']
    condition: selection
""",
)
IMAGE_ONLY = RULE.format(
    title="Tool seen by image name only",
    rule_id="00000000-0000-4000-8000-000000000003",
    detection="""    selection:
        Image|endswith: '\\tool.exe'
    condition: selection
""",
)
REGEX = RULE.format(
    title="Regular expression only",
    rule_id="00000000-0000-4000-8000-000000000004",
    detection="""    selection:
        CommandLine|re: 'net\\s+user'
    condition: selection
""",
)
OTHER_SOURCE = RULE.format(
    title="Not a process creation rule",
    rule_id="00000000-0000-4000-8000-000000000005",
    detection="""    selection:
        TargetObject|contains: 'x'
    condition: selection
""",
).replace("process_creation", "registry_set")

EVENT = {
    "Event": {
        "System": {"EventID": 1},
        "EventData": {
            "Image": "C:\\Windows\\System32\\net.exe",
            "CommandLine": "net user evil P@ss /add",
        },
    }
}
SECOND_EVENT = {
    "Event": {
        "EventData": {"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net user /add x"}
    }
}


@pytest.fixture
def tiny_corpus(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    archive = tmp_path / corpus.ARCHIVE_NAME
    reg = "regression_data/rules/windows/process_creation/fragile/"
    files = {
        "rules/windows/process_creation/fragile.yml": FRAGILE,
        "rules/windows/process_creation/per_token.yml": PER_TOKEN,
        "rules/windows/process_creation/image_only.yml": IMAGE_ONLY,
        "rules-threat-hunting/windows/process_creation/regex.yml": REGEX,
        "rules/windows/registry/other.yml": OTHER_SOURCE,
        "deprecated/windows/old.yml": FRAGILE,
        reg + "info.yml": "regression_tests_info:\n  - type: evtx\n    match_count: 2\n",
        reg + "00000000-0000-4000-8000-000000000001.json": json.dumps(EVENT)
        + "\n"
        + json.dumps(SECOND_EVENT),
    }
    with zipfile.ZipFile(archive, "w") as zf:
        for name, text in files.items():
            zf.writestr("sigma-test/" + name, text)
    with zipfile.ZipFile(archive) as zf:
        monkeypatch.setattr(corpus, "SIGMA_CONTENT_SHA256", corpus.content_digest(zf))
    return archive


def test_corpus_scope_and_regression_events(tiny_corpus: Path) -> None:
    loaded = corpus.load(tiny_corpus)
    assert loaded.total_rule_files == 5  # deprecated/ is not a maintained rule set
    assert len(loaded.rules) == 4  # the registry rule is out of scope
    case = loaded.regression["00000000-0000-4000-8000-000000000001"]
    assert case.expected_matches == 2
    assert [e["CommandLine"] for e in case.events] == ["net user evil P@ss /add", "net user /add x"]
    assert case.events[0]["EventID"] == 1


def test_tampered_corpus_is_refused(tiny_corpus: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus, "SIGMA_CONTENT_SHA256", "0" * 64)
    with pytest.raises(corpus.CorpusError, match="digest mismatch"):
        corpus.load(tiny_corpus)


def test_synthesis_builds_events_the_rule_matches() -> None:
    compiled = compile_rule(PER_TOKEN)
    events = synth.synthesize(compiled)
    assert events == [
        {"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net.exe user add"}
    ]
    assert synth.synthesize(compile_rule(REGEX)) == []


def test_evaluation_outcomes(tiny_corpus: Path) -> None:
    result = evaluate(tiny_corpus, live=False)
    den = result.summary["denominators"]
    assert den["windows_process_creation_rules"] == 4
    assert den["rules_with_usable_regression_events"] == 1
    assert den["rules_without_any_trigger"] == 1  # the regex rule
    assert den["regression_events_not_matching_their_rule"] == 1  # "user evil P@ss /add"

    rows = {(r["rule_id"][-1], r["input"]): r for r in result.rule_rows}
    fragile = rows[("1", "regression")]
    # "user /add" spans two arguments: any change between or inside them breaks it.
    assert [fragile[c] for c in ("quote-insert", "quote-wrap", "space-pad", "tab-separator")] == [
        "full"
    ] * 4
    assert fragile["option-char"] == "full" and fragile["case-swap"] == "none"
    assert fragile["cmd-caret"] == "not-applicable"

    per_token = rows[("2", "derived")]
    assert per_token["quote-insert"] == "full"  # keywords themselves are split
    assert [per_token[c] for c in ("quote-wrap", "space-pad", "tab-separator")] == ["none"] * 3

    image_only = rows[("3", "derived")]
    assert set(image_only[c] for c in ("quote-insert", "space-pad")) == {"not-applicable"}

    by_class = result.summary["sets"]["derived"]["by_class"]
    assert by_class["space-pad"]["rules_applicable"] == 2
    assert by_class["space-pad"]["rules_evaded_full"] == 1
    assert by_class["quote-insert"]["rules_not_applicable"] == 1
    assert result.live["mode"] == "model-only" and result.ok
    # Every rule in the per-rule output stays attributed to its author and source.
    assert all(
        r["author"] == "Test Author" and r["url"].startswith("https://") for r in rows.values()
    )


def test_normalisation_restores_the_fragile_rule(tiny_corpus: Path) -> None:
    norm = evaluate(tiny_corpus, live=False).summary["sets"]["regression"]["normalisation"]
    assert norm == {
        "event_pairs_with_command_line": 1,
        "event_pairs_still_firing": 1,
        "event_pairs_lost": 0,
        "rules_losing_a_trigger": 0,
    }


def test_cli_evaluate_report_and_variants(
    tiny_corpus: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert cli.main(["evaluate", "--corpus-dir", str(tiny_corpus.parent), "--out", str(out)]) == 0
    assert "Live verification: not run" in capsys.readouterr().out
    with (out / "rules.csv").open(encoding="utf-8", newline="") as handle:
        assert len(list(csv.DictReader(handle))) == 4
    assert not (out / "live_verification.json").exists()

    again = tmp_path / "again"
    rerun = ["evaluate", "--corpus-dir", str(tiny_corpus.parent), "--out", str(again)]
    assert cli.main([*rerun, "--expect", str(out)]) == 0
    assert b"\r" not in (again / "summary.json").read_bytes()
    (out / "rules.csv").write_text("changed", encoding="utf-8")
    assert cli.main([*rerun, "--expect", str(out)]) == 1
    assert "results differ" in capsys.readouterr().err

    out = again
    rule_id = "00000000-0000-4000-8000-000000000001"
    assert cli.main(["report", "--results", str(out), "--rule", rule_id]) == 0
    shown = capsys.readouterr().out
    assert "hardening (space-pad)" in shown and "Test Author" in shown
    assert cli.main(["report", "--results", str(out), "--rule", "missing"]) == 1
    assert cli.main(["report", "--results", str(out), "--markdown"]) == 0
    assert "| space-pad | argv-verified | 1 |" in capsys.readouterr().out

    assert cli.main(["variants", "net.exe user x /add", "--image", "C:\\Windows\\net.exe"]) == 0
    shown = capsys.readouterr().out
    assert 'net.exe u""s""e""r x /""a""d""d' in shown and "NOT VERIFIED" in shown


def test_missing_corpus_is_a_clean_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["evaluate", "--corpus-dir", str(tmp_path), "--out", str(tmp_path)]) == 2
    assert "sigrob fetch" in capsys.readouterr().err
