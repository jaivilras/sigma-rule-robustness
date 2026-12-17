from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sigma_robustness import winargs as w

# Characters that matter to the parsers, plus ordinary ones.
TRICKY = st.sampled_from(['"', "\\", " ", "\t", "a", "b", "/", "-", ":", "=", "."])
ARGS_TEXT = st.lists(TRICKY, max_size=24).map("".join)
COMMAND_LINES = ARGS_TEXT.map(lambda tail: "prog.exe " + tail)
VALUES = st.text(alphabet='ab \t"\\/-', max_size=12)


# Examples from "Parsing C command-line arguments" (Microsoft Learn).
@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        ('"a b c" d e', ["a b c", "d", "e"]),
        ('"ab\\"c" "\\\\" d', ['ab"c', "\\", "d"]),
        ('a\\\\\\b d"e f"g h', ["a\\\\\\b", "de fg", "h"]),
        ('a\\\\\\"b c d', ['a\\"b', "c", "d"]),
        ('a\\\\\\\\"b c" d e', ["a\\\\b c", "d", "e"]),
        ('a"b"" c d', ['ab" c d']),
    ],
)
def test_ucrt_model_reproduces_documented_examples(tail: str, expected: list[str]) -> None:
    assert w.argv_ucrt("prog " + tail)[1:] == expected


def test_argument_spans_point_at_the_raw_text() -> None:
    line = 'reg.exe  add "HKCU\\Soft ware" /f'
    assert [line[a.start : a.end] for a in w.parse_ucrt(line)] == [
        "reg.exe",
        "add",
        '"HKCU\\Soft ware"',
        "/f",
    ]


def test_parsers_differ_on_quote_runs_inside_quotes() -> None:
    # Why both models are needed: they are not the same function.
    line = 'prog "a""" b"'
    assert w.argv_ucrt(line)[1:] != w.parse_shell32(line)[1:]


@given(VALUES)
def test_quote_arg_round_trips_through_both_parsers(value: str) -> None:
    line = "prog " + w.quote_arg(value)
    assert w.argv_ucrt(line)[1:] == [value]
    assert w.parse_shell32(line)[1:] == [value]


@given(COMMAND_LINES)
def test_canonical_form_keeps_ucrt_arguments_and_is_stable(line: str) -> None:
    canonical = w.canonical_command_line(line)
    assert w.argv_ucrt(canonical) == w.argv_ucrt(line)
    assert w.canonical_command_line(canonical) == canonical


@given(COMMAND_LINES)
def test_skeleton_keeps_argument_boundaries_and_drops_content(line: str) -> None:
    skeleton = w.skeleton(line)
    assert [len(a) for a in w.argv_ucrt(skeleton)] == [len(a) for a in w.argv_ucrt(line)]
    assert [len(a) for a in w.parse_shell32(skeleton)] == [len(a) for a in w.parse_shell32(line)]
    kept = set(' \t"\\')
    assert all(s == c for s, c in zip(skeleton, line, strict=True) if c in kept)
    assert all(s.isalnum() for s, c in zip(skeleton, line, strict=True) if c not in kept)


def test_skeleton_carries_no_original_words() -> None:
    assert w.skeleton('reg.exe save "HKLM\\SAM" out') == 'abcdefg hijk "lmno\\pqr" stu'


@pytest.mark.parametrize(
    ("line", "payload"),
    [
        ('cmd.exe /d /s /c "whoami"', "whoami"),
        ('cmd  /c "dir /s"', "dir /s"),
        ("C:\\Windows\\system32\\cmd.exe /d /s /c node setup.js", "node setup.js"),
        ('"C:\\Windows\\system32\\cmd.exe" /c "start /b x.vbs"', "start /b x.vbs"),
    ],
)
def test_cmd_payload_is_found(line: str, payload: str) -> None:
    split = w.split_cmd_payload(line)
    assert split is not None and split.payload == payload
    assert split.rebuild(payload) == line


@pytest.mark.parametrize(
    "line",
    [
        'cmd /c "tasklist | findstr x"',  # pipe
        'cmd /c "powershell -c "x""',  # inner quotes
        "cmd /c echo %PATH%",  # variable
        'cmd /c "whoami"',  # without /s cmd may keep the quotes
        "powershell -c whoami",  # no /c payload of cmd
    ],
)
def test_cmd_payload_outside_the_modelled_fragment_is_refused(line: str) -> None:
    assert w.split_cmd_payload(line) is None


def test_cmd_model_removes_carets_and_expands_default_variables() -> None:
    assert w.cmd_expand("^w^h^o^a^m^i /a^l^l") == "whoami /all"
    assert w.cmd_expand(r"%SystemRoot%\System32\x.exe") == r"C:\Windows\System32\x.exe"
    assert w.cmd_expand("%NoSuchVariable%") is None
    assert w.cmd_expand("a & b") is None


@settings(max_examples=200)
@given(st.text(alphabet="abc XYZ019/\\:.-", max_size=30))
def test_cmd_skeleton_keeps_syntax(payload: str) -> None:
    skeleton = w.cmd_skeleton(payload)
    assert len(skeleton) == len(payload)
    assert all(s == c for s, c in zip(skeleton, payload, strict=True) if not c.isalnum())
