from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sigma_robustness import transforms as t
from sigma_robustness import winargs as w

TRICKY = st.sampled_from(['"', "\\", " ", "\t", "a", "b", "/", "-", ":", "=", "."])
COMMAND_LINES = st.lists(TRICKY, max_size=24).map(lambda chars: "prog.exe " + "".join(chars))
ARGV_REWRITES = [tr for tr in t.TRANSFORMS if tr.tier is t.Tier.ARGV]
CMD_REWRITES = [tr for tr in t.TRANSFORMS if tr.tier is t.Tier.CMD]
PAYLOADS = st.text(alphabet="abcXYZ019 /\\:.-", min_size=1, max_size=30)


@pytest.mark.parametrize("transform", ARGV_REWRITES, ids=lambda tr: tr.name)
@given(line=COMMAND_LINES)
def test_argv_rewrites_never_change_the_arguments(transform: t.Transform, line: str) -> None:
    """The raw rewrite, before any filtering, must already preserve argv."""
    variant = transform.rewrite(line)
    if variant is not None:
        assert w.same_argv(line, variant)
        assert w.content_sequence(variant) == w.content_sequence(line)


@pytest.mark.parametrize("transform", CMD_REWRITES, ids=lambda tr: tr.name)
@given(payload=PAYLOADS)
def test_cmd_rewrites_expand_back_to_the_payload(transform: t.Transform, payload: str) -> None:
    line = f'cmd.exe /d /s /c "{payload}"'
    variant = transform.rewrite(line)
    if variant is not None:
        assert t.model_equivalent(transform, line, variant)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("quote-insert", 'reg.exe a""d""d H""K""C""U""\\S""A""M /""f'),
        ("quote-wrap", 'reg.exe "add" "HKCU\\SAM" "/f"'),
        ("space-pad", "reg.exe  add  HKCU\\SAM  /f"),
        ("tab-separator", "reg.exe\tadd\tHKCU\\SAM\t/f"),
        ("option-char", "reg.exe add HKCU\\SAM -f"),
        ("case-swap", "reg.exe ADD hkcu\\sam /F"),
    ],
)
def test_rewrites_on_a_plain_command_line(name: str, expected: str) -> None:
    event = {"Image": "C:\\Windows\\System32\\reg.exe", "CommandLine": "reg.exe add HKCU\\SAM /f"}
    assert t.make_variant(t.BY_NAME[name], event).command_line == expected


def test_quoted_arguments_and_backslashes_are_handled_conservatively() -> None:
    # No pair goes right after a backslash, where it would become an escape.
    assert t.quote_insert('p "a b" c\\\\d') == 'p "a b" c""\\\\d'
    assert t.quote_wrap("p C:\\dir\\") == "p C:\\dir\\"


def test_cmd_rewrites() -> None:
    event = {
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": 'cmd.exe /d /s /c "dir C:\\Windows\\Temp"',
    }
    caret = t.make_variant(t.BY_NAME["cmd-caret"], event).command_line
    envvar = t.make_variant(t.BY_NAME["cmd-envvar"], event).command_line
    assert caret == 'cmd.exe /d /s /c "^d^i^r ^C:\\^W^i^n^d^o^w^s\\^T^e^m^p"'
    assert envvar == 'cmd.exe /d /s /c "dir %SystemRoot%\\Temp"'


@pytest.mark.parametrize(
    ("image", "name", "reason"),
    [
        ("cmd.exe", "quote-insert", "program reads the raw command line"),
        ("cmd.exe", "option-char", "program reads the raw command line"),
        ("wmic.exe", "quote-insert", "published test found the program rejects quote insertion"),
        ("reg.exe", "cmd-caret", "not a cmd.exe event"),
    ],
)
def test_classes_are_not_applied_where_the_claim_does_not_hold(
    image: str, name: str, reason: str
) -> None:
    event = {"Image": f"C:\\Windows\\System32\\{image}", "CommandLine": f"{image} /c process list"}
    variant = t.make_variant(t.BY_NAME[name], event)
    assert variant.command_line is None and variant.reason == reason


def test_unverified_classes_still_apply_to_programs_that_reject_quotes() -> None:
    event = {"Image": "C:\\Windows\\System32\\wmic.exe", "CommandLine": "wmic.exe /node:x os"}
    assert t.make_variant(t.BY_NAME["option-char"], event).command_line == "wmic.exe -node:x os"


def test_evidence_strata() -> None:
    assert t.argv_evidence({"Image": "C:\\Windows\\System32\\REG.EXE"}) is t.Evidence.CONFIRMED
    assert t.argv_evidence({"Image": "C:\\Tools\\custom.exe"}) is t.Evidence.UNLISTED
    assert t.argv_evidence({"Image": "C:\\Windows\\System32\\curl.exe"}) is t.Evidence.EXCLUDED
    assert not (t.QUOTE_INSERTION_ACCEPTED & t.QUOTE_INSERTION_REJECTED)
