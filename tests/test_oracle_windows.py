"""The parser models against the real Windows parsers. Windows only.

Only neutral strings are ever placed on a real command line here.
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sigma_robustness import oracle
from sigma_robustness import transforms as t
from sigma_robustness import winargs as w

pytestmark = pytest.mark.windows_only

# A lone quote is rare on purpose: it leaves a quote open, which forces the
# batched probe to fall back to one process for that command line.
ALPHABET = [
    *["\\", " ", "\t", "a", "b", "/", "-", '""', '\\"', '"x y"', '"z"', "'", "^", "%", ",", "="]
    * 3,
    '"',
]


def random_lines(seed: int, count: int) -> list[str]:
    rnd = random.Random(seed)
    heads = ["prog ", 'prog  "x y" ', 'p"q" ', "prog\t"]
    return [
        rnd.choice(heads) + "".join(rnd.choice(ALPHABET) for _ in range(rnd.randint(0, 14)))
        for _ in range(count)
    ]


@pytest.fixture(scope="module")
def probe() -> Iterator[Path]:
    with oracle.probe_dir() as directory:
        yield directory


@settings(max_examples=1000, deadline=None)
@given(st.lists(st.sampled_from(ALPHABET), max_size=20).map(lambda c: "prog " + "".join(c)))
def test_shell32_model_matches_command_line_to_argv_w(line: str) -> None:
    assert w.parse_shell32(line) == oracle.shell32_argv(line)


def test_ucrt_model_matches_a_real_process() -> None:
    lines = random_lines(seed=7, count=800)
    real = oracle.ucrt_argv_many(oracle.args_tail(line) for line in lines)
    for line in lines:
        assert w.argv_ucrt(line)[1:] == real[oracle.args_tail(line)], line


def test_batched_probe_equals_one_process_per_command_line(probe: Path) -> None:
    lines = [*random_lines(seed=11, count=40), 'prog "unbalanced', 'prog a\\" "b']
    tails = [oracle.args_tail(line) for line in lines]
    batched = oracle.ucrt_argv_many(tails)
    for tail in tails:
        assert batched[tail] == oracle.ucrt_argv(tail, probe)


def test_real_parsers_treat_all_content_characters_alike() -> None:
    """Justifies skeletons: only quote, backslash, space and tab are syntax."""
    lines = random_lines(seed=13, count=300)
    real = oracle.ucrt_argv_many(
        tail
        for line in lines
        for tail in (oracle.args_tail(line), oracle.args_tail(w.skeleton(line)))
    )
    for line in lines:
        literal = real[oracle.args_tail(line)]
        skeleton = real[oracle.args_tail(w.skeleton(line))]
        assert [len(a) for a in literal] == [len(a) for a in skeleton], line
        assert [len(a) for a in oracle.shell32_argv(line)] == [
            len(a) for a in oracle.shell32_argv(w.skeleton(line))
        ]


def test_every_argv_rewrite_is_confirmed_by_the_real_parsers() -> None:
    pairs = []
    for line in random_lines(seed=17, count=250):
        for transform in t.TRANSFORMS:
            if transform.tier is t.Tier.ARGV:
                variant = transform.rewrite(line)
                if variant is not None and variant != line:
                    pairs.append((line, variant))
    assert len(pairs) > 300
    confirmed = oracle.argv_pairs_confirmed(pairs)
    assert all(confirmed.values()), [p for p, good in confirmed.items() if not good][:3]


def test_real_parsers_reject_a_rewrite_that_changes_arguments() -> None:
    pair = ("prog a b", "prog a  b c")
    broken_quote = ('prog "a b"', 'prog "a"" b"')
    result = oracle.argv_pairs_confirmed([pair, broken_quote])
    assert result == {pair: False, broken_quote: False}


def test_cmd_model_matches_real_cmd_exe() -> None:
    rnd = random.Random(19)
    words = ["alpha", "Beta9", "/x", "-y", "C:\\dir\\file.txt", "a.b", "k=v"]
    payloads = []
    for _ in range(60):
        plain = " ".join(rnd.choice(words) for _ in range(rnd.randint(1, 4)))
        careted = "".join(f"^{c}" if c.isalnum() and rnd.random() < 0.5 else c for c in plain)
        payloads.append(careted)
    payloads += [r"%SystemRoot%\x", r"a %ProgramData%\b ^c", r"%PUBLIC%\^d", r"%ComSpec% /x"]
    real = oracle.cmd_passes_on_many(payloads)
    for payload in payloads:
        assert real[payload] == w.cmd_expand(payload), payload


def test_cmd_removes_carets_in_command_position(probe: Path) -> None:
    assert oracle.cmd_runs_careted_command(probe)


def test_child_of_cmd_sees_no_carets(probe: Path) -> None:
    """cmd-level obfuscation is gone from the child's own command line."""
    assert oracle.cmd_passes_on("^a^b^c ^d", probe) == "abc d"


def test_cmd_pair_check_rejects_a_wrong_rewrite() -> None:
    good = ("abc def", "^a^b^c ^d^e^f")
    bad = ("abc def", "^a^b^c ^d^e")
    assert oracle.cmd_payloads_confirmed([good, bad]) == {good: True, bad: False}
