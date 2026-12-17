from __future__ import annotations

from typing import Any

import pytest

from sigma_robustness.matcher import UnsupportedRule, compile_rule

HEADER = """
title: Test rule
id: 11111111-1111-4111-8111-111111111111
status: test
logsource:
    category: process_creation
    product: windows
"""


def rule(detection: str) -> Any:
    return compile_rule(HEADER + "detection:\n" + detection)


def test_plain_values_are_case_insensitive() -> None:
    r = rule("""
    selection:
        Image|endswith: '\\net.exe'
        CommandLine|contains: 'User'
    condition: selection
""")
    assert r.matches({"Image": "C:\\Windows\\NET.EXE", "CommandLine": "net USER /add"})
    assert not r.matches({"Image": "C:\\Windows\\net1.exe", "CommandLine": "net user"})
    assert r.fields == {"Image", "CommandLine"}


def test_cased_modifier_and_regex_are_case_sensitive() -> None:
    cased = rule("""
    selection:
        CommandLine|contains|cased: 'User'
    condition: selection
""")
    regex = rule("""
    selection:
        CommandLine|re: 'net\\s+user'
    condition: selection
""")
    regex_i = rule("""
    selection:
        CommandLine|re|i: 'net\\s+user'
    condition: selection
""")
    assert cased.matches({"CommandLine": "net User"})
    assert not cased.matches({"CommandLine": "net user"})
    assert regex.matches({"CommandLine": "net   user"})
    assert not regex.matches({"CommandLine": "NET USER"})
    assert regex_i.matches({"CommandLine": "NET USER"})


def test_list_is_or_and_all_modifier_is_and() -> None:
    either = rule("""
    selection:
        CommandLine|contains: ['/add', '/delete']
    condition: selection
""")
    both = rule("""
    selection:
        CommandLine|contains|all: ['/add', 'user']
    condition: selection
""")
    assert either.matches({"CommandLine": "x /delete"})
    assert both.matches({"CommandLine": "net user x /add"})
    assert not both.matches({"CommandLine": "net group x /add"})


def test_windash_accepts_every_dash_and_slash() -> None:
    r = rule("""
    selection:
        CommandLine|contains|windash: ' -f '
    condition: selection
""")
    assert r.matches({"CommandLine": "x -f y"})
    assert r.matches({"CommandLine": "x /f y"})
    assert r.matches({"CommandLine": "x \u2013f y"})
    assert not r.matches({"CommandLine": "x +f y"})


def test_wildcards_and_escaped_wildcards() -> None:
    r = rule("""
    selection:
        CommandLine: 'a*b?c'
    literal:
        CommandLine|contains: '\\*'
    condition: selection or literal
""")
    assert r.matches({"CommandLine": "aXXXbYc"})
    assert not r.matches({"CommandLine": "aXXXbc"})
    assert r.matches({"CommandLine": "dir *"})


def test_missing_field_is_false_and_its_negation_true() -> None:
    r = rule("""
    selection:
        Image|endswith: '\\x.exe'
    filter:
        ParentImage|endswith: '\\explorer.exe'
    condition: selection and not filter
""")
    assert r.matches({"Image": "C:\\x.exe"})
    assert not r.matches({"Image": "C:\\x.exe", "ParentImage": "C:\\Windows\\explorer.exe"})
    assert not r.matches({"CommandLine": "x.exe"})


def test_null_and_empty_values() -> None:
    r = rule("""
    selection:
        Image|endswith: '\\x.exe'
    no_cmdline:
        - CommandLine: null
        - CommandLine: ''
    condition: selection and no_cmdline
""")
    assert r.matches({"Image": "C:\\x.exe"})
    assert r.matches({"Image": "C:\\x.exe", "CommandLine": ""})
    assert not r.matches({"Image": "C:\\x.exe", "CommandLine": "x.exe -a"})


def test_quantified_conditions_and_numbers() -> None:
    r = rule("""
    selection_a:
        CommandLine|contains: 'aaa'
    selection_b:
        CommandLine|contains: 'bbb'
    other_id:
        ProcessId: 4
    condition: all of selection_* or 1 of other_*
""")
    assert r.matches({"CommandLine": "aaa bbb"})
    assert not r.matches({"CommandLine": "aaa"})
    assert r.matches({"CommandLine": "zzz", "ProcessId": 4})
    assert r.matches({"ProcessId": "4"})


def test_numeric_comparison() -> None:
    r = rule("""
    selection:
        ProcessId|gte: 100
    condition: selection
""")
    assert r.matches({"ProcessId": 100})
    assert not r.matches({"ProcessId": "99"})
    assert not r.matches({"ProcessId": "n/a"})


def test_keywords_search_every_field() -> None:
    r = rule("""
    keywords:
        - 'mimi'
    condition: keywords
""")
    assert r.matches({"Image": "C:\\x.exe", "CommandLine": "run MIMIx"})
    assert not r.matches({"CommandLine": "run"})


def test_field_reference() -> None:
    r = rule("""
    selection:
        Image|fieldref: ParentImage
    condition: selection
""")
    assert r.matches({"Image": "C:\\a.exe", "ParentImage": "c:\\A.EXE"})
    assert not r.matches({"Image": "C:\\a.exe", "ParentImage": "C:\\b.exe"})


def test_invalid_rule_is_reported_as_unsupported() -> None:
    with pytest.raises(UnsupportedRule):
        rule("""
    selection:
        CommandLine|nosuchmodifier: 'x'
    condition: selection
""")
