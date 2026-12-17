"""Command-line transformation classes and their equivalence tiers.

Every class rewrites only the `CommandLine` field of a process-creation event
and declares how its equivalence claim is established:

* ARGV: the program receives exactly the same argument vector. Checked for
  every variant by the parser models, and on Windows by the real parsers.
* CMD: applies to `cmd.exe /c <payload>` events. cmd.exe passes on exactly the
  same text. Checked by a model, and on Windows by the real cmd.exe.
* UNVERIFIED: whether the program behaves the same depends on the program.
  Nothing in this project can check it, so these classes are reported apart
  and never counted in the verified results.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .winargs import (
    CMD_DEFAULT_ENV,
    WHITESPACE,
    Arg,
    cmd_expand,
    parse_shell32,
    parse_ucrt,
    same_argv,
    split_cmd_payload,
)

Event = Mapping[str, Any]


class Tier(StrEnum):
    ARGV = "argv-verified"
    CMD = "cmd-verified"
    UNVERIFIED = "unverified"


class Evidence(StrEnum):
    """What is known about the target program accepting argv-level rewrites."""

    CONFIRMED = "confirmed"  # published per-binary test found quote insertion accepted
    UNLISTED = "unlisted"  # no published per-binary evidence either way
    EXCLUDED = "excluded"  # documented or published not to use standard argv parsing


# Per-binary evidence for quote insertion published by Wietze Beukema,
# "Windows Command-Line Obfuscation" (2021), results table:
# https://www.wietzebeukema.nl/blog/windows-command-line-obfuscation
# One command per binary on Windows 10 2004, so this is evidence, not proof.
QUOTE_INSERTION_ACCEPTED = frozenset(
    {
        "arp.exe", "at.exe", "bitsadmin.exe", "cacls.exe", "certutil.exe", "cmdkey.exe",
        "findstr.exe", "fltmc.exe", "forfiles.exe", "icacls.exe", "ipconfig.exe", "jsc.exe",
        "mpcmdrun.exe", "net.exe", "netsh.exe", "netstat.exe", "nslookup.exe", "ping.exe",
        "powershell.exe", "reg.exe", "regsvr32.exe", "route.exe", "sc.exe", "schtasks.exe",
        "systeminfo.exe", "takeown.exe", "taskkill.exe", "tasklist.exe", "vssadmin.exe",
        "wevtutil.exe", "whoami.exe",
    }
)  # fmt: skip
QUOTE_INSERTION_REJECTED = frozenset(
    {
        "cmstp.exe", "csc.exe", "curl.exe", "msiexec.exe", "robocopy.exe", "vbc.exe",
        "winrm.cmd", "winrs.exe", "wmic.exe",
    }
)  # fmt: skip
# cmd.exe reads the raw text after /c or /k instead of argv (documented in `cmd /?`).
RAW_COMMAND_LINE_IMAGES = frozenset({"cmd.exe"})


def image_name(event: Event) -> str:
    image = event.get("Image")
    return str(image).replace("/", "\\").rsplit("\\", 1)[-1].lower() if image else ""


def argv_evidence(event: Event) -> Evidence:
    name = image_name(event)
    if name in RAW_COMMAND_LINE_IMAGES or name in QUOTE_INSERTION_REJECTED:
        return Evidence.EXCLUDED
    if name in QUOTE_INSERTION_ACCEPTED:
        return Evidence.CONFIRMED
    return Evidence.UNLISTED


@dataclass(frozen=True)
class Transform:
    name: str
    tier: Tier
    summary: str
    rewrite: Callable[[str], str | None]


def _args(cmdline: str) -> list[Arg] | None:
    """Arguments after argv[0], or None when the line is not safely rewritable."""
    args = parse_ucrt(cmdline)
    if len(args) < 2:
        return None
    # Both parsers must already agree on the original, otherwise "the same
    # arguments" is not a well-defined target.
    if [a.value for a in args[1:]] != parse_shell32(cmdline)[1:]:
        return None
    return args[1:]


def _rewrite_args(cmdline: str, per_arg: Callable[[str], str]) -> str | None:
    args = _args(cmdline)
    if args is None:
        return None
    out: list[str] = []
    pos = 0
    for arg in args:
        out.append(cmdline[pos : arg.start])
        out.append(per_arg(cmdline[arg.start : arg.end]))
        pos = arg.end
    out.append(cmdline[pos:])
    return "".join(out)


def _rewrite_gaps(cmdline: str, per_gap: Callable[[str], str]) -> str | None:
    args = _args(cmdline)
    if args is None:
        return None
    out: list[str] = []
    pos = 0
    for arg in args:
        gap = cmdline[pos : arg.start]
        stripped = gap.rstrip(WHITESPACE)
        out.append(stripped + per_gap(gap[len(stripped) :]))
        out.append(cmdline[arg.start : arg.end])
        pos = arg.end
    out.append(cmdline[pos:])
    return "".join(out)


def _insert_quotes(raw: str) -> str:
    # Arguments that already contain quotes are left alone: inside a quoted
    # region "" means a literal quote, which would change the argument.
    if '"' in raw:
        return raw
    out = [raw[0]]
    for prev, ch in itertools.pairwise(raw):
        # A backslash right before a quote would turn into an escape.
        if prev != "\\":
            out.append('""')
        out.append(ch)
    return "".join(out)


def _wrap_quotes(raw: str) -> str:
    if '"' in raw or raw.endswith("\\"):
        return raw
    return f'"{raw}"'


_OPTION = re.compile(r"^[/-][A-Za-z?][A-Za-z0-9_-]*([:=].*)?$")


def _swap_option_char(raw: str) -> str:
    if not _OPTION.match(raw):
        return raw
    return ("-" if raw[0] == "/" else "/") + raw[1:]


def quote_insert(cmdline: str) -> str | None:
    return _rewrite_args(cmdline, _insert_quotes)


def quote_wrap(cmdline: str) -> str | None:
    return _rewrite_args(cmdline, _wrap_quotes)


def space_pad(cmdline: str) -> str | None:
    return _rewrite_gaps(cmdline, lambda gap: gap + " ")


def tab_separator(cmdline: str) -> str | None:
    return _rewrite_gaps(cmdline, lambda _gap: "\t")


def option_char(cmdline: str) -> str | None:
    return _rewrite_args(cmdline, _swap_option_char)


def case_swap(cmdline: str) -> str | None:
    return _rewrite_args(cmdline, str.swapcase)


def cmd_caret(cmdline: str) -> str | None:
    split = split_cmd_payload(cmdline)
    if split is None:
        return None
    payload = "".join(f"^{ch}" if ch.isalnum() and ch.isascii() else ch for ch in split.payload)
    return split.rebuild(payload)


# Longest value first so that C:\Windows\system32\cmd.exe wins over C:\Windows.
_ENV_SUBSTITUTIONS = sorted(
    ((v, k) for k, v in CMD_DEFAULT_ENV.items() if k != "windir"),
    key=lambda item: -len(item[0]),
)


def cmd_envvar(cmdline: str) -> str | None:
    split = split_cmd_payload(cmdline)
    if split is None:
        return None
    payload = split.payload
    for value, name in _ENV_SUBSTITUTIONS:
        pattern = re.compile(re.escape(value) + r"(?![A-Za-z0-9_])")
        payload = f"%{name}%".join(pattern.split(payload))
    return split.rebuild(payload)


TRANSFORMS: tuple[Transform, ...] = (
    Transform(
        "quote-insert",
        Tier.ARGV,
        'empty quote pairs between the characters of each unquoted argument (/add -> /a""d""d)',
        quote_insert,
    ),
    Transform(
        "quote-wrap",
        Tier.ARGV,
        'each unquoted argument wrapped in double quotes (/add -> "/add")',
        quote_wrap,
    ),
    Transform(
        "space-pad",
        Tier.ARGV,
        "one extra space added to every gap between arguments",
        space_pad,
    ),
    Transform(
        "tab-separator",
        Tier.ARGV,
        "every gap between arguments replaced by one tab",
        tab_separator,
    ),
    Transform(
        "cmd-caret",
        Tier.CMD,
        "caret before every letter and digit of a cmd.exe /c payload (whoami -> ^w^h^o^a^m^i)",
        cmd_caret,
    ),
    Transform(
        "cmd-envvar",
        Tier.CMD,
        r"default system paths in a cmd.exe /c payload replaced by variables "
        r"(C:\Windows -> %SystemRoot%)",
        cmd_envvar,
    ),
    Transform(
        "option-char",
        Tier.UNVERIFIED,
        "leading / and - of option-like arguments swapped (/add -> -add)",
        option_char,
    ),
    Transform(
        "case-swap",
        Tier.UNVERIFIED,
        "letter case of every argument inverted (/add -> /ADD)",
        case_swap,
    ),
)

BY_NAME = {t.name: t for t in TRANSFORMS}


@dataclass(frozen=True)
class Variant:
    """Outcome of applying one class to one event."""

    command_line: str | None
    reason: str  # "ok" or why no variant is counted


def _cmd_equivalent(original: str, variant: str) -> bool:
    before = split_cmd_payload(original)
    if before is None:
        return False
    # The variant must still be `cmd ... /c <payload>` with the same framing.
    rest = variant[len(before.head) :] if variant.startswith(before.head) else None
    if rest is None or not rest.startswith(before.open_quote):
        return False
    end = len(rest) - len(before.close_quote)
    if rest[end:] != before.close_quote:
        return False
    return cmd_expand(rest[len(before.open_quote) : end]) == before.payload


def model_equivalent(transform: Transform, original: str, variant: str) -> bool:
    """Equivalence according to the pure-Python parser models."""
    if transform.tier is Tier.CMD:
        return _cmd_equivalent(original, variant)
    return same_argv(original, variant)


def make_variant(transform: Transform, event: Event) -> Variant:
    """Apply a class to an event, keeping the variant only if it is usable."""
    cmdline = event.get("CommandLine")
    if not isinstance(cmdline, str) or not cmdline.strip():
        return Variant(None, "event has no command line")
    name = image_name(event)
    if transform.tier is Tier.CMD:
        if name != "cmd.exe":
            return Variant(None, "not a cmd.exe event")
    elif name in RAW_COMMAND_LINE_IMAGES:
        return Variant(None, "program reads the raw command line")
    elif transform.tier is Tier.ARGV and argv_evidence(event) is Evidence.EXCLUDED:
        return Variant(None, "published test found the program rejects quote insertion")
    variant = transform.rewrite(cmdline)
    if variant is None:
        if transform.tier is Tier.CMD:
            return Variant(None, "cmd.exe payload outside the modelled fragment")
        return Variant(None, "no rewritable arguments in the command line")
    if variant == cmdline:
        return Variant(None, "nothing to rewrite")
    if transform.tier is not Tier.UNVERIFIED and not model_equivalent(transform, cmdline, variant):
        return Variant(None, "variant rejected by the equivalence model")
    return Variant(variant, "ok")
