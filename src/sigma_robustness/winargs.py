"""Pure-Python models of how Windows turns a command line into arguments.

Windows hands a process one command-line string. Splitting it into argv is
done by the program, almost always through one of two parsers:

* the Universal C Runtime startup code (`main`/`wmain` argv), documented at
  https://learn.microsoft.com/cpp/c-language/parsing-c-command-line-arguments
* `shell32!CommandLineToArgvW`, documented at
  https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-commandlinetoargvw

These models run on every platform. On Windows the test suite and
`sigrob verify` compare them with the real parsers (see oracle.py), so the
models are checked, not trusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

WHITESPACE = " \t"


@dataclass(frozen=True)
class Arg:
    """One parsed argument and the span of raw text it came from."""

    value: str
    start: int
    end: int


def parse_ucrt(cmdline: str) -> list[Arg]:
    """Split like the UCRT startup code does for `wmain`."""
    args: list[Arg] = []
    n = len(cmdline)
    i = 0
    # argv[0]: quotes toggle a quoted region and are dropped; no escapes.
    start = i
    in_quotes = False
    name: list[str] = []
    while i < n and (in_quotes or cmdline[i] not in WHITESPACE):
        if cmdline[i] == '"':
            in_quotes = not in_quotes
        else:
            name.append(cmdline[i])
        i += 1
    args.append(Arg("".join(name), start, i))

    while True:
        while i < n and cmdline[i] in WHITESPACE:
            i += 1
        if i >= n:
            break
        start = i
        in_quotes = False
        out: list[str] = []
        while True:
            copy = True
            slashes = 0
            while i < n and cmdline[i] == "\\":
                i += 1
                slashes += 1
            if i < n and cmdline[i] == '"':
                if slashes % 2 == 0:
                    if in_quotes and i + 1 < n and cmdline[i + 1] == '"':
                        i += 1  # "" inside a quoted region is one literal quote
                    else:
                        copy = False
                        in_quotes = not in_quotes
                slashes //= 2
            out.append("\\" * slashes)
            if i >= n or (not in_quotes and cmdline[i] in WHITESPACE):
                break
            if copy:
                out.append(cmdline[i])
            i += 1
        args.append(Arg("".join(out), start, i))
    return args


def parse_shell32(cmdline: str) -> list[str]:
    """Split like `CommandLineToArgvW` does (non-empty command lines only)."""
    n = len(cmdline)
    i = 0
    argv: list[str] = []
    # argv[0]: either "quoted up to the next quote" or up to whitespace.
    if i < n and cmdline[i] == '"':
        i += 1
        end = cmdline.find('"', i)
        if end == -1:
            argv.append(cmdline[i:])
            i = n
        else:
            argv.append(cmdline[i:end])
            i = end + 1
    else:
        end = i
        while end < n and cmdline[end] not in WHITESPACE:
            end += 1
        argv.append(cmdline[i:end])
        i = end
    while i < n and cmdline[i] in WHITESPACE:
        i += 1
    if i >= n:
        return argv

    out: list[str] = []
    quotes = 0
    slashes = 0
    while i < n:
        ch = cmdline[i]
        if ch in WHITESPACE and quotes == 0:
            argv.append("".join(out))
            out = []
            slashes = 0
            while i < n and cmdline[i] in WHITESPACE:
                i += 1
            if i >= n:
                return argv
            continue
        if ch == "\\":
            out.append(ch)
            slashes += 1
            i += 1
        elif ch == '"':
            if slashes % 2 == 0:
                del out[len(out) - slashes // 2 :]
                quotes += 1
            else:
                del out[len(out) - slashes // 2 - 1 :]
                out.append('"')
            i += 1
            slashes = 0
            # Runs of quotes: every third consecutive quote is a literal one.
            while i < n and cmdline[i] == '"':
                quotes += 1
                if quotes == 3:
                    out.append('"')
                    quotes = 0
                i += 1
            if quotes == 2:
                quotes = 0
        else:
            out.append(ch)
            slashes = 0
            i += 1
    argv.append("".join(out))
    return argv


_PLACEHOLDERS = "abcdefghijklmnopqrstuvwxyz0123456789"
_ARGV_SYNTAX = WHITESPACE + '"\\'


def content_sequence(cmdline: str) -> str:
    """Everything except the characters argv-level rewrites may add or change."""
    return "".join(ch for ch in cmdline if ch not in ' \t"')


def skeleton(cmdline: str) -> str:
    """The command line with its content removed and its syntax kept.

    Quotes, backslashes, spaces and tabs stay where they are. Every other
    character is replaced by a counter symbol, so the skeleton shows where
    arguments begin and end but carries none of the original text. The live
    oracles only ever see skeletons: no string taken from a rule or an event
    is placed on a real command line.
    """
    out: list[str] = []
    index = 0
    for ch in cmdline:
        if ch in _ARGV_SYNTAX:
            out.append(ch)
        else:
            out.append(_PLACEHOLDERS[index % len(_PLACEHOLDERS)])
            index += 1
    return "".join(out)


def argv_ucrt(cmdline: str) -> list[str]:
    return [arg.value for arg in parse_ucrt(cmdline)]


def same_argv(original: str, variant: str) -> bool:
    """True when both parser models give the variant the original's arguments.

    argv[0] is excluded: no transformation in this project touches it, and
    its content is chosen by whoever creates the process anyway.
    """
    return (
        argv_ucrt(original)[1:] == argv_ucrt(variant)[1:]
        and parse_shell32(original)[1:] == parse_shell32(variant)[1:]
    )


def canonical_command_line(cmdline: str) -> str:
    """Re-serialise a command line from its parsed arguments.

    This is the normalisation a log pipeline could apply before matching:
    one space between arguments and quotes only where an argument needs them.
    """
    return " ".join(quote_arg(arg.value) for arg in parse_ucrt(cmdline))


def quote_arg(value: str) -> str:
    """Minimal quoting that both parsers read back as `value`."""
    if value and not any(c in value for c in ' \t"'):
        return value
    out = ['"']
    slashes = 0
    for ch in value:
        if ch == "\\":
            slashes += 1
            continue
        if ch == '"':
            out.append("\\" * (slashes * 2 + 1))
        else:
            out.append("\\" * slashes)
        out.append(ch)
        slashes = 0
    out.append("\\" * (slashes * 2))
    out.append('"')
    return "".join(out)


# --- cmd.exe ---------------------------------------------------------------

# Characters cmd.exe gives a meaning to. A payload containing any of them is
# outside the fragment this project models (and is never run through cmd).
CMD_SPECIAL = set('&|<>()^%!"\r\n')

# Documented defaults of built-in variables on a standard installation.
CMD_DEFAULT_ENV = {
    "SystemRoot": r"C:\Windows",
    "windir": r"C:\Windows",
    "ProgramData": r"C:\ProgramData",
    "PUBLIC": r"C:\Users\Public",
    "ComSpec": r"C:\Windows\system32\cmd.exe",
}

_CMD_C = re.compile(
    r"""^(?P<head>\s*(?:"[^"]*"|\S+)(?:\s+/[A-Za-z](?::\w+)?)*?\s+/c\s*)(?P<rest>.*)$""",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class CmdPayload:
    """`cmd ... /c <payload>` split so that only the payload text is rewritten."""

    head: str
    open_quote: str
    payload: str
    close_quote: str

    def rebuild(self, payload: str) -> str:
        return f"{self.head}{self.open_quote}{payload}{self.close_quote}"


def split_cmd_payload(cmdline: str) -> CmdPayload | None:
    """Return the /c payload when it is inside the simple fragment modelled here.

    Accepted: an unquoted payload, or one wrapped in exactly one pair of outer
    quotes that cmd.exe strips, and in both cases free of cmd metacharacters.
    """
    match = _CMD_C.match(cmdline)
    if not match:
        return None
    rest = match.group("rest").rstrip(WHITESPACE)
    trailing = match.group("rest")[len(rest) :]
    if len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"':
        inner, open_q, close_q = rest[1:-1], '"', '"' + trailing
        # Without /s cmd keeps the quotes when the payload names an executable
        # with spaces; requiring /s or a payload with arguments avoids that case.
        if not re.search(r"\s/s\b", match.group("head"), re.IGNORECASE) and " " not in inner:
            return None
    else:
        inner, open_q, close_q = rest, "", trailing
    if not inner.strip() or any(c in CMD_SPECIAL for c in inner):
        return None
    return CmdPayload(match.group("head"), open_q, inner, close_q)


def cmd_expand(payload: str, env: dict[str, str] | None = None) -> str | None:
    """Model of what cmd.exe passes on, for payloads made of carets and %VAR%.

    Returns None when the payload leaves the modelled fragment.
    """
    table = {k.lower(): v for k, v in (CMD_DEFAULT_ENV if env is None else env).items()}
    out: list[str] = []
    i = 0
    n = len(payload)
    while i < n:
        ch = payload[i]
        if ch == "%":
            end = payload.find("%", i + 1)
            if end == -1:
                return None
            value = table.get(payload[i + 1 : end].lower())
            if value is None:
                return None
            out.append(value)
            i = end + 1
        elif ch == "^":
            if i + 1 >= n:
                return None
            out.append(payload[i + 1])
            i += 2
        elif ch in CMD_SPECIAL:
            return None
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def cmd_skeleton(payload: str) -> str:
    """A cmd.exe payload with letters and digits replaced, syntax kept.

    Carets, %VARIABLE% references and punctuation stay; everything that could
    spell a command is replaced by a counter symbol.
    """
    out: list[str] = []
    index = 0
    i = 0
    while i < len(payload):
        ch = payload[i]
        if ch == "%":
            end = payload.find("%", i + 1)
            if end != -1:
                out.append(payload[i : end + 1])
                i = end + 1
                continue
        if ch.isalnum():
            out.append(_PLACEHOLDERS[index % 26])
            index += 1
        else:
            out.append(ch)
        i += 1
    return "".join(out)
