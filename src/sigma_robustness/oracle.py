"""Live Windows oracles: the real parsers, exercised with a harmless probe.

Nothing here runs a command taken from a rule or an event. The only program
started is the Python interpreter, running a probe that prints the arguments
(or the raw command line) it received. That is enough to observe how
`CommandLineToArgvW`, the UCRT startup code and `cmd.exe` treat a string.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from .winargs import CMD_DEFAULT_ENV, parse_ucrt

IS_WINDOWS = sys.platform == "win32"

_ARGV_PROBE = (
    "import sys, json\n"
    "sys.stdout.buffer.write(json.dumps(sys.argv[1:]).encode('utf-8'))\n"
)
_RAW_PROBE = (
    "import ctypes, json, sys\n"
    "f = ctypes.windll.kernel32.GetCommandLineW\n"
    "f.restype = ctypes.c_wchar_p\n"
    "sys.stdout.buffer.write(json.dumps(f()).encode('utf-8'))\n"
)
_RAW_PROBE_NAME = "rawprobe.py"


class OracleUnavailable(RuntimeError):
    pass


def _require_windows() -> None:
    if not IS_WINDOWS:
        raise OracleUnavailable("the live oracles need Windows")


def _interpreter() -> str:
    # A venv's python.exe is a launcher; the base interpreter is the process
    # whose UCRT startup code actually parses the command line.
    return getattr(sys, "_base_executable", None) or sys.executable


def shell32_argv(cmdline: str) -> list[str]:
    """Arguments according to the real `CommandLineToArgvW`."""
    _require_windows()
    import ctypes
    from ctypes import wintypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    count = ctypes.c_int(0)
    result = shell32.CommandLineToArgvW(cmdline, ctypes.byref(count))
    if not result:
        raise OSError(ctypes.get_last_error(), "CommandLineToArgvW failed")  # type: ignore[attr-defined,unused-ignore]
    try:
        return [result[i] for i in range(count.value)]
    finally:
        kernel32.LocalFree(result)


@contextmanager
def probe_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="sigrob-probe-") as tmp:
        path = Path(tmp)
        (path / "argvprobe.py").write_text(_ARGV_PROBE, encoding="utf-8")
        (path / _RAW_PROBE_NAME).write_text(_RAW_PROBE, encoding="utf-8")
        yield path


def _run(command: str, cwd: Path, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        command, cwd=cwd, env=env, capture_output=True, timeout=60, check=False
    )
    if proc.returncode != 0:
        raise OracleUnavailable(f"probe exited with {proc.returncode}")
    return proc.stdout.decode("utf-8")


def args_tail(cmdline: str) -> str:
    """The raw text after argv[0], exactly as the process would receive it."""
    return cmdline[parse_ucrt(cmdline)[0].end :]


def ucrt_argv(tail: str, directory: Path) -> list[str]:
    """Arguments a real process receives for `<program><tail>` (argv[1:]).

    The interpreter is started with CreateProcess and the command line is
    passed through untouched; `sys.argv` is what its UCRT startup code parsed.
    """
    _require_windows()
    command = f'"{_interpreter()}" -S -E argvprobe.py{tail}'
    parsed: list[str] = json.loads(_run(command, directory))
    return parsed


_SEPARATOR = "@@sigrob-next@@"
_BATCH_CHARS = 20000


def _ucrt_batch(batch: list[str], directory: Path) -> dict[str, list[str]]:
    """Parse several tails in one process, split on a separator argument.

    Each argument is parsed from a clean state, so tails do not influence each
    other unless one leaves a quote open. That case shows up as a wrong number
    of separators and the batch is then replayed one process per tail.
    """
    joined = "".join(f"{tail} {_SEPARATOR}" for tail in batch)
    flat = ucrt_argv(joined, directory)
    groups: list[list[str]] = [[]]
    for arg in flat:
        if arg == _SEPARATOR:
            groups.append([])
        else:
            groups[-1].append(arg)
    if len(groups) == len(batch) + 1 and not groups[-1]:
        return dict(zip(batch, groups, strict=False))
    return {tail: ucrt_argv(tail, directory) for tail in batch}


def ucrt_argv_many(tails: Iterable[str], workers: int = 8) -> dict[str, list[str]]:
    unique = sorted(set(tails))
    batches: list[list[str]] = []
    size = 0
    for tail in unique:
        if not batches or size + len(tail) > _BATCH_CHARS:
            batches.append([])
            size = 0
        batches[-1].append(tail)
        size += len(tail) + len(_SEPARATOR) + 1
    out: dict[str, list[str]] = {}
    with probe_dir() as directory, ThreadPoolExecutor(max_workers=workers) as pool:
        for result in pool.map(lambda b: _ucrt_batch(b, directory), batches):
            out.update(result)
    return out


def _cmd_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMDRIVE", "TEMP", "TMP"}}
    env.update(CMD_DEFAULT_ENV)
    env["PATH"] = str(Path(_interpreter()).parent)
    env["PATHEXT"] = ".EXE"
    return env


def cmd_passes_on(payload: str, directory: Path) -> str:
    """What real cmd.exe hands to a child for `<probe> <payload>`.

    cmd.exe runs with the documented default values of the variables in
    CMD_DEFAULT_ENV, so the result does not depend on this machine's setup.
    The payload must be free of cmd metacharacters other than ^ and %.
    """
    _require_windows()
    comspec = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    prefix = f"python -S -E {_RAW_PROBE_NAME} "
    command = f'"{comspec}" /d /s /c "{prefix}{payload}"'
    raw: str = json.loads(_run(command, directory, _cmd_env()))
    marker = raw.find(_RAW_PROBE_NAME)
    if marker == -1:
        raise OracleUnavailable("probe command line not recognised")
    return raw[marker + len(_RAW_PROBE_NAME) + 1 :]


def cmd_passes_on_many(payloads: Iterable[str], workers: int = 8) -> dict[str, str]:
    unique = sorted(set(payloads))
    with probe_dir() as directory, ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda payload: cmd_passes_on(payload, directory), unique)
        return dict(zip(unique, results, strict=True))


def cmd_runs_careted_command(directory: Path) -> bool:
    """Check that carets in the command word itself still start the program."""
    _require_windows()
    comspec = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    command = f'"{comspec}" /d /s /c "p^y^t^h^o^n -S -E {_RAW_PROBE_NAME} ok"'
    raw: str = json.loads(_run(command, directory, _cmd_env()))
    return raw.endswith(f"{_RAW_PROBE_NAME} ok")
