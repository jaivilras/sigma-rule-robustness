"""Pinned SigmaHQ corpus: download, integrity check, rules and regression events.

The corpus is never vendored. It is downloaded from GitHub at one exact commit
and checked against a digest of the files this tool reads, so every number in
the results is tied to one reproducible input.

SigmaHQ rules are licensed under the Detection Rule License (DRL) 1.1:
https://github.com/SigmaHQ/Detection-Rule-License
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

SIGMA_REPO = "https://github.com/SigmaHQ/sigma"
SIGMA_RELEASE = "r2026-07-01"
SIGMA_COMMIT = "552f3fee420ef232a8e5790c4fae591847e32347"
SIGMA_ARCHIVE_URL = f"{SIGMA_REPO}/archive/{SIGMA_COMMIT}.zip"
# SHA-256 over the sorted (path, bytes) of every file under RULE_DIRS and
# regression_data/ in the archive. It pins content, not zip packaging.
SIGMA_CONTENT_SHA256 = "b0a859ed658da040303a3928cc0bed8f564ff8c1c583190b5f38784b14e68ffd"
SIGMA_LICENSE = "Detection Rule License (DRL) 1.1"
SIGMA_LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License"

# Maintained rule sets. deprecated/, unsupported/ and rules-placeholder/ are
# out of scope: they are not meant to be deployed as they are.
RULE_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting")
DEFAULT_CORPUS_DIR = Path(".corpus")
ARCHIVE_NAME = f"sigma-{SIGMA_COMMIT}.zip"


class CorpusError(RuntimeError):
    pass


@dataclass(frozen=True)
class RuleFile:
    """One rule file of the pinned corpus, kept as raw YAML plus key metadata."""

    path: str
    rule_id: str
    title: str
    level: str
    status: str
    author: str
    text: str
    regression_tests_path: str | None

    @property
    def url(self) -> str:
        return f"{SIGMA_REPO}/blob/{SIGMA_COMMIT}/{self.path}"


@dataclass(frozen=True)
class RegressionCase:
    """Events SigmaHQ publishes as a positive test for one rule."""

    rule_id: str
    info_path: str
    expected_matches: int | None
    events: tuple[dict[str, Any], ...]


@dataclass
class Corpus:
    rules: list[RuleFile] = field(default_factory=list)
    regression: dict[str, RegressionCase] = field(default_factory=dict)
    # Why a rule that references regression data has no usable events.
    regression_problems: dict[str, str] = field(default_factory=dict)
    total_rule_files: int = 0


def archive_path(corpus_dir: Path = DEFAULT_CORPUS_DIR) -> Path:
    return corpus_dir / ARCHIVE_NAME


def _strip_root(name: str) -> str:
    return name.split("/", 1)[1] if "/" in name else ""


def _in_scope(rel: str) -> bool:
    top = rel.split("/", 1)[0]
    return top in RULE_DIRS or top == "regression_data"


def content_digest(zf: zipfile.ZipFile) -> str:
    digest = hashlib.sha256()
    entries = sorted(
        (rel, info)
        for info in zf.infolist()
        if not info.is_dir() and _in_scope(rel := _strip_root(info.filename))
    )
    for rel, info in entries:
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(zf.read(info)).digest())
    return digest.hexdigest()


def fetch(corpus_dir: Path = DEFAULT_CORPUS_DIR, *, force: bool = False) -> Path:
    """Download the pinned archive (if missing) and verify its content digest."""
    target = archive_path(corpus_dir)
    if force or not target.exists():
        corpus_dir.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".part")
        with urllib.request.urlopen(SIGMA_ARCHIVE_URL, timeout=120) as resp, tmp.open("wb") as out:
            while chunk := resp.read(1 << 16):
                out.write(chunk)
        tmp.replace(target)
    verify(target)
    return target


def verify(archive: Path) -> None:
    if not archive.exists():
        raise CorpusError(f"corpus archive not found at {archive}; run `sigrob fetch` first")
    with zipfile.ZipFile(archive) as zf:
        got = content_digest(zf)
    if got != SIGMA_CONTENT_SHA256:
        raise CorpusError(
            f"corpus content digest mismatch: expected {SIGMA_CONTENT_SHA256}, got {got}"
        )


def _is_windows_process_creation(doc: dict[str, Any]) -> bool:
    logsource = doc.get("logsource")
    if not isinstance(logsource, dict):
        return False
    return logsource.get("product") == "windows" and logsource.get("category") == "process_creation"


def flatten_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Reduce an EVTX-as-JSON record to the flat field map Sigma rules address."""
    event = raw.get("Event", raw)
    if not isinstance(event, dict):
        return None
    data = event.get("EventData")
    if not isinstance(data, dict):
        return None
    flat = {k: v for k, v in data.items() if not isinstance(v, dict | list)}
    system = event.get("System")
    if isinstance(system, dict) and not isinstance(system.get("EventID"), dict | list):
        flat.setdefault("EventID", system.get("EventID"))
    return flat


def _parse_json_events(text: str) -> list[dict[str, Any]]:
    """Accept a single object, an array, or newline-delimited / concatenated objects."""
    decoder = json.JSONDecoder()
    out: list[dict[str, Any]] = []
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        items = obj if isinstance(obj, list) else [obj]
        out.extend(item for item in items if isinstance(item, dict))
    return out


def _load_regression(
    zf: zipfile.ZipFile, root: str, rule: RuleFile, names: set[str]
) -> RegressionCase | str:
    assert rule.regression_tests_path is not None
    info_rel = str(PurePosixPath(rule.regression_tests_path))
    # Rules reference the file either repo-relative or relative to the rule.
    while info_rel.startswith("../"):
        info_rel = info_rel[3:]
    if root + info_rel not in names:
        return "info.yml referenced by the rule is missing"
    info = yaml.safe_load(zf.read(root + info_rel))
    tests = info.get("regression_tests_info") or [] if isinstance(info, dict) else []
    expected: int | None = None
    for test in tests:
        if isinstance(test, dict) and isinstance(test.get("match_count"), int):
            expected = test["match_count"]
            break
    json_rel = str(PurePosixPath(info_rel).parent / f"{rule.rule_id}.json")
    if root + json_rel not in names:
        return "no JSON sample next to info.yml"
    try:
        raw_events = _parse_json_events(zf.read(root + json_rel).decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as exc:
        return f"JSON sample not parseable: {type(exc).__name__}"
    events = tuple(e for e in (flatten_event(r) for r in raw_events) if e)
    if not events:
        return "JSON sample has no EventData"
    return RegressionCase(rule.rule_id, info_rel, expected, events)


def load(archive: Path) -> Corpus:
    """Load Windows process-creation rules and their regression events."""
    verify(archive)
    corpus = Corpus()
    with zipfile.ZipFile(archive) as zf:
        names = set(zf.namelist())
        root = next(iter(names)).split("/", 1)[0] + "/"
        for name in sorted(names):
            rel = _strip_root(name)
            if not rel.endswith(".yml") or rel.split("/", 1)[0] not in RULE_DIRS:
                continue
            corpus.total_rule_files += 1
            text = zf.read(name).decode("utf-8")
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict) or not _is_windows_process_creation(doc):
                continue
            reg = doc.get("regression_tests_path")
            rule = RuleFile(
                path=rel,
                rule_id=str(doc.get("id", "")),
                title=str(doc.get("title", "")),
                level=str(doc.get("level", "")),
                status=str(doc.get("status", "")),
                author=str(doc.get("author", "")),
                text=text,
                regression_tests_path=reg if isinstance(reg, str) else None,
            )
            corpus.rules.append(rule)
            if rule.regression_tests_path:
                case = _load_regression(zf, root, rule, names)
                if isinstance(case, str):
                    corpus.regression_problems[rule.rule_id] = case
                else:
                    corpus.regression[rule.rule_id] = case
    return corpus
