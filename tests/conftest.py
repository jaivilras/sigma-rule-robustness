from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sigma_robustness import corpus

ARCHIVE = corpus.archive_path(Path(__file__).resolve().parent.parent / corpus.DEFAULT_CORPUS_DIR)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if "windows_only" in item.keywords and sys.platform != "win32":
            item.add_marker(pytest.mark.skip(reason="needs the real Windows parsers"))
        if "corpus" in item.keywords and not ARCHIVE.exists():
            item.add_marker(pytest.mark.skip(reason="pinned corpus missing: run `sigrob fetch`"))


@pytest.fixture(scope="session")
def archive() -> Path:
    return ARCHIVE
