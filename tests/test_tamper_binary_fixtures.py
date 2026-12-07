"""Test Tamper Guard reads only test files whose assertions it counts: binary fixtures under tests/ never abort a scan."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_repo_harness import _commit_files, _git, _init_guard_repo, _run_scanner

# WebM/EBML header: byte 0x9f at offset 4 is not valid UTF-8 (the shape of the failure seen on a Magento repo).
BINARY = b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x00\xff"
FIXTURE = "dev/tests/fixtures/hero/clip.webm"
TEST_FILE = "tests/test_app.py"
TWO_ASSERTS = "def test_app():\n    assert len('app') > 0\n    assert 'app'.isascii()\n"
ONE_ASSERT = "def test_app():\n    assert len('app') > 0\n"


def _base(tmp_path: Path, with_fixture: bool) -> tuple[Path, str]:
    repo = _init_guard_repo(str(tmp_path))
    mapping: dict[str, str | bytes] = {TEST_FILE: TWO_ASSERTS}
    if with_fixture:
        mapping[FIXTURE] = BINARY
    return repo, _commit_files(repo, "base", mapping, include_guards=True)


def _output(result) -> str:
    return result.stdout + result.stderr


@pytest.mark.parametrize("change", ["added", "modified", "deleted"])
def test_binary_fixture_under_tests_does_not_abort_diff_base_scan(tmp_path: Path, change: str) -> None:
    repo, base = _base(tmp_path, with_fixture=change != "added")
    if change == "deleted":
        _git(repo, "rm", "-q", FIXTURE)
        _git(repo, "commit", "-q", "-m", "drop fixture")
        head = _git(repo, "rev-parse", "HEAD")
    else:
        head = _commit_files(repo, change, {FIXTURE: BINARY + change.encode()})
    result = _run_scanner(repo, "--diff-base", base, "--head-ref", head)
    assert result.returncode == 0, _output(result)


def test_staged_binary_fixture_under_tests_does_not_abort_scan(tmp_path: Path) -> None:
    repo, _ = _base(tmp_path, with_fixture=False)
    (repo / FIXTURE).parent.mkdir(parents=True)
    (repo / FIXTURE).write_bytes(BINARY)
    _git(repo, "add", FIXTURE)
    result = _run_scanner(repo, "--staged-only")
    assert result.returncode == 0, _output(result)


def test_assertion_reduction_still_flagged_next_to_binary_fixture(tmp_path: Path) -> None:
    repo, base = _base(tmp_path, with_fixture=False)
    head = _commit_files(repo, "reduce", {TEST_FILE: ONE_ASSERT, FIXTURE: BINARY})
    result = _run_scanner(repo, "--diff-base", base, "--head-ref", head)
    assert result.returncode == 1, _output(result)
    assert "test_assertion_reduction" in _output(result)


def test_non_utf8_python_test_still_fails_closed(tmp_path: Path) -> None:
    repo, base = _base(tmp_path, with_fixture=False)
    head = _commit_files(repo, "corrupt", {TEST_FILE: BINARY})
    result = _run_scanner(repo, "--diff-base", base, "--head-ref", head)
    assert result.returncode == 2, _output(result)
    assert "Non-UTF8 source" in _output(result)
