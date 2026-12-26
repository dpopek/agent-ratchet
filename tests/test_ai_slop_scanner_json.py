from __future__ import annotations

import json
import sys

from agent_ratchet import ai_slop_scanner, cli
from agent_ratchet.git_guard_io import SlopViolation


def test_json_format_clean_scan_emits_valid_json_on_stdout(tmp_path, capsys) -> None:
    clean_py = tmp_path / "clean.py"
    clean_py.write_text("def f(x):\n    return x\n", encoding="utf-8")

    rc = ai_slop_scanner.main(["--format", "json", str(clean_py)])

    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"exit_code": 0, "schema_version": 1, "violations": []}
    assert ai_slop_scanner.FILE_SCAN_SCOPE_NOTE in captured.err
    assert ai_slop_scanner.FILE_SCAN_SCOPE_NOTE not in captured.out


def test_json_format_slop_violation_preserves_exit_1_and_fields(tmp_path, capsys) -> None:
    bad_ts = tmp_path / "bad.ts"
    bad_ts.write_text("// @ts-" + "nocheck\nexport const val = 42;\n", encoding="utf-8")

    rc = ai_slop_scanner.main(["--format", "json", str(bad_ts)])

    assert rc == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 1
    assert len(payload["violations"]) == 1
    violation = payload["violations"][0]
    assert set(violation.keys()) == {"file", "line", "category", "message", "snippet"}
    assert violation["file"] == str(bad_ts)
    assert violation["line"] == 1
    assert violation["category"] == "unjustified_lint_escape"
    assert isinstance(violation["message"], str) and violation["message"]
    assert isinstance(violation["snippet"], str) and violation["snippet"]
    assert ai_slop_scanner.FILE_SCAN_SCOPE_NOTE in captured.err
    assert ai_slop_scanner.FILE_SCAN_SCOPE_NOTE not in captured.out


def test_json_format_staged_type_ignore_preserves_exit_1_and_fields(tmp_path, monkeypatch, capsys) -> None:
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    mod = src_dir / "mod.py"
    mod.write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/mod.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    mod.write_text("x = 1  # type: " + "ignore\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/mod.py"], cwd=tmp_path, check=True)

    monkeypatch.chdir(tmp_path)
    rc = ai_slop_scanner.main(["--staged-only", "--format", "json"])

    assert rc == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 1
    assert any(v["category"] == "unjustified_lint_escape" and v["file"] == "src/mod.py" for v in payload["violations"])


def test_json_format_syntax_error_emits_exit_2_json(tmp_path, capsys) -> None:
    broken_py = tmp_path / "broken.py"
    broken_py.write_text("def f(:\n    return 1\n", encoding="utf-8")

    rc = ai_slop_scanner.main(["--format", "json", str(broken_py)])

    assert rc == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 2
    assert len(payload["violations"]) >= 1
    assert payload["violations"][0]["category"] == "syntax_error"
    assert ai_slop_scanner.FILE_SCAN_SCOPE_NOTE in captured.err


def test_cli_subcommand_scan_forwards_format_json(tmp_path, capsys) -> None:
    clean_py = tmp_path / "clean.py"
    clean_py.write_text("def f(x):\n    return x\n", encoding="utf-8")

    rc = cli.main(["scan", "--format", "json", str(clean_py)])

    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"exit_code": 0, "schema_version": 1, "violations": []}


def test_json_format_guard_analysis_error_emits_exit_2_json(tmp_path, capsys) -> None:
    unreadable_py = tmp_path / "binary.py"
    unreadable_py.write_bytes(b"\xff\xfe\x00\x00")

    rc = ai_slop_scanner.main(["--format", "json", str(unreadable_py)])

    assert rc == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 2
    assert len(payload["violations"]) == 1
    assert payload["violations"][0]["category"] == "guard_analysis_error"
    assert "Failed to read" in payload["violations"][0]["message"]
    assert "ERROR: [guard_analysis_error]" in captured.err


def test_json_format_config_file_error_emits_exit_2_json(tmp_path, capsys) -> None:
    clean_py = tmp_path / "clean.py"
    clean_py.write_text("def f(x):\n    return x\n", encoding="utf-8")
    missing_cfg = tmp_path / "missing_config.json"

    rc = ai_slop_scanner.main(["--format", "json", "--config-file", str(missing_cfg), str(clean_py)])

    assert rc == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 2
    assert len(payload["violations"]) == 1
    assert payload["violations"][0]["category"] == "guard_analysis_error"
    assert str(missing_cfg) in payload["violations"][0]["message"]
    assert "ERROR: [guard_analysis_error]" in captured.err


def test_json_format_staged_lock_error_emits_exit_2_json(monkeypatch, capsys) -> None:
    def _fake_lock_check() -> int:
        print("ERROR: guard.lock check failed", file=sys.stderr)
        return 2

    monkeypatch.setattr(ai_slop_scanner, "check_staged_lock", _fake_lock_check)

    rc = ai_slop_scanner.main(["--format", "json", "--staged-only"])

    assert rc == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["exit_code"] == 2
    assert len(payload["violations"]) == 1
    assert payload["violations"][0]["category"] == "guard_analysis_error"
    assert payload["violations"][0]["message"] == "ERROR: guard.lock check failed"
    assert "ERROR: guard.lock check failed" in captured.err

    monkeypatch.setattr(ai_slop_scanner, "check_staged_lock", lambda: 2)
    rc_empty = ai_slop_scanner.main(["--format", "json", "--staged-only"])
    assert rc_empty == 2
    empty_payload = json.loads(capsys.readouterr().out)
    assert empty_payload["violations"][0]["message"] == "staged guard.lock check failed"


def test_json_format_diff_base_and_commit_range_end_to_end(tmp_path, monkeypatch, capsys) -> None:
    from guard_repo_harness import _commit_files, _init_guard_repo

    repo = _init_guard_repo(str(tmp_path))
    base_sha = _commit_files(
        repo,
        "base",
        {"src/domain/mod.py": "def calc(x: int) -> int:\n    return x + 1\n"},
        include_guards=True,
    )
    clean_sha = _commit_files(
        repo,
        "clean change",
        {"src/domain/mod.py": "def calc(x: int) -> int:\n    return x + 2\n"},
    )

    monkeypatch.chdir(repo)
    assert ai_slop_scanner.main(["--diff-base", base_sha, "--head-ref", clean_sha, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"exit_code": 0, "schema_version": 1, "violations": []}
    assert ai_slop_scanner.main(["--commit-range", f"{base_sha}..{clean_sha}", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"exit_code": 0, "schema_version": 1, "violations": []}

    bad_sha = _commit_files(
        repo,
        "slop change",
        {"src/domain/mod.py": "def calc(x: int) -> int:\n    return x + 2  # type: " + "ignore\n"},
    )

    assert ai_slop_scanner.main(["--diff-base", base_sha, "--head-ref", bad_sha, "--format", "json"]) == 1
    diff_payload = json.loads(capsys.readouterr().out)
    assert diff_payload["exit_code"] == 1
    assert any(v["category"] == "unjustified_lint_escape" and v["file"] == "src/domain/mod.py" for v in diff_payload["violations"])

    assert ai_slop_scanner.main(["--commit-range", f"{base_sha}..{bad_sha}", "--format", "json"]) == 1
    range_payload = json.loads(capsys.readouterr().out)
    assert range_payload["exit_code"] == 1
    assert any(v["category"] == "unjustified_lint_escape" and v["file"] == "src/domain/mod.py" for v in range_payload["violations"])


def test_json_format_shadow_note_stays_on_stderr(tmp_path, monkeypatch, capsys) -> None:
    bad_ts = tmp_path / "bad.ts"
    bad_ts.write_text("// @ts-" + "nocheck\nexport const val = 42;\n", encoding="utf-8")
    monkeypatch.setenv("AGENT_RATCHET_SHADOW", "1")

    rc = ai_slop_scanner.main(["--format", "json", str(bad_ts)])

    assert rc == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["exit_code"] == 1
    assert "agent-ratchet shadow:" in captured.err
    assert "agent-ratchet shadow:" not in captured.out


def test_analysis_error_categories_and_format_violations_json() -> None:
    assert ai_slop_scanner.ANALYSIS_ERROR_CATEGORIES == frozenset(
        {"syntax_error", "guard_analysis_error", "php_parse_degraded", "magento_xml_degraded"}
    )
    sample = [SlopViolation("a.py", 12, "syntax_error", "invalid syntax", "def f(:")]
    raw = ai_slop_scanner.format_violations_json(sample, 2)
    assert json.loads(raw) == {
        "schema_version": 1,
        "exit_code": 2,
        "violations": [
            {
                "file": "a.py",
                "line": 12,
                "category": "syntax_error",
                "message": "invalid syntax",
                "snippet": "def f(:",
            }
        ],
    }
