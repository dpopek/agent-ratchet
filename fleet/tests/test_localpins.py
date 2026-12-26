"""Tests for local pin inspection and status reporting."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from fakes import FakeConfirm, Route, make_deps, real_git
from guard_fleet import cli
from guard_fleet.config import FleetConfig, LocalPin
from guard_fleet.env import base_child_env
from guard_fleet.exits import FleetExit, UsageError
from guard_fleet.localpins import LocalPinStatus, inspect_local_pins, rewrite_toml_sha_text, update_local_pin
from guard_fleet.mirror import UPSTREAM_URL
from guard_fleet.selfpin import run_self_pin
from guard_fleet.status import StatusReport, collect_status, render_status, run_status
from guard_fleet.target import Target
from repos import make_bare, make_upstream, redirect, sha_of

_V1_FILES = {"README": "v1\n"}
_V2_FILES = {"README": "v2\n"}


def _setup_mirror(tmp_path: Path, home: Path):
    bare = make_upstream(tmp_path / "up", {"v4.0.0": _V1_FILES, "v4.0.1": _V2_FILES})
    redirect(home, UPSTREAM_URL, bare)
    shas = {tag: sha_of(bare, tag) for tag in ("v4.0.0", "v4.0.1")}
    environ = base_child_env(os.environ, tool_bin=Path("/nonexistent"))
    environ["HOME"] = str(home)
    return bare, shas, environ


def _seed_env(tmp_path: Path, home: Path, pins: tuple[LocalPin, ...], routes=()):
    _bare, shas, environ = _setup_mirror(tmp_path, home)
    deps = make_deps(home, routes=routes, environ=environ)
    cfg = FleetConfig(worktree_root=tmp_path / "wt", consumers=(), local_pins=pins)
    return deps, cfg, shas


def _venv_route(venv: Path, output: str | None, rc: int = 0) -> Route:
    py = str(venv / "bin" / "python")
    stdout = (output + "\n").encode("utf-8") if output is not None else b""
    return Route(match=lambda a: a[:2] == (py, "-I"), rc=rc, stdout=stdout)


def test_status_reports_current_and_behind_toml_sha(tmp_path: Path, fleet_home: Path) -> None:
    cfg_file = tmp_path / "local-cfg.toml"
    pin = LocalPin(short="local-cfg", path=cfg_file, pin_kind="toml_sha", toml_table="ratchet", toml_key="sha")
    deps, cfg, shas = _seed_env(tmp_path, fleet_home, (pin,))
    old_sha, new_sha = shas["v4.0.0"], shas["v4.0.1"]

    deps.dirs.self_lock.parent.mkdir(parents=True, exist_ok=True)
    deps.dirs.self_lock.write_text(new_sha + "\n", encoding="utf-8")
    cfg_file.write_text(f'[ratchet]\nsha = "{old_sha}"\n', encoding="utf-8")

    behind_report = collect_status(deps, cfg)
    assert len(behind_report.local_pins) == 1
    entry = behind_report.local_pins[0]
    assert entry.short == "local-cfg"
    assert entry.recorded_sha == old_sha
    assert entry.recorded_tag == "v4.0.0"
    assert entry.relation == "BEHIND"

    cfg_file.write_text(f'[ratchet]\nsha = "{new_sha}"\n', encoding="utf-8")
    current_report = collect_status(deps, cfg)
    assert current_report.local_pins[0].relation == "CURRENT"
    assert current_report.local_pins[0].recorded_tag == "v4.0.1"


def test_venv_receipt_detects_binary_commit_mismatch(tmp_path: Path, fleet_home: Path) -> None:
    receipt = tmp_path / "local-venv" / "commit"
    receipt.parent.mkdir(parents=True)
    venv = tmp_path / "local-venv" / "venv"
    pin = LocalPin(short="local-venv", path=receipt, pin_kind="venv_receipt", venv=venv)
    deps, cfg, shas = _seed_env(tmp_path, fleet_home, (pin,))
    old_sha, new_sha = shas["v4.0.0"], shas["v4.0.1"]
    deps.run.routes.append(_venv_route(venv, old_sha))

    deps.dirs.self_lock.parent.mkdir(parents=True, exist_ok=True)
    deps.dirs.self_lock.write_text(new_sha + "\n", encoding="utf-8")
    receipt.write_text(new_sha + "\n", encoding="utf-8")

    report = collect_status(deps, cfg)
    entry = report.local_pins[0]
    assert entry.relation == "VENV-MISMATCH"
    assert entry.recorded_sha == new_sha
    assert entry.installed_sha == old_sha
    assert new_sha[:12] in entry.note
    assert old_sha[:12] in entry.note


def test_optional_vs_required_missing_local_pins(tmp_path: Path, fleet_home: Path) -> None:
    opt_pin = LocalPin(short="opt-cfg", path=tmp_path / "absent.toml", pin_kind="toml_sha",
                       optional=True, toml_table="ratchet", toml_key="sha")
    req_pin = LocalPin(short="req-cfg", path=tmp_path / "missing.toml", pin_kind="toml_sha",
                       optional=False, toml_table="ratchet", toml_key="sha")
    bad_file = tmp_path / "broken.toml"
    bad_file.write_text("[ratchet\nsha = 'abc'\n", encoding="utf-8")
    bad_pin = LocalPin(short="bad-cfg", path=bad_file, pin_kind="toml_sha",
                       optional=False, toml_table="ratchet", toml_key="sha")

    deps, cfg, _shas = _seed_env(tmp_path, fleet_home, (opt_pin, req_pin, bad_pin))
    report = collect_status(deps, cfg)
    by_short = {p.short: p for p in report.local_pins}
    assert by_short["opt-cfg"].relation == "ABSENT"
    assert by_short["req-cfg"].relation == "MISSING"
    assert by_short["bad-cfg"].relation == "INVALID"


def test_render_status_includes_local_pins_section_without_gh_calls(tmp_path: Path, fleet_home: Path) -> None:
    cfg_file = tmp_path / "local-cfg.toml"
    receipt = tmp_path / "local-venv" / "commit"
    receipt.parent.mkdir(parents=True)
    venv = tmp_path / "local-venv" / "venv"

    pins = (
        LocalPin(short="local-cfg", path=cfg_file, pin_kind="toml_sha", toml_table="ratchet", toml_key="sha"),
        LocalPin(short="local-venv", path=receipt, pin_kind="venv_receipt", venv=venv),
        LocalPin(short="opt-pin", path=tmp_path / "missing.toml", pin_kind="toml_sha",
                 optional=True, toml_table="ratchet", toml_key="sha"),
    )
    deps, cfg, shas = _seed_env(tmp_path, fleet_home, pins)
    old_sha, new_sha = shas["v4.0.0"], shas["v4.0.1"]
    cfg_file.write_text(f'[ratchet]\nsha = "{old_sha}"\n', encoding="utf-8")
    receipt.write_text(new_sha + "\n", encoding="utf-8")
    deps.run.routes.append(_venv_route(venv, None, rc=1))

    assert run_status(deps, cfg) == 0
    assert not any(call[0][:1] == ("gh",) for call in deps.run.calls)
    out = deps.out.getvalue()
    assert "local pins:" in out
    assert "local-cfg" in out and "v4.0.0" in out and "BEHIND" in out
    assert "local-venv" in out and "v4.0.1" in out and "VENV-MISMATCH" in out
    assert f"recorded {new_sha[:12]} != venv missing" in out
    assert "opt-pin" in out and "ABSENT" in out


def test_inspect_local_pins_edge_cases(tmp_path: Path, fleet_home: Path) -> None:
    cfg_file = tmp_path / "cfg.toml"
    cfg_file.write_text('[ratchet]\nsha = "' + "a" * 40 + '"\n', encoding="utf-8")
    bad_key_file = tmp_path / "badkey.toml"
    bad_key_file.write_text('[ratchet]\nsha = "not-a-sha"\n', encoding="utf-8")
    bad_receipt = tmp_path / "bad_commit"
    bad_receipt.write_text("Z" * 40 + "\n", encoding="utf-8")
    ok_receipt = tmp_path / "ok_commit"
    ok_receipt.write_text("b" * 40 + "\n", encoding="utf-8")
    venv = tmp_path / "venv"

    pins = (
        LocalPin(short="no-ref", path=cfg_file, pin_kind="toml_sha", toml_table="ratchet", toml_key="sha"),
        LocalPin(short="bad-key", path=bad_key_file, pin_kind="toml_sha", toml_table="ratchet", toml_key="sha"),
        LocalPin(short="bad-rec", path=bad_receipt, pin_kind="venv_receipt", venv=venv),
        LocalPin(short="ok-rec", path=ok_receipt, pin_kind="venv_receipt", venv=venv),
    )
    deps, _cfg, _shas = _seed_env(tmp_path, fleet_home, pins)
    deps.run.routes.append(_venv_route(venv, "b" * 40))
    git = real_git()
    mirror = make_bare(tmp_path, "empty-mirror")

    results = inspect_local_pins(deps, git, mirror, pins, reference_sha=None)
    by_short = {r.short: r for r in results}
    assert by_short["no-ref"].relation == "BEHIND"
    assert by_short["no-ref"].note == "no reference pin"
    assert by_short["bad-key"].relation == "INVALID"
    assert by_short["bad-rec"].relation == "INVALID"
    assert by_short["ok-rec"].relation == "BEHIND"
    assert by_short["ok-rec"].note == "no reference pin"


def test_render_status_empty_local_pins_is_unchanged() -> None:
    report = StatusReport((), Target("v4.0.1", "a" * 40, (4, 0, 1)), None, None)
    rendered = render_status(report)
    assert "local pins:" not in rendered
    assert rendered == f"Latest v4 tag: v4.0.1 ({'a' * 12})\nFleet: self.lock pin: none; newest v4 tag: v4.0.1\n"
    with_pin = StatusReport(
        (),
        Target("v4.0.1", "a" * 40, (4, 0, 1)),
        None,
        None,
        (LocalPinStatus("x", "toml_sha", Path("/tmp/x"), None, None, None, "ABSENT"),),
    )
    assert "local pins:" in render_status(with_pin)


def test_toml_sha_rewrites_only_target_table_and_preserves_comments(tmp_path: Path, fleet_home: Path) -> None:
    old_sha = "1" * 40
    other_sha = "2" * 40
    new_sha = "a" * 40
    raw_before = (
        "# Local tool configuration\n"
        "# Keep comments intact\n"
        "\n"
        "[other]\n"
        f'sha = "{other_sha}"  # unrelated sha\n'
        "\n"
        "# Ratchet section header comment\n"
        "[ratchet]\n"
        f'  sha = "{old_sha}"  # pinned release\n'
        'mode = "strict"\n'
        "\n"
        "[[repo]]\n"
        'name = "alpha"\n'
        'baselines = "tests/baselines"\n'
        "\n"
        "[[repo]]\n"
        'name = "beta"\n'
        'baselines = "tests/baselines"\n'
    )
    cfg_file = tmp_path / "local-cfg.toml"
    cfg_file.write_text(raw_before, encoding="utf-8")
    cfg_file.chmod(0o600)

    pin = LocalPin(short="local-cfg", path=cfg_file, pin_kind="toml_sha", toml_table="ratchet", toml_key="sha")
    deps, _cfg, _shas = _seed_env(tmp_path, fleet_home, (pin,))
    git = real_git()
    mirror = make_bare(tmp_path, "mirror")

    update_local_pin(deps, git, mirror, pin, new_sha)

    raw_after = cfg_file.read_text(encoding="utf-8")
    assert raw_after != raw_before
    assert raw_before.count("#") == raw_after.count("#")
    assert f'  sha = "{new_sha}"  # pinned release' in raw_after
    assert f'sha = "{other_sha}"  # unrelated sha' in raw_after
    assert 'baselines = "tests/baselines"' in raw_after
    assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600

    # Direct rewrite_toml_sha_text checks: single quotes, missing/duplicate sections, invalid SHA
    single_quoted = "[ratchet]\r\nsha = '" + old_sha.upper() + "' # single\r\n[other]\r\nsha = '" + other_sha + "'\r\n"
    assert rewrite_toml_sha_text(single_quoted, "ratchet", "sha", new_sha) == (
        f"[ratchet]\r\nsha = '{new_sha}' # single\r\n[other]\r\nsha = '{other_sha}'\r\n"
    )
    with pytest.raises(UsageError):
        rewrite_toml_sha_text(raw_before, "ratchet", "sha", "not-a-sha")
    with pytest.raises(UsageError):
        rewrite_toml_sha_text("[[ratchet]]\nsha = '" + old_sha + "'\n", "ratchet", "sha", new_sha)
    with pytest.raises(UsageError):
        rewrite_toml_sha_text("[ratchet]\n[ratchet]\nsha = '" + old_sha + "'\n", "ratchet", "sha", new_sha)
    with pytest.raises(UsageError):
        rewrite_toml_sha_text(f"[ratchet]\nsha = '{old_sha}'\nsha = '{other_sha}'\n", "ratchet", "sha", new_sha)
    with pytest.raises(UsageError):
        rewrite_toml_sha_text(f"[other]\nsha = '{other_sha}'\n", "ratchet", "sha", new_sha)


def test_venv_receipt_installs_from_local_mirror_before_writing_commit(tmp_path: Path, fleet_home: Path) -> None:
    receipt = tmp_path / "local-venv" / "commit"
    venv = tmp_path / "local-venv" / "venv"
    pin = LocalPin(short="local-venv", path=receipt, pin_kind="venv_receipt", venv=venv, extras="php", python="3.11")
    deps, _cfg, shas = _seed_env(tmp_path, fleet_home, (pin,))
    target_sha = shas["v4.0.1"]
    mirror = fleet_home / ".local" / "share" / "guard-fleet" / "mirror.git"
    mirror.mkdir(parents=True, exist_ok=True)
    state = {"installed": ""}

    def on_install(argv, cwd, env):
        state["installed"] = target_sha
        return None

    deps.run.routes.extend([
        Route(match=("pgrep", "-f", f"{venv}/bin/"), rc=1),
        Route(match=("uv", "venv", "--clear", "--python", "3.11", str(venv)), rc=0),
        Route(match=("uv", "pip", "install", "--python", f"{venv}/bin/python", "--no-config",
                     f"agent-ratchet[php] @ git+file://{mirror}@{target_sha}"),
              rc=0, effect=on_install),
        Route(match=lambda a: a[:2] == (str(venv / "bin" / "python"), "-I"),
              effect=lambda a, cwd, env: _venv_route_result(a, state["installed"])),
    ])

    update_local_pin(deps, real_git(), mirror, pin, target_sha)

    assert receipt.read_text(encoding="utf-8") == f"{target_sha}\n"
    assert any(call[0][:3] == ("uv", "venv", "--clear") and call[1] == mirror for call in deps.run.calls)
    assert any(call[0][:3] == ("uv", "pip", "install") and "--no-config" in call[0] and call[1] == mirror
               for call in deps.run.calls)


def _venv_route_result(argv, sha: str):
    from guard_fleet.proc import Result

    if not sha:
        return Result(argv, 1, b"", b"", False)
    return Result(argv, 0, (sha + "\n").encode("utf-8"), b"", False)


def test_venv_receipt_leaves_commit_untouched_when_in_use_or_install_fails(tmp_path: Path, fleet_home: Path) -> None:
    receipt = tmp_path / "local-venv" / "commit"
    receipt.parent.mkdir(parents=True)
    venv = tmp_path / "local-venv" / "venv"
    pin = LocalPin(short="local-venv", path=receipt, pin_kind="venv_receipt", venv=venv)
    deps, _cfg, shas = _seed_env(tmp_path, fleet_home, (pin,))
    old_sha, new_sha = shas["v4.0.0"], shas["v4.0.1"]
    mirror = fleet_home / ".local" / "share" / "guard-fleet" / "mirror.git"
    mirror.mkdir(parents=True, exist_ok=True)

    receipt.write_text(old_sha + "\n", encoding="utf-8")
    deps.run.routes[:] = [Route(match=("pgrep", "-f", f"{venv}/bin/"), rc=0)]
    with pytest.raises(UsageError, match="venv in use"):
        update_local_pin(deps, real_git(), mirror, pin, new_sha)
    assert receipt.read_text(encoding="utf-8") == old_sha + "\n"
    assert not any(call[0][:1] == ("uv",) for call in deps.run.calls)

    deps.run.calls.clear()
    deps.run.routes[:] = [
        Route(match=("pgrep", "-f", f"{venv}/bin/"), rc=1),
        Route(match=("uv", "venv", "--clear", "--python", "3.11", str(venv)), rc=0),
        Route(match=("uv", "pip", "install"), rc=1, stderr=b"install boom"),
    ]
    with pytest.raises(UsageError):
        update_local_pin(deps, real_git(), mirror, pin, new_sha)
    assert receipt.read_text(encoding="utf-8") == old_sha + "\n"

    # Mismatched installed_commit also leaves receipt untouched, and empty extras uses unbracketed package spec
    deps.run.calls.clear()
    deps.run.routes[:] = [
        Route(match=("pgrep", "-f", f"{venv}/bin/"), rc=1),
        Route(match=("uv", "venv", "--clear", "--python", "3.11", str(venv)), rc=0),
        Route(match=("uv", "pip", "install", "--python", f"{venv}/bin/python", "--no-config",
                     f"agent-ratchet @ git+file://{mirror}@{new_sha}"), rc=0),
        Route(match=lambda a: a[:2] == (str(venv / "bin" / "python"), "-I"),
              effect=lambda a, cwd, env: _venv_route_result(a, old_sha)),
    ]
    with pytest.raises(UsageError, match="installed commit"):
        update_local_pin(deps, real_git(), mirror, pin, new_sha)
    assert receipt.read_text(encoding="utf-8") == old_sha + "\n"


def test_self_pin_skips_absent_optional_and_rejects_missing_required(
    tmp_path: Path, fleet_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bare, shas, environ = _setup_mirror(tmp_path, fleet_home)
    old_sha, new_sha = shas["v4.0.0"], shas["v4.0.1"]
    git = real_git()

    # 1) Missing required local pin aborts BEFORE confirm.ask and BEFORE writing self.lock
    missing_req = tmp_path / "missing-req.toml"
    req_pin = LocalPin(short="req-cfg", path=missing_req, pin_kind="toml_sha",
                       optional=False, toml_table="ratchet", toml_key="sha")
    confirm1 = FakeConfirm(["approved"])
    deps1 = make_deps(fleet_home, confirm=confirm1, environ=environ)
    cfg1 = FleetConfig(worktree_root=tmp_path / "wt", consumers=(), local_pins=(req_pin,))
    with pytest.raises(UsageError):
        run_self_pin(deps1, git, "v4.0.1", cfg1)
    assert confirm1.reasons == []
    assert not deps1.dirs.self_lock.exists()

    # 1b) Malformed TOML local pin fails fast BEFORE confirm.ask and BEFORE writing self.lock
    broken_cfg = tmp_path / "broken.toml"
    broken_cfg.write_text("[ratchet\nsha = 'bad'\n", encoding="utf-8")
    broken_pin = LocalPin(short="broken-cfg", path=broken_cfg, pin_kind="toml_sha",
                          optional=False, toml_table="ratchet", toml_key="sha")
    confirm_broken = FakeConfirm(["approved"])
    deps_broken = make_deps(fleet_home, confirm=confirm_broken, environ=environ)
    with pytest.raises(UsageError):
        run_self_pin(deps_broken, git, "v4.0.1", FleetConfig(tmp_path / "wt", (), (broken_pin,)))
    assert confirm_broken.reasons == []
    assert not deps_broken.dirs.self_lock.exists()

    # 2) Present required pin + absent optional pin -> optional skipped, present updated, self.lock updated
    present_cfg = tmp_path / "present.toml"
    present_cfg.write_text(f'[ratchet]\nsha = "{old_sha}"\n', encoding="utf-8")
    absent_opt = tmp_path / "absent-opt.toml"
    pin_present = LocalPin(short="local-cfg", path=present_cfg, pin_kind="toml_sha",
                           optional=False, toml_table="ratchet", toml_key="sha")
    pin_opt = LocalPin(short="opt-cfg", path=absent_opt, pin_kind="toml_sha",
                       optional=True, toml_table="ratchet", toml_key="sha")
    confirm2 = FakeConfirm(["approved"])
    deps2 = make_deps(fleet_home, confirm=confirm2, environ=environ)
    cfg2 = FleetConfig(worktree_root=tmp_path / "wt", consumers=(), local_pins=(pin_present, pin_opt))
    assert run_self_pin(deps2, git, "v4.0.1", cfg2) == FleetExit.OK
    assert len(confirm2.reasons) == 1
    assert "local-cfg" in deps2.out.getvalue()
    assert deps2.dirs.self_lock.read_text(encoding="utf-8") == f"{new_sha}\n"
    assert f'sha = "{new_sha}"' in present_cfg.read_text(encoding="utf-8")
    assert not absent_opt.exists()

    # 3) CLI --no-local-pins updates ONLY self.lock
    present_cfg.write_text(f'[ratchet]\nsha = "{old_sha}"\n', encoding="utf-8")
    deps3 = make_deps(fleet_home, confirm=FakeConfirm(["approved"]), environ=environ)
    deps3.dirs.consumers_toml.parent.mkdir(parents=True, exist_ok=True)
    deps3.dirs.consumers_toml.write_text(
        f'worktree_root = "{tmp_path}/wt"\n\n'
        '[[local_pin]]\n'
        'short = "local-cfg"\n'
        f'path = "{present_cfg}"\n'
        'pin_kind = "toml_sha"\n'
        'toml_table = "ratchet"\n'
        'toml_key = "sha"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "default_deps", lambda: deps3)
    monkeypatch.setattr(cli, "installed_sha", lambda: old_sha)
    assert cli.main(["--expect-sha", old_sha, "self-pin", "v4.0.1", "--no-local-pins"]) == 0
    assert deps3.dirs.self_lock.read_text(encoding="utf-8") == f"{new_sha}\n"
    assert f'sha = "{old_sha}"' in present_cfg.read_text(encoding="utf-8")

    # 4) CLI without --no-local-pins updates BOTH self.lock and present local_pin
    deps4 = make_deps(fleet_home, confirm=FakeConfirm(["approved"]), environ=environ)
    monkeypatch.setattr(cli, "default_deps", lambda: deps4)
    assert cli.main(["--expect-sha", old_sha, "self-pin", "v4.0.1"]) == 0
    assert deps4.dirs.self_lock.read_text(encoding="utf-8") == f"{new_sha}\n"
    assert f'sha = "{new_sha}"' in present_cfg.read_text(encoding="utf-8")
