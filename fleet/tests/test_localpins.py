"""Tests for local pin inspection and status reporting."""

from __future__ import annotations

import os
from pathlib import Path

from fakes import Route, make_deps, real_git
from guard_fleet.config import FleetConfig, LocalPin
from guard_fleet.env import base_child_env
from guard_fleet.localpins import LocalPinStatus, inspect_local_pins
from guard_fleet.mirror import UPSTREAM_URL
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
