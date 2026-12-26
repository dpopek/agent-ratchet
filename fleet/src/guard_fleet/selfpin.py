"""guard-fleet self-pin: validate a tag like a target and rewrite self.lock and [[local_pin]] targets atomically."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from . import confirm, env
from .config import FleetConfig, LocalPin
from .deps import Deps
from .exits import FleetExit, UsageError
from .git import Git
from .localpins import preflight_local_pins, update_local_pin
from .locks import RunLock
from .mirror import refresh_mirror
from .target import validate_target


def _write_self_lock(config_dir: Path, self_lock: Path, sha: str) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=config_dir, delete=False)
    try:
        with tmp:
            tmp.write((sha + "\n").encode("ascii"))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp.name, 0o644)
        os.replace(tmp.name, self_lock)
        dir_fd = os.open(config_dir, os.O_RDONLY)  # make the rename durable
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp.name)
        except FileNotFoundError:
            pass
        raise


def run_self_pin(
    deps: Deps,
    git: Git,
    tag: str,
    cfg: FleetConfig | None = None,
    *,
    include_local_pins: bool = True,
) -> FleetExit:
    lock = RunLock(deps.dirs.run_lock)
    if not lock.acquire(exclusive=True):
        raise UsageError(f"lock busy: another guard-fleet run holds {deps.dirs.run_lock}")
    try:
        mirror = refresh_mirror(deps, git)
        target = validate_target(git, mirror, tag)
        active_pins: tuple[LocalPin, ...] = ()
        if include_local_pins and cfg is not None and cfg.local_pins:
            active_pins = preflight_local_pins(cfg.local_pins, target.sha)
        try:
            current = deps.dirs.self_lock.read_text(encoding="utf-8").strip() or "missing"
        except OSError:
            current = "missing"
        table = f"self.lock: {current}\nnew pin:   {target.tag} {target.sha}\n"
        for pin in active_pins:
            table += f"local pin: {pin.short} ({pin.pin_kind}) -> {pin.path}\n"
        reason = confirm.reason_text("self-pin", target.tag, target.sha, {},
                                     markers=env.agent_markers_present(deps.environ))
        confirm.ask(deps, table, reason)
        _write_self_lock(deps.dirs.config_dir, deps.dirs.self_lock, target.sha)
        for pin in active_pins:
            update_local_pin(deps, git, mirror, pin, target.sha)
        return FleetExit.OK
    finally:
        lock.release()
