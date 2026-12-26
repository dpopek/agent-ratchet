"""guard-fleet self-pin: validate a tag like a target and rewrite self.lock and [[local_pin]] targets atomically."""

from __future__ import annotations

from pathlib import Path

from . import confirm, env
from .config import FleetConfig
from .deps import Deps
from .exits import FleetExit, UsageError
from .git import Git
from .localpins import PlannedLocalPin, atomic_write_text, preflight_local_pins, update_local_pin
from .locks import RunLock
from .mirror import refresh_mirror
from .target import validate_target


def _write_self_lock(config_dir: Path, self_lock: Path, sha: str) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(self_lock, sha + "\n", mode=0o644, encoding="ascii")


def _preview_pin_line(planned: PlannedLocalPin, target_sha: str) -> str:
    pin = planned.pin
    if pin.pin_kind == "venv_receipt":
        return (
            f"local pin: {pin.short} (venv_receipt) {planned.old_ref} -> "
            f"{target_sha[:12]}  {pin.path} (venv: {pin.venv})\n"
        )
    return f"local pin: {pin.short} ({pin.pin_kind}) {planned.old_ref} -> {target_sha[:12]}  {pin.path}\n"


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
        active_pins: tuple[PlannedLocalPin, ...] = ()
        if include_local_pins and cfg is not None and cfg.local_pins:
            active_pins = preflight_local_pins(deps, git, mirror, cfg.local_pins, target.sha)
        try:
            current = deps.dirs.self_lock.read_text(encoding="utf-8").strip() or "missing"
        except OSError:
            current = "missing"
        table = f"self.lock: {current}\nnew pin:   {target.tag} {target.sha}\n"
        for planned in active_pins:
            table += _preview_pin_line(planned, target.sha)
        reason = confirm.reason_text("self-pin", target.tag, target.sha, {},
                                     markers=env.agent_markers_present(deps.environ))
        confirm.ask(deps, table, reason)
        _write_self_lock(deps.dirs.config_dir, deps.dirs.self_lock, target.sha)
        updated = ["self.lock"]
        for planned in active_pins:
            try:
                msg = update_local_pin(deps, git, mirror, planned.pin, target.sha)
            except UsageError as exc:
                raise UsageError(f"{exc} (already updated: {', '.join(updated)})") from exc
            deps.out.write(f"{msg}\n")
            updated.append(planned.pin.short)
        return FleetExit.OK
    finally:
        lock.release()
