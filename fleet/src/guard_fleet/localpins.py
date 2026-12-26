"""Inspection and atomic updates of machine-local ``[[local_pin]]`` targets."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

from .config import LocalPin
from .deps import Deps
from .exits import UsageError
from .git import Git
from .proc import Result, low_priority_prefix
from .target import release_tag_for
from .venvinfo import installed_commit

SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_SECTION_START_RE = re.compile(r"^\s*\[")
_PGREP_TIMEOUT = 10
_INSTALL_TIMEOUT = 600

LocalPinRelation = Literal["CURRENT", "BEHIND", "VENV-MISMATCH", "ABSENT", "MISSING", "INVALID"]


@dataclass(frozen=True)
class LocalPinStatus:
    short: str
    pin_kind: str
    path: Path
    recorded_sha: str | None
    recorded_tag: str | None
    installed_sha: str | None
    relation: LocalPinRelation
    note: str = ""


@dataclass(frozen=True)
class PlannedLocalPin:
    pin: LocalPin
    old_ref: str


def _read_pin_text(pin: LocalPin) -> str | LocalPinStatus:
    try:
        return pin.path.read_text(encoding="utf-8")
    except FileNotFoundError:
        rel: LocalPinRelation = "ABSENT" if pin.optional else "MISSING"
        return LocalPinStatus(pin.short, pin.pin_kind, pin.path, None, None, None, rel, "")
    except UnicodeDecodeError:
        return LocalPinStatus(pin.short, pin.pin_kind, pin.path, None, None, None, "INVALID", "invalid UTF-8")
    except OSError as exc:
        return LocalPinStatus(
            pin.short, pin.pin_kind, pin.path, None, None, None, "INVALID",
            f"unreadable file: {exc.strerror or exc}",
        )


def _parse_toml_sha(pin: LocalPin, raw_text: str) -> tuple[str | None, str]:
    if pin.toml_table is None or pin.toml_key is None:
        return None, "missing toml_table or toml_key"
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        return None, f"invalid TOML: {exc}"
    table = data.get(pin.toml_table)
    if not isinstance(table, dict) or pin.toml_key not in table:
        return None, f"missing [{pin.toml_table}].{pin.toml_key}"
    value = table[pin.toml_key]
    if not isinstance(value, str) or not SHA_RE.match(value):
        return None, f"invalid SHA in [{pin.toml_table}].{pin.toml_key}"
    return value, ""


def _parse_receipt_sha(raw_text: str) -> tuple[str | None, str]:
    candidate = raw_text.strip()
    if not SHA_RE.match(candidate):
        return None, "invalid SHA in receipt"
    return candidate, ""


def _compare_to_reference(recorded_sha: str, reference_sha: str | None) -> tuple[LocalPinRelation, str]:
    if reference_sha is None:
        return "BEHIND", "no reference pin"
    if recorded_sha == reference_sha:
        return "CURRENT", ""
    return "BEHIND", ""


def _inspect_one_pin(deps: Deps, git: Git, mirror: Path, pin: LocalPin,
                     reference_sha: str | None) -> LocalPinStatus:
    loaded = _read_pin_text(pin)
    if isinstance(loaded, LocalPinStatus):
        return loaded
    raw_text = loaded
    if pin.pin_kind == "toml_sha":
        recorded_sha, parse_note = _parse_toml_sha(pin, raw_text)
    elif pin.pin_kind == "venv_receipt":
        recorded_sha, parse_note = _parse_receipt_sha(raw_text)
    else:
        recorded_sha, parse_note = None, f"unsupported pin_kind {pin.pin_kind!r}"
    if recorded_sha is None:
        return LocalPinStatus(pin.short, pin.pin_kind, pin.path, None, None, None, "INVALID", parse_note)
    recorded_tag = release_tag_for(git, mirror, recorded_sha)
    installed_sha: str | None = None
    if pin.pin_kind == "venv_receipt":
        installed_sha = installed_commit(deps.run, git.env, pin.venv) if pin.venv is not None else None
        if installed_sha != recorded_sha:
            venv_desc = installed_sha[:12] if installed_sha is not None else "missing"
            note = f"recorded {recorded_sha[:12]} != venv {venv_desc}"
            return LocalPinStatus(pin.short, pin.pin_kind, pin.path, recorded_sha, recorded_tag,
                                  installed_sha, "VENV-MISMATCH", note)
    relation, note = _compare_to_reference(recorded_sha, reference_sha)
    return LocalPinStatus(pin.short, pin.pin_kind, pin.path, recorded_sha, recorded_tag,
                          installed_sha, relation, note)


def inspect_local_pins(deps: Deps, git: Git, mirror: Path, pins: Sequence[LocalPin],
                       *, reference_sha: str | None) -> tuple[LocalPinStatus, ...]:
    """Inspect each configured ``[[local_pin]]`` without network or ``gh`` calls."""
    return tuple(_inspect_one_pin(deps, git, mirror, pin, reference_sha) for pin in pins)


def atomic_write_text(path: Path, text: str, mode: int, *, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(text.encode(encoding))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp.name, mode)
        os.replace(tmp.name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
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


def _section_span(lines: list[str], table: str) -> tuple[int, int]:
    header_re = re.compile(rf"^\s*\[\s*{re.escape(table)}\s*\]\s*(?:#.*)?$")
    matches: list[int] = []
    for idx, line in enumerate(lines):
        body = line.rstrip("\r\n")
        if not body.lstrip().startswith("[[") and header_re.match(body):
            matches.append(idx)
    if len(matches) != 1:
        raise UsageError(f"expected exactly one [{table}] section header, found {len(matches)}")
    start = matches[0] + 1
    end = len(lines)
    for idx in range(start, len(lines)):
        if _SECTION_START_RE.match(lines[idx].rstrip("\r\n")):
            end = idx
            break
    return start, end


def rewrite_toml_sha_text(raw_text: str, table: str, key: str, new_sha: str) -> str:
    """Rewrite a 40-char hex SHA in ``[table].key`` while preserving comments and formatting."""
    if not SHA_RE.match(new_sha):
        raise UsageError(f"invalid target SHA {new_sha!r}")
    lines = raw_text.splitlines(keepends=True)
    start, end = _section_span(lines, table)
    key_re = re.compile(rf"^(\s*{re.escape(key)}\s*=\s*)([\"'])[0-9a-fA-F]{{40}}\2(\s*(?:#.*)?)$")
    matched = 0
    for idx in range(start, end):
        body = lines[idx].rstrip("\r\n")
        match = key_re.match(body)
        if match is None:
            continue
        matched += 1
        eol = lines[idx][len(body):]
        lines[idx] = f"{match.group(1)}{match.group(2)}{new_sha}{match.group(2)}{match.group(3)}{eol}"
    if matched != 1:
        raise UsageError(f"expected exactly one {key!r} SHA line in [{table}], found {matched}")
    updated = "".join(lines)
    try:
        parsed = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"updated TOML is invalid: {exc}") from exc
    section = parsed.get(table)
    if not isinstance(section, dict) or section.get(key) != new_sha:
        raise UsageError(f"updated TOML verification failed for [{table}].{key}")
    return updated


def _check_venv_ready(deps: Deps, git: Git, mirror: Path, pin: LocalPin) -> Path:
    if pin.venv is None:
        raise UsageError(f"local_pin {pin.short!r}: missing venv")
    if pin.venv.is_file():
        raise UsageError(f"local_pin {pin.short!r}: venv path is a file: {pin.venv}")
    busy = deps.run(("pgrep", "-f", f"{pin.venv}/bin/"), cwd=mirror, env=git.env, timeout=_PGREP_TIMEOUT)
    if busy.rc == 1 and not busy.timed_out:
        return pin.venv
    if busy.rc == 0 and not busy.timed_out:
        raise UsageError(f"local_pin {pin.short!r}: venv in use ({pin.venv})")
    raise UsageError(
        f"local_pin {pin.short!r}: pgrep check failed (rc={busy.rc}, timed_out={busy.timed_out}) for {pin.venv}"
    )


def _preflight_toml_pin(pin: LocalPin, target_sha: str) -> PlannedLocalPin:
    if pin.toml_table is None or pin.toml_key is None:
        raise UsageError(f"local_pin {pin.short!r}: missing toml_table or toml_key")
    try:
        raw_text = pin.path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"local_pin {pin.short!r}: cannot read {pin.path}: {exc}") from exc
    try:
        parsed = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"local_pin {pin.short!r} ({pin.path}): invalid TOML: {exc}") from exc
    try:
        rewrite_toml_sha_text(raw_text, pin.toml_table, pin.toml_key, target_sha)
    except UsageError as exc:
        raise UsageError(f"local_pin {pin.short!r} ({pin.path}): {exc}") from exc
    old_val = parsed[pin.toml_table][pin.toml_key]
    return PlannedLocalPin(pin=pin, old_ref=old_val[:12])


def _preflight_venv_pin(deps: Deps, git: Git, mirror: Path, pin: LocalPin) -> PlannedLocalPin:
    _check_venv_ready(deps, git, mirror, pin)
    try:
        raw_text = pin.path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return PlannedLocalPin(pin=pin, old_ref="invalid")
    except OSError as exc:
        raise UsageError(f"local_pin {pin.short!r}: cannot read {pin.path}: {exc}") from exc
    recorded, _ = _parse_receipt_sha(raw_text)
    return PlannedLocalPin(pin=pin, old_ref=recorded[:12] if recorded is not None else "invalid")


def _preflight_one_pin(deps: Deps, git: Git, mirror: Path, pin: LocalPin,
                       target_sha: str) -> PlannedLocalPin | None:
    if not pin.path.exists():
        if pin.optional:
            return None
        raise UsageError(f"local_pin {pin.short!r}: missing required path {pin.path}")
    if pin.path.is_dir():
        raise UsageError(f"local_pin {pin.short!r}: path is a directory: {pin.path}")
    if pin.pin_kind == "toml_sha":
        return _preflight_toml_pin(pin, target_sha)
    if pin.pin_kind == "venv_receipt":
        return _preflight_venv_pin(deps, git, mirror, pin)
    raise UsageError(f"local_pin {pin.short!r}: unsupported pin_kind {pin.pin_kind!r}")


def preflight_local_pins(deps: Deps, git: Git, mirror: Path, pins: Sequence[LocalPin],
                         target_sha: str) -> tuple[PlannedLocalPin, ...]:
    """Validate required local pins before confirmation and return present pins to update."""
    planned: list[PlannedLocalPin] = []
    for pin in pins:
        item = _preflight_one_pin(deps, git, mirror, pin, target_sha)
        if item is not None:
            planned.append(item)
    return tuple(planned)


def _format_cmd_failure(pin: LocalPin, step: str, res: Result) -> str:
    err = res.stderr.decode("utf-8", errors="replace").strip()[-300:]
    if res.timed_out:
        detail = f"{err} (timed out)" if err else "timed out"
    else:
        detail = err
    suffix = f": {detail}" if detail else ""
    return f"local_pin {pin.short!r}: {step} failed (rc={res.rc}){suffix}"


def _update_toml_sha(pin: LocalPin, target_sha: str) -> str:
    if pin.toml_table is None or pin.toml_key is None:
        raise UsageError(f"local_pin {pin.short!r}: missing toml_table or toml_key")
    try:
        mode = stat.S_IMODE(pin.path.stat().st_mode)
        raw_text = pin.path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"local_pin {pin.short!r}: cannot read {pin.path}: {exc}") from exc
    try:
        updated = rewrite_toml_sha_text(raw_text, pin.toml_table, pin.toml_key, target_sha)
    except UsageError as exc:
        raise UsageError(f"local_pin {pin.short!r} ({pin.path}): {exc}") from exc
    atomic_write_text(pin.path, updated, mode)
    return f"{pin.short}: updated {pin.path} -> {target_sha[:12]}"


def _update_venv_receipt(deps: Deps, git: Git, mirror: Path, pin: LocalPin, target_sha: str) -> str:
    if not SHA_RE.match(target_sha):
        raise UsageError(f"invalid target SHA {target_sha!r}")
    if pin.path.is_dir():
        raise UsageError(f"local_pin {pin.short!r}: path is a directory: {pin.path}")
    venv = _check_venv_ready(deps, git, mirror, pin)
    venv.parent.mkdir(parents=True, exist_ok=True)
    prefix = low_priority_prefix()
    venv_res = deps.run(
        prefix + ("uv", "venv", "--clear", "--python", pin.python, str(venv)),
        cwd=mirror, env=git.env, timeout=_INSTALL_TIMEOUT,
    )
    if venv_res.rc != 0 or venv_res.timed_out:
        raise UsageError(_format_cmd_failure(pin, "uv venv", venv_res))
    pkg = f"agent-ratchet[{pin.extras}]" if pin.extras else "agent-ratchet"
    spec = f"{pkg} @ git+file://{mirror}@{target_sha}"
    pip_res = deps.run(
        prefix + ("uv", "pip", "install", "--python", f"{venv}/bin/python", "--no-config", spec),
        cwd=mirror, env=git.env, timeout=_INSTALL_TIMEOUT,
    )
    if pip_res.rc != 0 or pip_res.timed_out:
        raise UsageError(_format_cmd_failure(pin, "uv pip install", pip_res))
    got = installed_commit(deps.run, git.env, venv)
    if got != target_sha:
        raise UsageError(f"local_pin {pin.short!r}: installed commit {got or 'unknown'} != expected {target_sha}")
    mode = stat.S_IMODE(pin.path.stat().st_mode) if pin.path.exists() else 0o644
    atomic_write_text(pin.path, target_sha + "\n", mode, encoding="ascii")
    return f"{pin.short}: updated {pin.path} -> {target_sha[:12]}"


def update_local_pin(deps: Deps, git: Git, mirror: Path, pin: LocalPin, target_sha: str) -> str:
    """Atomically update a configured ``[[local_pin]]`` target to ``target_sha``."""
    if pin.pin_kind == "toml_sha":
        return _update_toml_sha(pin, target_sha)
    if pin.pin_kind == "venv_receipt":
        return _update_venv_receipt(deps, git, mirror, pin, target_sha)
    raise UsageError(f"local_pin {pin.short!r}: unsupported pin_kind {pin.pin_kind!r}")
