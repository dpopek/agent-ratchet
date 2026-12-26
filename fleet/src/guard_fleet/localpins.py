"""Inspection of machine-local ``[[local_pin]]`` targets (TOML SHAs and venv receipts)."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

from .config import LocalPin
from .deps import Deps
from .git import Git
from .target import release_tag_for
from .venvinfo import installed_commit

SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")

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


def _read_pin_text(pin: LocalPin) -> tuple[str | None, LocalPinRelation | None, str]:
    try:
        return pin.path.read_text(encoding="utf-8"), None, ""
    except FileNotFoundError:
        return None, ("ABSENT" if pin.optional else "MISSING"), ""
    except UnicodeDecodeError:
        return None, "INVALID", "invalid UTF-8"
    except OSError as exc:
        return None, "INVALID", f"unreadable file: {exc.strerror or exc}"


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
    raw_text, missing_rel, missing_note = _read_pin_text(pin)
    if raw_text is None:
        assert missing_rel is not None
        return LocalPinStatus(pin.short, pin.pin_kind, pin.path, None, None, None, missing_rel, missing_note)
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
