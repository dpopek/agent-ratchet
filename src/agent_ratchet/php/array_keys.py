"""Static PHP array-literal key evaluation and collision detection for PHPUnit `@dataProvider` arrays."""

from __future__ import annotations

from collections.abc import Sequence
import re
from typing import Any

from agent_ratchet.php.directives import PhpDecodeError

_PHP_SAFE_INT_MIN = -(2**31)
_PHP_SAFE_INT_MAX = 2**31 - 1
_CANONICAL_INT_KEY_RE = re.compile(r"\A(?:0|-?[1-9][0-9]*)\Z")
_INT_BASES = {"0x": 16, "0X": 16, "0b": 2, "0B": 2, "0o": 8, "0O": 8}
_SINGLE_QUOTE_ESCAPES = {r"\'": "'", r"\\": "\\"}
_DOUBLE_QUOTE_ESCAPES = {
    r'\"': '"',
    r"\\": "\\",
    r"\$": "$",
    r"\n": "\n",
    r"\r": "\r",
    r"\t": "\t",
    r"\v": "\v",
    r"\e": "\x1b",
    r"\f": "\f",
}
_STRING_QUOTES = {
    "string": ("'", _SINGLE_QUOTE_ESCAPES),
    "encapsed_string": ('"', _DOUBLE_QUOTE_ESCAPES),
}


def _text(node: Any, source: bytes) -> str:
    try:
        return source[node.start_byte : node.end_byte].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PhpDecodeError("non-UTF-8 text in PHP test source") from exc


def _clamp_php_int(val: int | None) -> int | None:
    if val is not None and _PHP_SAFE_INT_MIN <= val <= _PHP_SAFE_INT_MAX:
        return val
    return None


def _parse_php_uint(raw: str) -> int | None:
    clean = raw.replace("_", "")
    base = _INT_BASES.get(clean[:2], 10)
    if base != 10:
        clean = clean[2:]
    elif clean[:1] == "0" and clean != "0":
        base = 8
    try:
        return int(clean, base)
    except ValueError:
        return None


def _decode_string_child(child: Any, source: bytes, quote: str, escapes: dict[str, str]) -> str | None:
    if child.type == quote:
        return ""
    txt = _text(child, source)
    if child.type == "string_content":
        return txt
    if child.type == "escape_sequence":
        return escapes.get(txt)
    return None


def _decode_php_string(node: Any, source: bytes) -> str | None:
    quote, escapes = _STRING_QUOTES.get(node.type, ("", {}))
    raw = _text(node, source)
    if not quote or len(raw) < 2 or raw[0] != quote or raw[-1] != quote:
        return None
    pieces = [_decode_string_child(c, source, quote, escapes) for c in node.children]
    if None in pieces:
        return None
    return "".join(p for p in pieces if p is not None)


def _unary_int_key(node: Any, source: bytes) -> int | None:
    op, arg = node.child_by_field_name("operator"), node.child_by_field_name("argument")
    if op is None or arg is None or arg.type != "integer":
        return None
    sign = {"+": 1, "-": -1}.get(_text(op, source))
    parsed = _parse_php_uint(_text(arg, source))
    if sign is None or parsed is None:
        return None
    return _clamp_php_int(sign * parsed)


def _static_array_key(node: Any, source: bytes) -> int | str | None:
    if node.type == "integer":
        return _clamp_php_int(_parse_php_uint(_text(node, source)))
    if node.type == "unary_op_expression":
        return _unary_int_key(node, source)
    decoded = _decode_php_string(node, source)
    if decoded is not None and _CANONICAL_INT_KEY_RE.fullmatch(decoded):
        return _clamp_php_int(int(decoded))
    return decoded


def _record_int_key(key: int, next_int: int | None, saw_neg: bool) -> tuple[int, int | None, bool]:
    if key < 0:
        return key, next_int, True
    updated = key + 1 if next_int is None else max(next_int, key + 1)
    return key, updated, saw_neg


def _step_elem_key(
    elem: Any, source: bytes, next_int: int | None, saw_neg: bool
) -> tuple[int | str | None, int | None, bool]:
    parts = [c for c in elem.children if c.type != "comment"]
    if any(c.type == "variadic_unpacking" for c in parts):
        return None, next_int, saw_neg
    if len(parts) == 1:
        if next_int is None and saw_neg:
            return None, next_int, saw_neg
        cur = 0 if next_int is None else next_int
        return cur, cur + 1, saw_neg
    if len(parts) != 3 or parts[1].type != "=>":
        return None, next_int, saw_neg
    eff = _static_array_key(parts[0], source)
    if isinstance(eff, int):
        return _record_int_key(eff, next_int, saw_neg)
    return eff, next_int, saw_neg


def count_unique_initializers(elems: Sequence[Any], source: bytes) -> int | None:
    """Exact count when every `array_element_initializer` has a statically provable, collision-free PHP key."""
    seen: set[tuple[bool, int | str]] = set()
    next_int: int | None = None
    saw_neg = False
    for elem in elems:
        if elem.has_error:
            return None
        eff, next_int, saw_neg = _step_elem_key(elem, source, next_int, saw_neg)
        tag = (isinstance(eff, str), eff)
        if eff is None or tag in seen:
            return None
        seen.add(tag)
    return len(elems)


def count_unique_array_elements(arr_node: Any, source: bytes) -> int | None:
    """Exact element count when all elements have statically provable, collision-free PHP keys; else `None`."""
    elems: list[Any] = []
    for child in arr_node.children:
        if child.type == "array_element_initializer":
            elems.append(child)
        elif child.is_named and child.type != "comment":
            return None
    return count_unique_initializers(elems, source)
