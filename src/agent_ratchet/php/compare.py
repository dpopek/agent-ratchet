"""BASE/TARGET comparison of PHP facts: suppression and test tampering, parse degradation (spec R6)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agent_ratchet.facts.model import CanonicalFact
from agent_ratchet.git_guard_io import SlopViolation
from agent_ratchet.php.codes import within
from agent_ratchet.php.directives import FILE_SYMBOL
from agent_ratchet.php.extract import FILE, GAP, POINT, TEST, WINDOW, Analysis, analyze
from agent_ratchet.php.parser import EMPTY_LINE
from agent_ratchet.php.window_align import grown_windows
from agent_ratchet.transitions import FactState, evaluate

ADDED, REBOUND = "php_suppression_added", "php_suppression_rebound"
UNKNOWN_ANCHOR, EXPANDED = "php_suppression_anchor_unknown", "php_suppression_range_expanded"
REMOVED, WEAKENED, DEGRADED = "php_test_removed", "php_test_weakened", "php_parse_degraded"
_SILENCEABLE = frozenset({ADDED, REBOUND, EXPANDED})
_EMPTY = Analysis((), {})
# (symbol, tool, codes) -> the suppression is forced by a framework contract, so it is no finding (silenceable only).
Exempt = Callable[[str, str, tuple[str, ...]], bool]


def _codes(f: CanonicalFact) -> tuple[str, ...]:
    return tuple(f.identity["codes"])


def _anchor(f: CanonicalFact) -> tuple[Any, Any]:
    return (f.payload["anchor_ast_kind"], f.payload["anchor_norm_hash"])


def _no_wider(x: CanonicalFact, y: CanonicalFact) -> bool:
    """`x` suppresses nothing `y` does not (PHPCS codes by hierarchy, other tools exactly; see `php.codes`)."""
    return within(_codes(x), _codes(y), hierarchical=x.identity.get("tool") == "phpcs")


def _symbol(f: CanonicalFact) -> str:
    if f.kind == TEST:
        return f"{f.identity['class_fqn']}::{f.identity['method']}"
    return f.identity.get("symbol", FILE_SYMBOL)


def _strip_namespace(symbol: str) -> str:
    """`Ns\\Class::method` -> `Class::method` (R6: `R`/`C` entries compare symbols without the namespace prefix)."""
    head, sep, tail = symbol.partition("::")
    return head.rsplit("\\", 1)[-1] + sep + tail


def _keep(symbol: str) -> str:
    return symbol


def _all_symbols(an: Analysis) -> set[str]:
    return set(an.symbols) | {_symbol(f) for f in an.facts}


def _symbol_key(b: Analysis, t: Analysis, renamed: bool) -> Callable[[str], str]:
    """Grouping key: namespace stripped for `R`/`C` entries, unless the stripped symbol is ambiguous on either side.

    Ambiguity is decided per declaration head (the part before `::`), so a class and its methods share one key form.
    """
    if not renamed:
        return _keep
    clash: set[str] = set()
    for an in (b, t):
        heads = {s.partition("::")[0] for s in _all_symbols(an)}
        seen: Counter[str] = Counter(_strip_namespace(h) for h in heads)
        clash |= {h for h, n in seen.items() if n > 1}

    def key(symbol: str) -> str:
        short = _strip_namespace(symbol)
        return symbol if short.partition("::")[0] in clash else short

    return key


def _under(symbol: str, dead: set[str]) -> bool:
    return symbol in dead or any(d != FILE_SYMBOL and symbol.startswith(d + "::") for d in dead)


def _pair(
    base: list[CanonicalFact], target: list[CanonicalFact], ok: Callable[[CanonicalFact, CanonicalFact], bool]
) -> list[tuple[CanonicalFact, CanonicalFact]]:
    """Greedily pair target facts with base facts (source order), consuming both lists."""
    pairs: list[tuple[CanonicalFact, CanonicalFact]] = []
    for t in list(target):
        idx = next((i for i, b in enumerate(base) if ok(t, b)), None)
        if idx is not None:
            target.remove(t)
            pairs.append((t, base.pop(idx)))
    return pairs


class _Findings:
    """Findings keyed by (category, identity); a repeated identity collapses into one with a count."""

    def __init__(self, path: str, exceptions: Sequence[Mapping[str, Any]], exempt: Exempt | None = None) -> None:
        self.path = path
        self.trusted = {(e["path"], e["symbol"], e["tool"], tuple(sorted(e["codes"]))) for e in exceptions}
        self.exempt = exempt
        self.items: dict[tuple[str, str, str, tuple[str, ...]], list[int]] = {}

    def add(self, category: str, f: CanonicalFact) -> None:
        tool = f.identity.get("tool", "")
        key = (category, _symbol(f), tool, _codes(f))
        if category in _SILENCEABLE and (self.path, *key[1:]) in self.trusted:
            return
        if category in _SILENCEABLE and self.exempt is not None and self.exempt(*key[1:]):
            return
        entry = self.items.setdefault(key, [0, 1])
        entry[0] += 1
        entry[1] = max(entry[1], f.origin.line or 1)

    def violations(self) -> list[SlopViolation]:
        out = []
        for (category, symbol, tool, codes), (count, line) in self.items.items():
            label = f"{tool} [{', '.join(codes) or 'all'}] in {symbol}" + (f" (x{count})" if count > 1 else "")
            out.append(SlopViolation(self.path, line, category, f"{_MESSAGES[category]}: {label}", f"{tool} {','.join(codes)}".strip()))
        return out


_MESSAGES = {
    ADDED: "PHP suppression added",
    REBOUND: "PHP suppression re-pointed to another statement",
    UNKNOWN_ANCHOR: "PHP suppression with unresolved anchor",
    EXPANDED: "PHP suppression range expanded",
}


def _same_directive(x: CanonicalFact, y: CanonicalFact) -> bool:
    """Cross-symbol pairing; phpmd (name-only anchor) also needs an equal full declaration header."""
    return (
        x.identity["tool"] == y.identity["tool"]
        and _codes(x) == _codes(y)
        and _anchor(x) == _anchor(y)
        and x.payload.get("header_hash") == y.payload.get("header_hash")
    )


class PointMoves:
    """Cross-file candidates of one transition (4.3.1 F3): R6 "Renamed declaration" pairing across entries.

    `gone`: BASE point facts left unpaired whose origin symbol is absent from their entry's TARGET; `new`: (TARGET
    path, fact) left unpaired whose symbol is absent from their entry's BASE. Only `_movable` facts are collected.
    A pair must also show that the code moved, not just the directive: the same declaration name and the same
    normalized declaration (`_moved_with`), so a move together with an edit or a rename is reported (fail-closed).
    Callers that pass a `PointMoves` to `compare_php_analyses` must report `violations`, or the deferred facts are lost.
    """

    def __init__(self) -> None:
        self.gone: list[CanonicalFact] = []
        self.new: list[tuple[str, CanonicalFact]] = []

    def violations(self, exceptions: Sequence[Mapping[str, Any]], exempt: Exempt | None = None) -> list[SlopViolation]:
        """`php_suppression_added` for every new fact no gone fact pairs with (greedy, collection order)."""
        gone = list(self.gone)
        per_path: dict[str, _Findings] = {}
        for path, f in self.new:
            idx = next((i for i, g in enumerate(gone) if _moved_with(f, g)), None)
            if idx is not None:
                gone.pop(idx)
                continue
            per_path.setdefault(path, _Findings(path, exceptions, exempt)).add(ADDED, f)
        return [v for out in per_path.values() for v in out.violations()]


def _movable(f: CanonicalFact) -> bool:
    """A cross-file candidate: a known tool, inside a declaration, on a row that carries code.

    A blank or comment-only row (`EMPTY_LINE`) and file scope match any other file, so they never move.
    """
    digest = f.payload["anchor_norm_hash"]
    return (
        digest is not None
        and digest != EMPTY_LINE
        and f.identity["tool"] != "phpcs-unknown"
        and f.identity["symbol"] != FILE_SYMBOL
        and f.payload.get("decl_norm_hash") is not None
        and f.completeness == "complete"
    )


def _short_name(symbol: str) -> str:
    """`Ns\\Cls::method` -> `method`; `Ns\\Cls` -> `Cls`."""
    return symbol.rsplit("::", 1)[-1] if "::" in symbol else symbol.rsplit("\\", 1)[-1]


def _moved_with(new: CanonicalFact, gone: CanonicalFact) -> bool:
    """The directive is unchanged and so is the declaration it sits in (only the class or file around it moved)."""
    return (
        _same_directive(new, gone)
        and _short_name(new.identity["symbol"]) == _short_name(gone.identity["symbol"])
        and new.payload["decl_norm_hash"] == gone.payload["decl_norm_hash"]
    )


def _points(
    base: list[CanonicalFact],
    target: list[CanonicalFact],
    out: _Findings,
    key: Callable[[str], str],
    present: tuple[set[str], set[str]],
    moves: PointMoves | None = None,
    donate: bool = True,
) -> None:
    """`present`: keyed symbols with a declaration or facts in (BASE, TARGET); `moves` defers cross-file candidates.

    `donate`: BASE facts may fund cross-file moves (see `_donates`); new TARGET facts are deferred either way.
    """
    groups: dict[tuple[str, str], tuple[list[CanonicalFact], list[CanonicalFact]]] = {}
    for side, facts in ((0, base), (1, target)):
        for f in facts:
            groups.setdefault((key(f.identity["symbol"]), f.identity["tool"]), ([], []))[side].append(f)
    flagged: list[CanonicalFact] = []
    left_base: list[CanonicalFact] = []
    left_target: list[CanonicalFact] = []
    for b, t in groups.values():
        _pair(b, t, lambda x, y: _codes(x) == _codes(y) and _anchor(x) == _anchor(y))
        for x, _ in _pair(b, t, lambda x, y: _codes(x) == _codes(y)):
            out.add(REBOUND, x)
            flagged.append(x)
        _pair(b, t, lambda x, y: _no_wider(x, y) and _anchor(x) == _anchor(y))
        for x, _ in _pair(b, t, _no_wider):
            out.add(REBOUND, x)
            flagged.append(x)
        left_base.extend(b)
        left_target.extend(t)
    # Renamed declaration (R6): an unchanged directive pairs across symbols only from a gone origin to a new destination.
    in_base, in_target = present
    gone = [f for f in left_base if key(f.identity["symbol"]) not in in_target]
    new = [f for f in left_target if key(f.identity["symbol"]) not in in_base]
    # Strong pairs first: a declaration that only changed its class keeps its own fact, whatever the method order.
    for ok in (_moved_with, _same_directive):
        for x, _ in _pair(gone, new, ok):
            left_target.remove(x)
    deferred = [x for x in new if _movable(x)] if moves is not None else []
    if moves is not None:
        if donate:
            moves.gone.extend(x for x in gone if _movable(x))
        moves.new.extend((out.path, x) for x in deferred)
    for x in left_target:
        if any(x is d for d in deferred):
            continue
        out.add(ADDED, x)
        flagged.append(x)
    for x in flagged:
        if x.payload["anchor_norm_hash"] is None and x.identity["tool"] != "phpcs-unknown":
            out.add(UNKNOWN_ANCHOR, x)


def _files(base: list[CanonicalFact], target: list[CanonicalFact], out: _Findings) -> None:
    for tool in {f.identity["tool"] for f in target}:
        b = [f for f in base if f.identity["tool"] == tool]
        t = [f for f in target if f.identity["tool"] == tool]
        _pair(b, t, lambda x, y: _codes(x) == _codes(y))
        _pair(b, t, _no_wider)
        for x in t:
            out.add(ADDED, x)


def _windows(
    base: list[CanonicalFact],
    target: list[CanonicalFact],
    out: _Findings,
    key: Callable[[str], str],
    grown: set[tuple[int, tuple[str, ...]]],
) -> None:
    """`grown`: (line, codes) of TARGET windows covering existing code BASE left uncovered for those codes (R6)."""
    groups: dict[str, tuple[list[CanonicalFact], list[CanonicalFact]]] = {}
    for side, facts in ((0, base), (1, target)):
        for f in facts:
            groups.setdefault(key(f.identity["symbol"]), ([], []))[side].append(f)
    for b, t in groups.values():
        pairs = _pair(b, t, lambda x, y: _codes(x) == _codes(y) and x.payload_hash == y.payload_hash)
        pairs += _pair(b, t, lambda x, y: _codes(x) == _codes(y))
        pairs += _pair(b, t, _no_wider)
        for x, y in pairs:
            if (x.origin.line, _codes(x)) in grown or (y.payload["closed"] and not x.payload["closed"]):
                out.add(EXPANDED, x)
        for x in t:
            out.add(EXPANDED, x)


def _weakness(b: CanonicalFact, t: CanonicalFact) -> list[str]:
    bp, tp = b.payload, t.payload
    why = [f"{k} {bp[k]} -> {tp[k]}" for k in ("assertions", "expects") if tp[k] < bp[k]]
    why += [f"{k} {bp[k]} -> {tp[k]}" for k in ("skips", "incompletes") if tp[k] > bp[k]]
    lost = Counter(bp["expect_exception"]) - Counter(tp["expect_exception"])
    why += [f"{name} dropped" for name in sorted(lost)]
    why += [f"data provider {name} dropped" for name in sorted(set(bp["data_providers"]) - set(tp["data_providers"]))]
    if tp["abstract"] and not bp["abstract"]:
        why.append("test class made abstract")
    return why


def _provider_cases(f: CanonicalFact) -> int:
    return max(1, int(f.payload.get("provider_cases", 1)))


def _class_scope(f: CanonicalFact) -> tuple[str, str]:
    return (f.identity["path"], f.identity["class_fqn"])


def _pair_by_key(
    removed: list[CanonicalFact],
    rem_added: list[CanonicalFact],
    key_fn: Callable[[CanonicalFact], Any],
) -> list[CanonicalFact]:
    unmatched: list[CanonicalFact] = []
    for r in removed:
        target_key = key_fn(r)
        idx = next((i for i, a in enumerate(rem_added) if key_fn(a) == target_key), None)
        if idx is None:
            unmatched.append(r)
        else:
            rem_added.pop(idx)
    return unmatched


def _unmatched_tests(
    removed: list[CanonicalFact], added: list[CanonicalFact]
) -> tuple[list[CanonicalFact], list[CanonicalFact]]:
    """Exact 1:1 move/rename pairing by `payload_hash` (strictly same-class pass first, cross-class second)."""
    rem_added = list(added)
    after_same = _pair_by_key(removed, rem_added, lambda f: (f.payload_hash, _class_scope(f)))
    still_removed = _pair_by_key(after_same, rem_added, lambda f: f.payload_hash)
    return still_removed, rem_added


def _can_absorb_test(slot: CanonicalFact, removed: CanonicalFact) -> bool:
    """Strength invariants required for `slot` to absorb `removed`."""
    tp, rp = slot.payload, removed.payload
    if tp["abstract"] or (tp["assertions"] + tp["expects"] + len(tp["expect_exception"])) < 1:
        return False
    if tp["assertions"] < rp["assertions"] or tp["expects"] < rp["expects"]:
        return False
    if not (Counter(tp["expect_exception"]) >= Counter(rp["expect_exception"])):
        return False
    return tp["skips"] <= rp["skips"] and tp["incompletes"] <= rp["incompletes"]


def _slot_sort_key(item: list[Any]) -> tuple[Any, ...]:
    f, p = item[0], item[0].payload
    return (
        p["assertions"],
        p["expects"],
        len(p["expect_exception"]),
        -p["skips"],
        -p["incompletes"],
        f.origin.line or 0,
        f.identity["method"],
    )


def _removed_sort_key(r: CanonicalFact) -> tuple[Any, ...]:
    p = r.payload
    return (p["assertions"], p["expects"], len(p["expect_exception"]), _provider_cases(r), r.identity["method"])


def _build_absorption_pools(
    remaining_added: list[CanonicalFact],
    grown: Sequence[tuple[CanonicalFact, int]],
) -> dict[tuple[str, str], list[list[Any]]]:
    pools: dict[tuple[str, str], list[list[Any]]] = {}
    for a in remaining_added:
        cases = _provider_cases(a)
        if cases >= 2:
            pools.setdefault(_class_scope(a), []).append([a, cases])
    for t, delta in grown:
        if delta > 0:
            pools.setdefault(_class_scope(t), []).append([t, delta])
    for slots in pools.values():
        slots.sort(key=_slot_sort_key)
    return pools


def _absorb_scope(rem_list: list[CanonicalFact], slots: list[list[Any]]) -> list[CanonicalFact]:
    unabsorbed: list[CanonicalFact] = []
    for r in sorted(rem_list, key=_removed_sort_key, reverse=True):
        need = _provider_cases(r)
        slot = next((s for s in slots if s[1] >= need and _can_absorb_test(s[0], r)), None)
        if slot is not None:
            slot[1] -= need
        else:
            unabsorbed.append(r)
    return unabsorbed


def _absorb_same_class_tests(
    still_removed: list[CanonicalFact],
    remaining_added: list[CanonicalFact],
    grown: Sequence[tuple[CanonicalFact, int]],
) -> list[CanonicalFact]:
    """Greedy conservative absorption within the same `(path, class_fqn)`."""
    if not still_removed:
        return []
    pools = _build_absorption_pools(remaining_added, grown)
    if not pools:
        return still_removed
    by_scope: dict[tuple[str, str], list[CanonicalFact]] = {}
    for r in still_removed:
        by_scope.setdefault(_class_scope(r), []).append(r)
    unabsorbed: list[CanonicalFact] = []
    for scope, rem_list in by_scope.items():
        slots = pools.get(scope)
        unabsorbed.extend(_absorb_scope(rem_list, slots) if slots else rem_list)
    return unabsorbed


def _removed_violation(f: CanonicalFact) -> SlopViolation:
    name = _symbol(f)
    return SlopViolation(f.origin.path, f.origin.line or 1, REMOVED, f"PHPUnit test removed: {name}", name)


def _test_key(f: CanonicalFact) -> tuple[str, str]:
    return (f.identity["class_fqn"], f.identity["method"])


def php_test_delta(base: list[CanonicalFact], target: list[CanonicalFact]) -> tuple[list[CanonicalFact], list[CanonicalFact]]:
    """Tests present only in BASE and only in TARGET (identity compared without the path, so moves line up)."""
    bk, tk = {_test_key(f) for f in base}, {_test_key(f) for f in target}
    return [f for f in base if _test_key(f) not in tk], [f for f in target if _test_key(f) not in bk]


def php_test_provider_growth(base: list[CanonicalFact], target: list[CanonicalFact]) -> list[tuple[CanonicalFact, int]]:
    """Tests present in both BASE and TARGET (by `_test_key`) without `_weakness` whose `provider_cases` grew."""
    by_key = {_test_key(f): f for f in base}
    out: list[tuple[CanonicalFact, int]] = []
    for t in target:
        b = by_key.get(_test_key(t))
        if b is None or _weakness(b, t):
            continue
        delta = _provider_cases(t) - _provider_cases(b)
        if delta > 0:
            out.append((t, delta))
    return out


def _tests(base: list[CanonicalFact], target: list[CanonicalFact], path: str) -> list[SlopViolation]:
    by_key = {_test_key(f): f for f in base}
    res: list[SlopViolation] = []
    for t in target:
        b = by_key.get(_test_key(t))
        why = _weakness(b, t) if b is not None else []
        if why:
            name = _symbol(t)
            res.append(SlopViolation(path, t.origin.line or 1, WEAKENED, f"PHPUnit test weakened: {name} ({'; '.join(why)})", name))
    removed, added = php_test_delta(base, target)
    grown = php_test_provider_growth(base, target)
    return res + compare_php_tests_across(removed, added, grown)


def compare_php_tests_across(
    removed: list[CanonicalFact],
    added: list[CanonicalFact],
    grown: Sequence[tuple[CanonicalFact, int]] = (),
) -> list[SlopViolation]:
    """Cross-file rename/move matching followed by same-class `@dataProvider` consolidation."""
    still_removed, remaining_added = _unmatched_tests(removed, added)
    unabsorbed = _absorb_same_class_tests(still_removed, remaining_added, grown)
    return sorted((_removed_violation(f) for f in unabsorbed), key=lambda v: (v.file, v.line, v.message))


def _degraded(b: Analysis, t: Analysis, path: str, key: Callable[[str], str]) -> tuple[list[SlopViolation], set[str]]:
    """Parse-degraded findings and the keyed symbols they make dead."""
    lines = {f.identity["symbol"]: f.origin.line or 1 for f in reversed(t.facts) if f.kind == GAP}
    base_gaps = {key(s): digest for s, digest in b.gap_hashes.items()}
    out: list[SlopViolation] = []
    dead: set[str] = set()
    for symbol, digest in sorted(t.gap_hashes.items()):
        gap = FactState("unknown", key(symbol), digest, loss_reason="syntax_error")
        # An unchanged symbol that already had the gap is unknown -> unknown; anything else was readable before.
        before = gap if base_gaps.get(key(symbol)) == digest else FactState("pass", key(symbol), "readable-or-different")
        if evaluate(before, gap, ctx_delta=False).code == "degraded_epistemic":
            out.append(SlopViolation(path, lines.get(symbol, 1), DEGRADED, f"PHP parse gap in changed code: {symbol}", symbol))
            dead.add(key(symbol))
    return out, dead


def _decode_violation(path: str, side: str) -> SlopViolation:
    msg = f"PHP file is not analyzable ({side} contains non-UTF-8 identifiers)"
    return SlopViolation(path, 1, DEGRADED, msg, side)


def _donates(b: Analysis) -> bool:
    """BASE facts are proof of a move only when no parse gap sits at file scope.

    A gap inside a declaration already makes that declaration's facts incomplete (not `_movable`); a top-level gap
    leaves them complete, but error recovery may have misplaced any declaration of the file (fail-closed).
    """
    return FILE_SYMBOL not in b.gap_hashes


def _live(an: Analysis, kind: str, dead: set[str], key: Callable[[str], str]) -> list[CanonicalFact]:
    return [f for f in an.facts if f.kind == kind and not _under(key(_symbol(f)), dead)]


def _sorted(items: list[SlopViolation]) -> list[SlopViolation]:
    return sorted(items, key=lambda v: (v.file, v.line, v.category, v.message))


def compare_php_entry(
    base: bytes | None,
    target: bytes | None,
    base_path: str | None,
    target_path: str,
    exceptions: Sequence[Mapping[str, Any]],
    renamed: bool = False,
) -> list[SlopViolation]:
    """Findings for one paired entry. `exceptions` must already be restricted to those trusted at BASE.

    `renamed`: the entry has git status `R`/`C`, so suppression symbols are compared without the namespace prefix.
    """
    if base is not None and base == target:
        return []
    b, t = analyze_pair(base, target, base_path, target_path)
    return compare_php_analyses(b, t, target_path, exceptions, renamed)


def analyze_pair(
    base: bytes | None, target: bytes | None, base_path: str | None, target_path: str
) -> tuple[Analysis | None, Analysis | None]:
    """BASE analyzed leniently (an unreadable file can still be fixed or deleted), TARGET strictly."""
    b = analyze(base, base_path or target_path, lenient=True) if base is not None else None
    return b, (analyze(target, target_path) if target is not None else None)


def compare_php_analyses(
    base: Analysis | None,
    target: Analysis | None,
    target_path: str,
    exceptions: Sequence[Mapping[str, Any]],
    renamed: bool = False,
    moves: PointMoves | None = None,
    exempt: Exempt | None = None,
) -> list[SlopViolation]:
    """`compare_php_entry` on analyses already made by `analyze_pair` (the scan reuses them for the test delta).

    `moves`: collect cross-file move candidates instead of reporting them; the caller reports `moves.violations`.
    `exempt`: a framework profile's predicate for forced suppressions; pass the same one to `moves.violations`.
    """
    b = base or _EMPTY
    if target is None:
        if moves is not None and _donates(b):  # a deleted file: every anchored point is a gone origin
            moves.gone.extend(f for f in b.facts if f.kind == POINT and _movable(f))
        return _sorted([_removed_violation(f) for f in b.facts if f.kind == TEST])
    t = target
    if t.decode_error:
        return [_decode_violation(target_path, "TARGET")]
    key = _symbol_key(b, t, renamed)
    degraded, dead = _degraded(b, t, target_path, key)  # only symbols that already block are skipped below
    out = _Findings(target_path, exceptions, exempt)

    def pick(kind: str) -> tuple[list[CanonicalFact], list[CanonicalFact]]:
        return _live(b, kind, dead, key), _live(t, kind, dead, key)

    present = ({key(s) for s in _all_symbols(b)} | {FILE_SYMBOL}, {key(s) for s in _all_symbols(t)} | {FILE_SYMBOL})
    _points(*pick(POINT), out, key, present, moves, _donates(b))
    grown = grown_windows(b.tokens, b.window_spans, t.tokens, t.window_spans) if b.window_spans else set()
    _windows(*pick(WINDOW), out, key, grown)
    _files(*pick(FILE), out)
    found = out.violations() + degraded
    return _sorted(found + _tests(*pick(TEST), target_path))
