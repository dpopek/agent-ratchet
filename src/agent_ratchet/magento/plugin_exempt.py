"""PHPMD unused-parameter suppressions on Magento plugin methods are not suppression findings.

A plugin method's signature is fixed by the framework (`before*`/`after*`/`around*` receive the subject and the
intercepted arguments), so `@SuppressWarnings(PHPMD.UnusedFormalParameter)` there is forced, not a shortcut.
The class must be declared as a plugin in an in-scope `di.xml` of the TARGET tree, in a known area of a module
whose `registration.php` registers a module; an unreadable or malformed `di.xml` declares nothing (fail closed).
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from agent_ratchet.git_guard_io import git_cat_bytes, list_snapshot_files

CODE = "PHPMD.UnusedFormalParameter"
_METHOD = re.compile(r"(?:before|after|around)[A-Z]")
_REGISTERS_MODULE = re.compile(rb"""ComponentRegistrar::MODULE\b|['"]module['"]""")
_COMMENT = re.compile(rb"/\*.*?\*/|(?://|#)[^\n]*", re.DOTALL)  # over-stripping only exempts less (fail closed)
_AREAS = frozenset({"global", "frontend", "adminhtml", "webapi_rest", "webapi_soap", "graphql", "crontab"})


def is_candidate(symbol: str, tool: str, codes: tuple[str, ...]) -> bool:
    """The suppression is phpmd, exactly `CODE`, on a named class's method named like a plugin method (no `di.xml` is read)."""
    if tool != "phpmd" or codes != (CODE,):
        return False
    cls, sep, method = symbol.partition("::")
    return bool(sep) and "class@anonymous" not in cls and _METHOD.match(method) is not None


def plugin_types(target_prefix: str, php_paths: Sequence[str], cwd: str | None = None) -> frozenset[str]:
    """Class names declared as `<plugin type>` in the in-scope `di.xml` files of the TARGET tree (index when empty)."""
    from agent_ratchet.magento.di import PLUGIN, analyze_di, di_location

    def cat(path: str) -> bytes | None:
        return git_cat_bytes(f"{target_prefix}:{path}" if target_prefix else f":{path}", cwd)

    found: set[str] = set()
    files = list_snapshot_files(target_prefix, cwd)
    listed = frozenset(files)
    modules: dict[str, bool] = {}

    def is_module(root: str) -> bool:
        """`root` registers a Magento module and lies below no other registered component (a fixture does)."""
        if root not in modules:
            parts = root.split("/")
            nested = any(f"{'/'.join(parts[:i])}/registration.php" in listed for i in range(1, len(parts)))
            blob = None if nested or f"{root}/registration.php" not in listed else cat(f"{root}/registration.php")
            modules[root] = blob is not None and _REGISTERS_MODULE.search(_COMMENT.sub(b" ", blob)) is not None
        return modules[root]

    for path in files:
        location = di_location(path, php_paths)
        # Only a `di.xml` Magento would load declares a plugin: a real area of a registered module.
        if location is None or location[1] not in _AREAS or path.endswith("/etc/global/di.xml"):
            continue  # the global scope is `etc/di.xml`; Magento has no `global` directory
        if not is_module(location[0]):
            continue
        blob = cat(path)
        if blob is None:
            continue
        for fact in analyze_di(blob, path, *location).facts:
            if fact.kind == PLUGIN and fact.payload["type"]:
                found.add(fact.payload["type"].strip().removeprefix("\\"))
    return frozenset(found)


class PluginExemption:
    """`exempt` predicate for `php.compare`; lists and reads the TARGET `di.xml` files once, on the first candidate."""

    def __init__(self, target_prefix: str, php_paths: Sequence[str], cwd: str | None = None) -> None:
        self._args = (target_prefix, php_paths, cwd)
        self._types: frozenset[str] | None = None

    def __call__(self, symbol: str, tool: str, codes: tuple[str, ...]) -> bool:
        if not is_candidate(symbol, tool, codes):
            return False
        if self._types is None:
            self._types = plugin_types(*self._args)
        return symbol.partition("::")[0] in self._types
