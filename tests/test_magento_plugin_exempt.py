"""Magento plugin-method PHPMD exemption: candidate predicate and TARGET plugin types (design 2026-12-18)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_repo_harness import _commit_files, _git, _init_guard_repo, _write_files
from magento_support import require_magento
from php_support import require_php

CODE = "PHPMD.UnusedFormalParameter"
PHP_PATHS = ("app/code/",)
P = "Acme\\ModA\\Plugin\\P"
Q = "Acme\\ModB\\Plugin\\Q"
REGISTRATION = "<?php\n\\Magento\\Framework\\Component\\ComponentRegistrar::register(\\Magento\\Framework\\Component\\ComponentRegistrar::MODULE, 'Acme_Mod', __DIR__);\n"


def _di(*plugins: str) -> str:
    body = "".join(f'<type name="Magento\\Sales\\Model\\Order">{p}</type>' for p in plugins)
    return f'<?xml version="1.0"?>\n<config>{body}</config>\n'


def _plugin(name: str, type_: str | None = None, extra: str = "") -> str:
    type_attr = f' type="{type_}"' if type_ is not None else ""
    return f'<plugin name="{name}"{type_attr}{extra}/>'


def _repo(tmp_path: Path, files: dict[str, str | bytes], *, register: bool = True) -> Path:
    (tmp_path / "repo").mkdir()
    repo = _init_guard_repo(str(tmp_path / "repo"))
    if register:  # a di.xml counts only in a registered module, so give every fixture module its registration.php
        roots = {path.split("/etc/")[0] for path in files if path.endswith("/di.xml")}
        files = {**{f"{root}/registration.php": REGISTRATION for root in roots}, **files}
    _commit_files(repo, "base", files, include_guards=True)
    return repo


@pytest.mark.parametrize(
    ("symbol", "tool", "codes", "expected"),
    [
        (f"{P}::afterGet", "phpmd", (CODE,), True),
        (f"{P}::beforeSave", "phpmd", (CODE,), True),
        (f"{P}::aroundTheWorld", "phpmd", (CODE,), True),
        (f"{P}::after", "phpmd", (CODE,), False),
        (f"{P}::aftermath", "phpmd", (CODE,), False),
        (f"{P}::beforehand", "phpmd", (CODE,), False),
        (f"{P}::execute", "phpmd", (CODE,), False),
        (P, "phpmd", (CODE,), False),
        (f"{P}::afterGet", "phpmd", ("PHPMD.UnusedLocalVariable",), False),
        (f"{P}::afterGet", "phpmd", (CODE, "PHPMD.NPathComplexity"), False),
        (f"{P}::afterGet", "phpmd", (), False),
        (f"{P}::afterGet", "phpcs", (CODE,), False),
    ],
)
def test_is_candidate(symbol: str, tool: str, codes: tuple[str, ...], expected: bool) -> None:
    from agent_ratchet.magento.plugin_exempt import is_candidate

    assert is_candidate(symbol, tool, codes) is expected


def test_code_matches_the_spelling_of_extracted_phpmd_facts() -> None:
    require_php()
    from agent_ratchet.magento import plugin_exempt
    from agent_ratchet.php.extract import analyze

    src = (
        b"<?php\nnamespace Acme\\ModA\\Plugin;\nclass P\n{\n"
        b"    /** @SuppressWarnings(PHPMD.UnusedFormalParameter) */\n"
        b"    public function afterGet($subject, $result)\n    {\n        return $result;\n    }\n}\n"
    )
    facts = [f for f in analyze(src, "app/code/Acme/ModA/Plugin/P.php").facts if f.identity.get("tool") == "phpmd"]
    assert [(f.identity["symbol"], tuple(f.identity["codes"])) for f in facts] == [(f"{P}::afterGet", (plugin_exempt.CODE,))]
    assert plugin_exempt.CODE == CODE


def test_plugin_types_reads_every_in_scope_di_xml_at_ref(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P)),
            "app/code/Acme/ModB/etc/frontend/di.xml": _di(_plugin("b", "\\" + Q)),
            "app/code/Acme/ModC/etc/di.xml": _di(_plugin("c", P)),
        },
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({P, Q})


def test_plugin_without_type_and_disabled_plugin(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/etc/di.xml": _di(_plugin("x", None, ' disabled="true"'), _plugin("y", P, ' disabled="true"')),
        },
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({P})


def test_malformed_di_xml_contributes_nothing(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/etc/di.xml": f'<config><type name="T"><plugin name="a" type="{P}"/></config>',
            "app/code/Acme/ModB/etc/di.xml": _di(_plugin("b", Q)),
        },
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({Q})


def test_di_xml_outside_php_paths_is_ignored(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "vendor/acme/x/etc/di.xml": _di(_plugin("a", P)),
            "lib/Acme/etc/di.xml": _di(_plugin("b", Q)),
        },
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset()


def test_index_mode_reads_staged_di_xml(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(tmp_path, {"docs/a.md": "a\n"})
    _write_files(repo, {"app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P))})
    assert plugin_types("", PHP_PATHS, str(repo)) == frozenset()
    _git(repo, "add", "app/code/Acme/ModA/etc/di.xml")
    assert plugin_types("", PHP_PATHS, str(repo)) == frozenset()  # the module is not registered in the index yet
    _write_files(repo, {"app/code/Acme/ModA/registration.php": REGISTRATION})
    _git(repo, "add", "app/code/Acme/ModA/registration.php")
    assert plugin_types("", PHP_PATHS, str(repo)) == frozenset({P})
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset()


def test_exemption_is_lazy_and_reads_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    require_magento()
    from agent_ratchet.magento import plugin_exempt

    repo = _repo(tmp_path, {"app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P))})
    calls: list[str] = []
    real = plugin_exempt.list_snapshot_files

    def counting(ref_prefix: str, cwd: str | None = None) -> list[str]:
        calls.append(ref_prefix)
        return real(ref_prefix, cwd)

    monkeypatch.setattr(plugin_exempt, "list_snapshot_files", counting)
    exempt = plugin_exempt.PluginExemption("HEAD", PHP_PATHS, str(repo))
    assert exempt(f"{P}::execute", "phpmd", (CODE,)) is False
    assert exempt(f"{P}::afterGet", "phpcs", (CODE,)) is False
    assert calls == []
    assert exempt(f"{P}::afterGet", "phpmd", (CODE,)) is True
    assert exempt(f"{P}::beforeSave", "phpmd", (CODE,)) is True
    assert calls == ["HEAD"]


def test_exemption_false_for_undeclared_class(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import PluginExemption

    repo = _repo(tmp_path, {"app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P))})
    exempt = PluginExemption("HEAD", PHP_PATHS, str(repo))
    assert exempt(f"{Q}::afterGet", "phpmd", (CODE,)) is False
    assert exempt(f"{P}Other::afterGet", "phpmd", (CODE,)) is False


def test_di_xml_magento_would_never_load_declares_nothing(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/registration.php": REGISTRATION,
            "app/code/Acme/ModA/etc/bogusarea/di.xml": _di(_plugin("a", P)),  # not a Magento area
            "app/code/Acme/ModA/etc/global/di.xml": _di(_plugin("g", P)),  # global scope is etc/di.xml, not a directory
            "app/code/Acme/ModA/Test/Unit/_files/etc/di.xml": _di(_plugin("b", P)),  # fixture below a module
            "app/code/Acme/Notes/etc/di.xml": _di(_plugin("c", P)),  # no registration.php: not a module
            "app/code/Acme/ModB/registration.php": REGISTRATION,
            "app/code/Acme/ModB/etc/adminhtml/di.xml": _di(_plugin("d", Q)),
        },
        register=False,
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({Q})


def test_planted_or_non_module_registration_declares_nothing(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    theme = "<?php\nuse Magento\\Framework\\Component\\ComponentRegistrar;\nComponentRegistrar::register(ComponentRegistrar::THEME, 'frontend/A/t', __DIR__);\n"
    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/registration.php": REGISTRATION,
            "app/code/Acme/ModA/Test/Unit/_files/registration.php": REGISTRATION,  # nested below a registered module
            "app/code/Acme/ModA/Test/Unit/_files/etc/di.xml": _di(_plugin("a", P)),
            "app/code/Acme/Empty/registration.php": "<?php\n",  # registers nothing
            "app/code/Acme/Empty/etc/di.xml": _di(_plugin("b", P)),
            "app/code/Acme/Theme/registration.php": theme,  # a theme: Magento loads no di.xml from it
            "app/code/Acme/Theme/etc/di.xml": _di(_plugin("c", P)),
            "app/code/Acme/ModB/registration.php": "<?php\n\\Magento\\Framework\\Component\\ComponentRegistrar::register('module', 'Acme_ModB', __DIR__);\n",
            "app/code/Acme/ModB/etc/di.xml": _di(_plugin("d", Q)),
        },
        register=False,
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({Q})


@pytest.mark.parametrize(
    "registration",
    [
        "<?php\n// ComponentRegistrar::register(ComponentRegistrar::MODULE, 'Acme_Mod', __DIR__);\n",
        "<?php\n/* ComponentRegistrar::register('module', 'Acme_Mod', __DIR__); */\n",
        "<?php\n# ComponentRegistrar::MODULE\n",
        "<?php\n/**\n * Registers the 'module' later.\n */\n",
    ],
)
def test_commented_out_registration_declares_nothing(tmp_path: Path, registration: str) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {"app/code/Acme/ModA/registration.php": registration, "app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P))},
        register=False,
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset()


def test_registration_with_comments_and_a_real_call_still_counts(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    registration = "<?php\n// legacy\n/* old */\n" + REGISTRATION.removeprefix("<?php\n")
    repo = _repo(
        tmp_path,
        {"app/code/Acme/ModA/registration.php": registration, "app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", P))},
        register=False,
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({P})


@pytest.mark.parametrize("symbol", ["Acme\\ModA\\Plugin\\class@anonymous#0::afterGet", "Acme\\ModA\\Plugin\\class@anonymous#3::beforeSave"])
def test_anonymous_class_method_is_not_a_candidate(symbol: str) -> None:
    from agent_ratchet.magento.plugin_exempt import is_candidate

    assert is_candidate(symbol, "phpmd", (CODE,)) is False


def test_plugin_type_is_normalised_before_comparison(tmp_path: Path) -> None:
    require_magento()
    from agent_ratchet.magento.plugin_exempt import PluginExemption, plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/etc/di.xml": _di(_plugin("a", f"  \\{P}\n  ")),
            "app/code/Acme/ModB/etc/di.xml": _di(_plugin("b", f"\t{Q} ")),
        },
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset({P, Q})
    exempt = PluginExemption("HEAD", PHP_PATHS, str(repo))
    assert exempt(f"{P}::afterGet", "phpmd", (CODE,)) is True
    assert exempt(f"{Q}::afterGet", "phpmd", (CODE,)) is True


def test_package_with_etc_under_src_is_not_exempt(tmp_path: Path) -> None:
    """Pinned: `registration.php` must sit directly beside `etc/`; a `src/etc/di.xml` layout is not widened to."""
    require_magento()
    from agent_ratchet.magento.plugin_exempt import plugin_types

    repo = _repo(
        tmp_path,
        {
            "app/code/Acme/ModA/registration.php": REGISTRATION,
            "app/code/Acme/ModA/src/etc/di.xml": _di(_plugin("a", P)),
        },
        register=False,
    )
    assert plugin_types("HEAD", PHP_PATHS, str(repo)) == frozenset()
