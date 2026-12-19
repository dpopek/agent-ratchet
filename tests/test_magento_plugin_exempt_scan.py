"""Magento plugin-method PHPMD exemption through real git transitions (design 2026-12-18)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_repo_harness import _commit_files, _git, _json_bytes, _run_scanner, _write_files
from magento_support import require_magento
from test_magento_golden import BASE_CONFIG, CONFIG_REL, _diff_scan, _new_repo

MOD = "app/code/Acme/ModA"
DI = f"{MOD}/etc/di.xml"
PLUGIN = f"{MOD}/Plugin/P.php"
UNUSED = "@SuppressWarnings(PHPMD.UnusedFormalParameter)"
DI_OK = (
    '<?xml version="1.0"?>\n<config>\n    <type name="Magento\\Sales\\Model\\Order">\n'
    '        <plugin name="acme_p" type="Acme\\ModA\\Plugin\\P"/>\n    </type>\n</config>\n'
)
SKELETON = {
    f"{MOD}/registration.php": "<?php\n\\Magento\\Framework\\Component\\ComponentRegistrar::register('module', 'Acme_ModA', __DIR__);\n",
    f"{MOD}/etc/module.xml": '<?xml version="1.0"?>\n<config>\n    <module name="Acme_ModA"/>\n</config>\n',
}


def _method(name: str, doc: str = "") -> str:
    head = f"    /**\n     * {doc}\n     */\n" if doc else ""
    return f"{head}    public function {name}($subject, $result)\n    {{\n        return $result;\n    }}\n"


def _php(*methods: str, class_doc: str = "") -> str:
    head = f"/**\n * {class_doc}\n */\n" if class_doc else ""
    return f"<?php\n\nnamespace Acme\\ModA\\Plugin;\n\n{head}class P\n{{\n" + "\n".join(methods) + "}\n"


def _repo(tmp_path: Path, base_files: dict[str, str], config: dict | None = None) -> tuple[Path, str]:
    require_magento()
    repo = _new_repo(tmp_path)
    (repo / CONFIG_REL).write_bytes(_json_bytes(config or BASE_CONFIG))
    return repo, _commit_files(repo, "base", {**SKELETON, **base_files}, include_guards=True)


def _scan(tmp_path: Path, base_files: dict[str, str], target_files: dict[str, str], config: dict | None = None):
    repo, base = _repo(tmp_path, base_files, config)
    head = _commit_files(repo, "target", target_files)
    return _diff_scan(repo, base, head)


def _suppression_lines(proc) -> list[str]:
    return [ln for ln in (proc.stdout + proc.stderr).splitlines() if "[php_suppression_" in ln]


def _assert_passes(proc) -> None:
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _suppression_lines(proc) == []


def _assert_one_added(proc) -> None:
    lines = _suppression_lines(proc)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert len(lines) == 1 and "[php_suppression_added]" in lines[0], proc.stdout + proc.stderr


def test_new_plugin_and_di_declaration_in_same_change_pass(tmp_path: Path) -> None:
    _assert_passes(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet", UNUSED))}))


def test_new_method_in_plugin_declared_at_base_passes(tmp_path: Path) -> None:
    base = {DI: DI_OK, PLUGIN: _php(_method("afterGet"))}
    _assert_passes(_scan(tmp_path, base, {PLUGIN: _php(_method("afterGet"), _method("beforeSave", UNUSED))}))


def test_staged_change_passes_in_index_mode(tmp_path: Path) -> None:
    repo, _ = _repo(tmp_path, {})
    rels = _write_files(repo, {DI: DI_OK, PLUGIN: _php(_method("afterGet", UNUSED))})
    _git(repo, "add", *rels)
    _assert_passes(_run_scanner(repo, "--staged-only"))


def test_staged_plugin_with_unstaged_di_declaration_is_reported(tmp_path: Path) -> None:
    repo, _ = _repo(tmp_path, {})
    _write_files(repo, {DI: DI_OK, PLUGIN: _php(_method("afterGet", UNUSED))})
    _git(repo, "add", PLUGIN)
    _assert_one_added(_run_scanner(repo, "--staged-only"))


def test_renamed_plugin_file_with_new_suppression_passes(tmp_path: Path) -> None:
    filler = [_method(f"helper{i}") for i in range(8)]
    repo, base = _repo(tmp_path, {DI: DI_OK, PLUGIN: _php(_method("afterGet"), *filler)})
    moved = f"{MOD}/Plugin/Moved/P.php"
    (repo / moved).parent.mkdir()
    _git(repo, "mv", PLUGIN, moved)
    head = _commit_files(repo, "target", {moved: _php(_method("afterGet", UNUSED), *filler)})
    assert any(ln.startswith("R") for ln in _git(repo, "diff", "-M", "--name-status", base, head).splitlines())
    _assert_passes(_diff_scan(repo, base, head))


def test_undeclared_class_is_reported(tmp_path: Path) -> None:
    other = DI_OK.replace("Plugin\\P", "Plugin\\Other")
    _assert_one_added(_scan(tmp_path, {}, {DI: other, PLUGIN: _php(_method("afterGet", UNUSED))}))


def test_non_plugin_method_in_plugin_class_is_reported(tmp_path: Path) -> None:
    _assert_one_added(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("execute", UNUSED))}))


def test_other_code_is_reported(tmp_path: Path) -> None:
    doc = "@SuppressWarnings(PHPMD.UnusedLocalVariable)"
    _assert_one_added(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet", doc))}))


def test_two_codes_are_reported(tmp_path: Path) -> None:
    doc = f"{UNUSED}\n     * @SuppressWarnings(PHPMD.NPathComplexity)"
    proc = _scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet", doc))})
    _assert_one_added(proc)  # one fact per annotation: only the unused-parameter one is exempt
    assert "PHPMD.NPathComplexity" in _suppression_lines(proc)[0]


def test_all_rules_annotation_is_reported(tmp_path: Path) -> None:
    _assert_one_added(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet", "@SuppressWarnings(PHPMD)"))}))


def test_class_level_annotation_is_reported(tmp_path: Path) -> None:
    _assert_one_added(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet"), class_doc=UNUSED)}))


def test_malformed_di_xml_is_reported(tmp_path: Path) -> None:
    broken = DI_OK.replace("</type>", "")  # already broken at BASE and untouched, so only the PHP side decides
    _assert_one_added(_scan(tmp_path, {DI: broken}, {PLUGIN: _php(_method("afterGet", UNUSED))}))


def test_malformed_di_xml_added_with_the_plugin_blocks(tmp_path: Path) -> None:
    broken = DI_OK.replace("</type>", "")
    proc = _scan(tmp_path, {}, {DI: broken, PLUGIN: _php(_method("afterGet", UNUSED))})
    assert proc.returncode != 0 and "[magento_xml_degraded]" in proc.stdout + proc.stderr, proc.stdout + proc.stderr


def test_php_profile_without_magento_is_reported(tmp_path: Path) -> None:
    config = {k: v for k, v in BASE_CONFIG.items() if k != "frameworks"}
    _assert_one_added(_scan(tmp_path, {}, {DI: DI_OK, PLUGIN: _php(_method("afterGet", UNUSED))}, config))


def test_no_candidate_means_no_tree_listing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_ratchet.magento import plugin_exempt
    from agent_ratchet.php.scan import php_transition_violations

    body = "    public function run()\n    {\n        // phpcs:ignore Generic.Sample.Rule\n        return 1;\n    }\n"
    repo, base = _repo(tmp_path, {DI: DI_OK, PLUGIN: _php(_method("afterGet"))})
    head = _commit_files(repo, "target", {PLUGIN: _php(_method("afterGet"), body)})

    def fail(*_args: object) -> list[str]:
        raise AssertionError("TARGET tree listed without a candidate")

    monkeypatch.setattr(plugin_exempt, "list_snapshot_files", fail)
    cfg = {**BASE_CONFIG, "php_paths": ["app/code/"]}
    exempt = plugin_exempt.PluginExemption(head, cfg["php_paths"], str(repo))
    found = php_transition_violations([("M", PLUGIN, PLUGIN)], base, head, cfg, cfg, cwd=str(repo), exempt=exempt)
    assert [v.category for v in found] == ["php_suppression_added"]


def test_candidate_lists_the_target_tree_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_ratchet.magento import plugin_exempt
    from agent_ratchet.php.scan import php_transition_violations

    repo, base = _repo(tmp_path, {DI: DI_OK, PLUGIN: _php(_method("afterGet"))})
    head = _commit_files(repo, "target", {PLUGIN: _php(_method("afterGet", UNUSED), _method("beforeSave", UNUSED))})
    calls: list[str] = []
    real = plugin_exempt.list_snapshot_files
    monkeypatch.setattr(plugin_exempt, "list_snapshot_files", lambda ref, cwd=None: calls.append(ref) or real(ref, cwd))
    cfg = {**BASE_CONFIG, "php_paths": ["app/code/"]}
    exempt = plugin_exempt.PluginExemption(head, cfg["php_paths"], str(repo))
    assert php_transition_violations([("M", PLUGIN, PLUGIN)], base, head, cfg, cfg, cwd=str(repo), exempt=exempt) == []
    assert calls == [head]


def _plugin_class(name: str, *methods: str) -> str:
    return f"<?php\n\nnamespace Acme\\ModA\\Plugin;\n\nclass {name}\n{{\n" + "\n".join(methods) + "}\n"


def _di_for(*classes: str) -> str:
    plugins = "".join(f'        <plugin name="acme_{c.lower()}" type="Acme\\ModA\\Plugin\\{c}"/>\n' for c in classes)
    return f'<?xml version="1.0"?>\n<config>\n    <type name="Magento\\Sales\\Model\\Order">\n{plugins}    </type>\n</config>\n'


def _copy_violations(tmp_path: Path, declared: str):
    """`C` entries come from callers passing `--find-copies`; the scanner's own diff uses `-M`, so feed the entry directly."""
    from agent_ratchet.magento import plugin_exempt
    from agent_ratchet.php.scan import php_transition_violations

    copy = f"{MOD}/Plugin/Copy.php"
    repo, base = _repo(tmp_path, {DI: _di_for("P"), PLUGIN: _php(_method("afterGet", UNUSED))})
    added = _plugin_class("Copy", _method("afterGet", UNUSED), _method("beforeSave", UNUSED))  # the copy adds one directive
    head = _commit_files(repo, "target", {DI: _di_for("P", declared), copy: added})
    cfg = {**BASE_CONFIG, "php_paths": ["app/code/"]}
    exempt = plugin_exempt.PluginExemption(head, cfg["php_paths"], str(repo))
    return php_transition_violations([("C", PLUGIN, copy)], base, head, cfg, cfg, cwd=str(repo), exempt=exempt)


def test_copied_plugin_file_with_declared_class_passes(tmp_path: Path) -> None:
    assert _copy_violations(tmp_path, "Copy") == []


def test_copied_plugin_file_with_undeclared_class_is_reported(tmp_path: Path) -> None:
    assert [v.category for v in _copy_violations(tmp_path, "Other")] == ["php_suppression_added"]


def _moved_directive_scan(tmp_path: Path, di: str):
    """phpmd anchors are bound to the method name, so a directive moved between methods is an addition, never a REBOUND."""
    base = {DI: di, PLUGIN: _php(_method("afterGet", UNUSED), _method("beforeSave"))}
    return _scan(tmp_path, base, {PLUGIN: _php(_method("afterGet"), _method("beforeSave", UNUSED))})


def test_directive_moved_between_methods_of_declared_plugin_passes(tmp_path: Path) -> None:
    _assert_passes(_moved_directive_scan(tmp_path, DI_OK))


def test_directive_moved_between_methods_of_undeclared_class_is_reported_as_added(tmp_path: Path) -> None:
    _assert_one_added(_moved_directive_scan(tmp_path, DI_OK.replace("Plugin\\P", "Plugin\\Other")))
