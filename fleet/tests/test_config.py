from pathlib import Path

import pytest

from guard_fleet.config import ConfigError, Consumer, FleetConfig, LocalPin, expand, load_config
from guard_fleet.exits import UsageError

ALPHA_IF_RUN = '''
[[consumer]]
short = "alpha"
dir = "{root}/repos/alpha"
slug = "owner/alpha"
default_branch = "main"
pin_kind = "req"
pin_file = "requirements-dev.txt"
ring = 1
venvs = ["{dir}/venv"]
'''

BETA_REQUIRED = '''
[[consumer]]
short = "beta"
dir = "{root}/repos/beta"
slug = "owner/beta"
default_branch = "master"
pin_kind = "pyproject"
pin_file = "pyproject.toml"
ring = 1
ci = "required"
ci_wait_min = 30
'''

GAMMA_RING2 = '''
[[consumer]]
short = "gamma"
dir = "{root}/repos/gamma"
slug = "owner/gamma"
default_branch = "main"
pin_kind = "none"
ring = 2
'''


def write(tmp_path: Path, *snippets: str) -> Path:
    text = f'worktree_root = "{tmp_path}/wt"\n' + "".join(s.replace("{root}", str(tmp_path)) for s in snippets)
    path = tmp_path / "consumers.toml"
    path.write_text(text)
    return path


def test_config_loads_and_orders_canaries_first(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN, BETA_REQUIRED, GAMMA_RING2), home=tmp_path)
    assert [c.short for c in cfg.ring_order(1)] == ["beta", "alpha"]
    assert [c.short for c in cfg.ring_order(2)] == ["gamma"]
    assert cfg.by_short("alpha").venvs == (tmp_path / "repos/alpha/venv",)   # from "{dir}/venv"
    assert cfg.worktree_root == tmp_path / "wt"


def test_config_defaults_and_values(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN, BETA_REQUIRED), home=tmp_path)
    a, b = cfg.by_short("alpha"), cfg.by_short("beta")
    assert isinstance(a, Consumer)
    assert (a.ci, a.ci_wait_min, a.node_modules, a.confirm_note) == ("if-run", 15, False, "")
    assert a.deploy_workflows == () and a.quiet_before_merge == () and a.hook_needs == ()
    assert dict(a.commit_env) == {} and a.surfaces == frozenset()
    assert a.dir == tmp_path / "repos/alpha" and a.pin_kind == "req" and a.pin_file == "requirements-dev.txt"
    assert (b.ci, b.ci_wait_min, b.pin_file) == ("required", 30, "pyproject.toml")
    assert cfg.by_short("beta").default_branch == "master"


def test_canaries_are_required_ci_consumers_of_the_ring(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN, BETA_REQUIRED, GAMMA_RING2), home=tmp_path)
    assert [c.short for c in cfg.canaries(1)] == ["beta"]
    assert cfg.canaries(2) == ()


def test_by_short_unknown_is_config_error(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN), home=tmp_path)
    with pytest.raises(ConfigError, match="nope"):
        cfg.by_short("nope")
    assert issubclass(ConfigError, UsageError)


def test_config_rejects_duplicate_short_and_relative_dir(tmp_path):
    with pytest.raises(ConfigError, match=r"duplicate short 'alpha'"):
        load_config(write(tmp_path, ALPHA_IF_RUN, ALPHA_IF_RUN), home=tmp_path)
    relative = ALPHA_IF_RUN.replace('dir = "{root}/repos/alpha"', 'dir = "repos/alpha"')
    with pytest.raises(ConfigError, match=r"alpha: dir 'repos/alpha' is not absolute"):
        load_config(write(tmp_path, relative), home=tmp_path)


def test_config_rejects_unknown_key_and_bad_ring(tmp_path):
    with pytest.raises(ConfigError, match=r"alpha: unknown key 'rnig'"):
        load_config(write(tmp_path, ALPHA_IF_RUN + 'rnig = 1\n'), home=tmp_path)
    with pytest.raises(ConfigError, match=r"alpha: ring 3 not in \{1, 2\}"):
        load_config(write(tmp_path, ALPHA_IF_RUN.replace("ring = 1", "ring = 3")), home=tmp_path)


def test_config_rejects_unknown_top_level_key(tmp_path):
    path = write(tmp_path, ALPHA_IF_RUN)
    path.write_text('extra = 1\n' + path.read_text())
    with pytest.raises(ConfigError, match=r"unknown key 'extra'"):
        load_config(path, home=tmp_path)


@pytest.mark.parametrize("key", ["HUSKY", "SKIP", "GIT_DIR", "PRE_COMMIT_HOME", "LEFTHOOK", "ALLOW_X", "GLOBAL_PRE_COMMIT_ACTIVE"])
def test_config_rejects_forbidden_commit_env_keys(tmp_path, key):
    with pytest.raises(ConfigError, match=rf"alpha: commit_env key '{key}'"):
        load_config(write(tmp_path, ALPHA_IF_RUN + f'commit_env = {{ {key} = "0" }}\n'), home=tmp_path)


def test_config_accepts_allowed_commit_env(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN + 'commit_env = { FOO = "1" }\n'), home=tmp_path)
    assert dict(cfg.by_short("alpha").commit_env) == {"FOO": "1"}


def test_config_expands_dir_and_home_in_commit_env_values(tmp_path):
    # spec 6.2: paths expand {dir} and ~; a hook reads the variable and must get the absolute interpreter path
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN + 'commit_env = { ALPHA_HOOK_PYTHON = "{dir}/venv/bin/python", '
                                                     'ALPHA_TOOL = "~/bin/tool", FOO = "1" }\n'), home=tmp_path)
    alpha = cfg.by_short("alpha")
    assert dict(alpha.commit_env) == {"ALPHA_HOOK_PYTHON": f"{alpha.dir}/venv/bin/python",
                                      "ALPHA_TOOL": f"{tmp_path}/bin/tool", "FOO": "1"}


def test_config_pin_file_rules(tmp_path):
    with pytest.raises(ConfigError, match="pin_file"):
        load_config(write(tmp_path, ALPHA_IF_RUN.replace('pin_file = "requirements-dev.txt"\n', "")), home=tmp_path)
    with pytest.raises(ConfigError, match="pin_file"):
        load_config(write(tmp_path, GAMMA_RING2 + 'pin_file = "x.txt"\n'), home=tmp_path)


@pytest.mark.parametrize("old,new,needle", [
    ('short = "alpha"', 'short = "Alpha"', r"alpha|Alpha"),
    ('slug = "owner/alpha"', 'slug = "alpha"', r"slug 'alpha'"),
    ('ring = 1', 'ring = "1"', r"ring"),
    ('ring = 1', 'ring = true', r"ring"),
    ('pin_kind = "req"', 'pin_kind = "git"', r"pin_kind 'git'"),
])
def test_config_rejects_bad_values(tmp_path, old, new, needle):
    with pytest.raises(ConfigError, match=needle):
        load_config(write(tmp_path, ALPHA_IF_RUN.replace(old, new)), home=tmp_path)


@pytest.mark.parametrize("extra,needle", [
    ('ci = "sometimes"\n', r"ci 'sometimes'"),
    ('ci_wait_min = 0\n', r"ci_wait_min 0"),
    ('ci_wait_min = 121\n', r"ci_wait_min 121"),
    ('surfaces = ["php", "go"]\n', r"surfaces.*go"),
    ('node_modules = "yes"\n', r"node_modules"),
    ('deploy_workflows = "a.yml"\n', r"deploy_workflows"),
    ('hook_needs = ["rel/tool"]\n', r"hook_needs.*rel/tool.*not absolute"),
    ('commit_env = { A = 1 }\n', r"commit_env"),
])
def test_config_rejects_bad_optional_values(tmp_path, extra, needle):
    with pytest.raises(ConfigError, match=rf"alpha: .*{needle}"):
        load_config(write(tmp_path, ALPHA_IF_RUN + extra), home=tmp_path)


def test_config_rejects_relative_venv_and_worktree_root(tmp_path):
    with pytest.raises(ConfigError, match=r"alpha: venvs entry 'venv' is not absolute"):
        load_config(write(tmp_path, ALPHA_IF_RUN.replace('"{dir}/venv"', '"venv"')), home=tmp_path)
    path = write(tmp_path, ALPHA_IF_RUN)
    path.write_text(path.read_text().replace(f'"{tmp_path}/wt"', '"wt"'))
    with pytest.raises(ConfigError, match=r"worktree_root 'wt' is not absolute"):
        load_config(path, home=tmp_path)


def test_hook_needs_bare_names_pass_and_paths_expand(tmp_path):
    extra = 'hook_needs = ["node", "{dir}/bin/tool", "~/bin/x"]\nsurfaces = ["php", "magento"]\n'
    c = load_config(write(tmp_path, ALPHA_IF_RUN + extra), home=tmp_path).by_short("alpha")
    assert c.hook_needs == ("node", f"{tmp_path}/repos/alpha/bin/tool", f"{tmp_path}/bin/x")
    assert c.surfaces == frozenset({"php", "magento"})


def test_expand_only_dir_and_leading_tilde(tmp_path):
    d = tmp_path / "d"
    assert expand("{dir}/v", dir=d, home=tmp_path) == f"{d}/v"
    assert expand("~/x", dir=None, home=tmp_path) == f"{tmp_path}/x"
    assert expand("a/~/x", dir=None, home=tmp_path) == "a/~/x"
    assert expand("{other}/x", dir=d, home=tmp_path) == "{other}/x"
    with pytest.raises(ConfigError, match=r"\{dir\}"):
        expand("{dir}/x", dir=None, home=tmp_path)


def test_missing_required_key_and_missing_file(tmp_path):
    with pytest.raises(ConfigError, match=r"alpha: missing key 'slug'"):
        load_config(write(tmp_path, ALPHA_IF_RUN.replace('slug = "owner/alpha"\n', "")), home=tmp_path)
    with pytest.raises(ConfigError, match="consumers.toml"):
        load_config(tmp_path / "absent" / "consumers.toml", home=tmp_path)


LOCAL_TOML_PIN = '''
[[local_pin]]
short = "local-cfg"
path = "~/cfg/tool.toml"
pin_kind = "toml_sha"
toml_table = "ratchet"
toml_key = "git_rev"
'''

LOCAL_VENV_PIN = '''
[[local_pin]]
short = "local-venv"
path = "~/state/receipt.json"
pin_kind = "venv_receipt"
venv = "~/venvs/ratchet"
'''


def test_loads_toml_sha_and_venv_receipt_local_pins(tmp_path):
    explicit = LOCAL_VENV_PIN + 'optional = true\nextras = "php,magento"\npython = "3.12"\n'
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_TOML_PIN, explicit), home=tmp_path)
    assert len(cfg.local_pins) == 2
    p1, p2 = cfg.local_pins
    assert isinstance(p1, LocalPin)
    assert p1 == LocalPin(
        short="local-cfg",
        path=tmp_path / "cfg/tool.toml",
        pin_kind="toml_sha",
        optional=False,
        toml_table="ratchet",
        toml_key="git_rev",
        venv=None,
        extras="",
        python="3.11",
    )
    assert p2 == LocalPin(
        short="local-venv",
        path=tmp_path / "state/receipt.json",
        pin_kind="venv_receipt",
        optional=True,
        toml_table=None,
        toml_key=None,
        venv=tmp_path / "venvs/ratchet",
        extras="php,magento",
        python="3.12",
    )

    cfg_defaults = load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_VENV_PIN), home=tmp_path)
    d = cfg_defaults.local_pins[0]
    assert (d.optional, d.extras, d.python) == (False, "", "3.11")


def test_local_pin_absent_defaults_to_empty_tuple(tmp_path):
    cfg = load_config(write(tmp_path, ALPHA_IF_RUN), home=tmp_path)
    assert cfg.local_pins == ()
    positional = FleetConfig(cfg.worktree_root, cfg.consumers)
    assert positional.local_pins == ()


def test_local_pin_rejects_duplicate_and_reserved_short(tmp_path):
    with pytest.raises(ConfigError, match=r"self.*reserved"):
        load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_TOML_PIN.replace('"local-cfg"', '"self"')), home=tmp_path)
    with pytest.raises(ConfigError, match=r"duplicate short 'alpha'"):
        load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_TOML_PIN.replace('"local-cfg"', '"alpha"')), home=tmp_path)
    with pytest.raises(ConfigError, match=r"duplicate short 'local-cfg'"):
        load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_TOML_PIN, LOCAL_TOML_PIN), home=tmp_path)
    with pytest.raises(ConfigError, match=r"short 'Bad'"):
        load_config(write(tmp_path, ALPHA_IF_RUN, LOCAL_TOML_PIN.replace('"local-cfg"', '"Bad"')), home=tmp_path)


@pytest.mark.parametrize("snippet,needle", [
    (LOCAL_TOML_PIN.replace('toml_table = "ratchet"\n', ""), r"local-cfg: .*toml_table"),
    (LOCAL_TOML_PIN.replace('toml_key = "git_rev"\n', ""), r"local-cfg: .*toml_key"),
    (LOCAL_TOML_PIN.replace('"ratchet"', '"ratchet.sub"'), r"local-cfg: .*toml_table"),
    (LOCAL_TOML_PIN.replace('"ratchet"', '"ratchet\\n"'), r"local-cfg: .*toml_table"),
    (LOCAL_TOML_PIN.replace('"git_rev"', '""'), r"local-cfg: .*toml_key"),
    (LOCAL_TOML_PIN.replace('"git_rev"', '"git_rev\\n"'), r"local-cfg: .*toml_key"),
    (LOCAL_TOML_PIN + 'venv = "~/v"\n', r"local-cfg: .*venv"),
    (LOCAL_TOML_PIN + 'extras = "php"\n', r"local-cfg: .*extras"),
    (LOCAL_TOML_PIN + 'python = "3.11"\n', r"local-cfg: .*python"),
    (LOCAL_VENV_PIN.replace('venv = "~/venvs/ratchet"\n', ""), r"local-venv: .*venv"),
    (LOCAL_VENV_PIN.replace('"~/venvs/ratchet"', '"rel/venv"'), r"local-venv: .*venv.*not absolute"),
    (LOCAL_VENV_PIN.replace('"~/venvs/ratchet"', '"{dir}/venv"'), r"\{dir\}"),
    (LOCAL_VENV_PIN + 'toml_table = "ratchet"\n', r"local-venv: .*toml_table"),
    (LOCAL_VENV_PIN + 'toml_key = "git_rev"\n', r"local-venv: .*toml_key"),
    (LOCAL_VENV_PIN + 'extras = "PHP"\n', r"local-venv: .*extras"),
    (LOCAL_VENV_PIN + 'extras = "php,"\n', r"local-venv: .*extras"),
    (LOCAL_VENV_PIN + 'extras = "php\\n"\n', r"local-venv: .*extras"),
    (LOCAL_VENV_PIN + 'extras = "\\n"\n', r"local-venv: .*extras"),
    (LOCAL_VENV_PIN + 'python = ""\n', r"local-venv: .*python"),
    (LOCAL_VENV_PIN + 'python = "3.11 dev"\n', r"local-venv: .*python"),
    (LOCAL_VENV_PIN + 'python = "3.11\\u007f"\n', r"local-venv: .*python"),
    (LOCAL_VENV_PIN + 'python = 311\n', r"local-venv: .*python"),
    (LOCAL_TOML_PIN.replace('"~/cfg/tool.toml"', '"rel/tool.toml"'), r"local-cfg: .*path.*not absolute"),
    (LOCAL_TOML_PIN.replace('"~/cfg/tool.toml"', '"{dir}/tool.toml"'), r"\{dir\}"),
    (LOCAL_TOML_PIN + 'optional = "yes"\n', r"local-cfg: .*optional"),
    (LOCAL_TOML_PIN + 'unknown = 1\n', r"local-cfg: unknown key 'unknown'"),
    (LOCAL_TOML_PIN.replace('"toml_sha"', '"req"'), r"local-cfg: .*pin_kind"),
])
def test_local_pin_rejects_cross_kind_or_missing_keys(tmp_path, snippet, needle):
    with pytest.raises(ConfigError, match=needle):
        load_config(write(tmp_path, ALPHA_IF_RUN, snippet), home=tmp_path)


@pytest.mark.parametrize("bad_top", ['local_pin = "x"\n', 'local_pin = ["x"]\n'])
def test_local_pin_rejects_non_table_array(tmp_path, bad_top):
    path = write(tmp_path, ALPHA_IF_RUN)
    path.write_text(bad_top + path.read_text())
    with pytest.raises(ConfigError, match=r"local_pin must be an array of tables"):
        load_config(path, home=tmp_path)
