"""
Patches override config.yaml; make that visible.

- load_config warns when a patch replaces a value written in config.yaml
  (unless config.yaml's value is the schema default, which older generated
  projects write for every option).
- Generated config.yaml no longer writes schema defaults that a generated
  patch overrides (core.root_shell vs the manual patch).
- ``penguin validate --effective`` / ``--explain KEY`` show which layer set
  each value.
"""

import tarfile

import pytest
import yaml
from click.testing import CliRunner

from penguin import gen_config
from penguin import penguin_config as pc
from penguin.penguin_config import provenance

KERNEL = "/igloo_static/kernels/6.13/vmlinux"


def _project(tmp_path, config, patches=None, name="proj"):
    """A project dir with config.yaml (dict) and {relpath: dict} patch files."""
    proj = tmp_path / name
    (proj / "base").mkdir(parents=True)
    with tarfile.open(proj / "base" / "fs.tar.gz", "w"):
        pass
    patches = patches or {}
    for rel, data in patches.items():
        (proj / rel).parent.mkdir(parents=True, exist_ok=True)
        (proj / rel).write_text(yaml.safe_dump(data))
    cfg = {
        "core": {"version": 2},
        "patches": [r for r in patches if not r.startswith("patches/")],
        "env": {}, "pseudofiles": {}, "nvram": {}, "lib_inject": {},
        "static_files": {}, "plugins": {},
    }
    for section, values in config.items():
        cfg.setdefault(section, {}).update(values)
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg))
    return proj


BASE = {"core": {"arch": "armel", "kernel": "6.13"}, "env": {"igloo_init": "/sbin/init"}}


def _load(proj, prov=None, validate=False):
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=validate,
                          resolved_kernel=KERNEL, provenance=prov)


@pytest.fixture
def warnings(monkeypatch):
    seen = []
    # Only the override warnings (the loader logs others, e.g. console backend).
    monkeypatch.setattr(pc.logger, "warning", lambda msg, *a, **k: seen.append(str(msg))
                        if "Patches are applied on top of" in str(msg) else None)
    monkeypatch.setattr(pc, "_warned_overrides", set())
    return seen


# ------------------------------------------------------------ override warning

def test_generated_patch_overriding_config_value_warns(tmp_path, warnings):
    proj = _project(tmp_path, {"env": {"igloo_init": "/etc/preinit"}},
                    {"static_patches/base.yaml": BASE})
    cfg = _load(proj)
    assert cfg["env"]["igloo_init"] == "/sbin/init"  # precedence unchanged
    assert len(warnings) == 1
    msg = warnings[0]
    assert msg.startswith("env.igloo_init: config.yaml sets '/etc/preinit'")
    assert "static_patches/base.yaml" in msg and "'/sbin/init'" in msg
    assert "--explain env.igloo_init" in msg


def test_user_patch_overriding_config_value_warns(tmp_path, warnings):
    proj = _project(tmp_path, {"core": {"mem": "1G"}},
                    {"static_patches/base.yaml": BASE,
                     "patches/mem.yaml": {"core": {"mem": "4G"}}})
    assert _load(proj)["core"]["mem"] == "4G"
    assert [w for w in warnings if w.startswith("core.mem:")]
    assert "patches/mem.yaml" in warnings[0]


def test_core_arch_warning_points_at_refresh(tmp_path, warnings):
    proj = _project(tmp_path, {"core": {"arch": "mipsel"}},
                    {"static_patches/base.yaml": BASE})
    assert _load(proj)["core"]["arch"] == "armel"
    (msg,) = warnings
    assert msg.startswith("core.arch: config.yaml sets 'mipsel'")
    assert "penguin refresh" in msg and "base.yaml.new" in msg


def _pseudofile_project(tmp_path, model, layers):
    """config.yaml models /dev/adc with ``model``; each patch file in
    ``layers`` models it too."""
    patches = {rel: {"pseudofiles": {"/dev/adc": m}} for rel, m in layers.items()}
    return _project(tmp_path, {"pseudofiles": {"/dev/adc": model}},
                    {"static_patches/base.yaml": BASE, **patches})


def test_patch_replacing_a_whole_model_warns(tmp_path, warnings):
    # The two read models have different fields, so the patch's model replaces
    # config.yaml's instead of merging into it.
    proj = _pseudofile_project(
        tmp_path, {"read": {"model": "cycle", "val": "AB" * 500}},
        {"patches/adc.yaml": {"read": {"model": "zero"}}})
    assert _load(proj)["pseudofiles"]["/dev/adc"]["read"]["model"] == "zero"
    (msg,) = warnings
    assert msg.startswith("pseudofiles./dev/adc.read: config.yaml sets {'model': 'cycle'")
    assert "patches/adc.yaml" in msg and "{'model': 'zero'}" in msg
    assert "--explain pseudofiles./dev/adc.read" in msg
    assert len(msg) < 1000


STUB = {
    "read": {"model": "zero", "provenance": "default"},
    "write": {"model": "discard", "provenance": "default"},
    "ioctl": {"*": {"model": "return_const", "val": 0, "provenance": "default"}},
}
STUB_FILE = "static_patches/pseudofiles.dynamic.yaml"


@pytest.mark.parametrize("model", [
    {"read": {"model": "cycle", "val": "AB"}},
    {"read": {"model": "zero"}},  # same kind as the stub: must not get its tag
    {"write": {"model": "to_file", "filename": "out.bin"}},
    {"ioctl": {"*": {"model": "return_const", "val": 5}}},
    {"ioctl": {"*": {"model": "write_data", "data": "AB", "val": 0}}},
])
def test_model_in_config_beats_generated_stub(tmp_path, warnings, model):
    proj = _pseudofile_project(tmp_path, model, {STUB_FILE: STUB})
    dev = _load(proj, validate=True)["pseudofiles"]["/dev/adc"]
    for op, want in model.items():
        got, want = (dev[op]["*"], want["*"]) if op == "ioctl" else (dev[op], want)
        assert {k: got[k] for k in want} == want
        assert got.get("provenance") is None
    # What config.yaml doesn't model still comes from the stub.
    for op in set(STUB) - set(model):
        assert dev[op] == STUB[op]
    assert warnings == []


def test_stub_ioctl_wildcard_is_kept_next_to_a_command_from_config(tmp_path, warnings):
    proj = _pseudofile_project(
        tmp_path, {"ioctl": {0x1234: {"model": "write_data", "data": "AB"}}}, {STUB_FILE: STUB})
    ioctl = _load(proj)["pseudofiles"]["/dev/adc"]["ioctl"]
    assert ioctl[0x1234]["data"] == "AB"
    assert ioctl["*"] == STUB["ioctl"]["*"]


@pytest.mark.parametrize("config_read, patch, patch_read", [
    # Only stubs lose. Penguin's device list and a person's patch still win,
    ({"model": "cycle", "val": "AB"}, "static_patches/expert.yaml",
     {"model": "zero", "provenance": "expert"}),
    ({"model": "cycle", "val": "AB"}, "patches/adc.yaml", {"model": "empty"}),
    # and so does a stub over a stub that an older init put in config.yaml.
    ({"model": "const_buf", "val": "", "provenance": "default"}, STUB_FILE,
     {"model": "zero", "provenance": "default"}),
])
def test_other_patches_still_beat_config(tmp_path, warnings, config_read, patch, patch_read):
    proj = _pseudofile_project(tmp_path, {"read": config_read}, {patch: {"read": patch_read}})
    read = _load(proj)["pseudofiles"]["/dev/adc"]["read"]
    assert read["model"] == patch_read["model"]
    assert len(warnings) == 1


def test_patch_beats_model_that_beat_a_stub(tmp_path, warnings):
    proj = _pseudofile_project(
        tmp_path, {"read": {"model": "cycle", "val": "AB"}},
        {STUB_FILE: STUB, "patches/adc.yaml": {"read": {"model": "empty"}}})
    assert _load(proj)["pseudofiles"]["/dev/adc"]["read"]["model"] == "empty"
    (msg,) = warnings
    assert "patches/adc.yaml" in msg


def test_explain_shows_ignored_stub(tmp_path, warnings):
    proj = _pseudofile_project(
        tmp_path, {"read": {"model": "cycle", "val": "AB"}}, {STUB_FILE: STUB})
    prov = provenance.Provenance()
    cfg = _load(proj, prov)
    out = provenance.explain("pseudofiles./dev/adc.read", cfg, prov)
    assert f"{STUB_FILE}: {{model: zero, provenance: default}} (ignored:" in out
    assert prov.source_of("pseudofiles./dev/adc.read.model") == "config.yaml"
    assert "model: cycle  # config.yaml" in out


def test_model_replaced_twice_warns_once(tmp_path, warnings):
    # The second patch replaces the first one's model, not config.yaml's.
    proj = _pseudofile_project(
        tmp_path, {"read": {"model": "cycle", "val": "AB"}},
        {"patches/a.yaml": {"read": {"model": "zero"}},
         "patches/b.yaml": {"read": {"model": "empty"}}})
    assert _load(proj)["pseudofiles"]["/dev/adc"]["read"]["model"] == "empty"
    (msg,) = warnings
    assert "patches/a.yaml" in msg


def test_same_value_does_not_warn(tmp_path, warnings):
    proj = _project(tmp_path, {"core": {"arch": "armel"}},
                    {"static_patches/base.yaml": BASE})
    _load(proj)
    assert warnings == []


def test_schema_default_in_config_does_not_warn(tmp_path, warnings):
    # Older generated projects write root_shell: false (the default); the
    # manual patch turns it on.
    proj = _project(tmp_path, {"core": {"root_shell": False}},
                    {"static_patches/base.yaml": BASE,
                     "static_patches/manual.yaml": {"core": {"root_shell": True}}})
    assert _load(proj)["core"]["root_shell"] is True
    assert warnings == []


def test_patch_over_patch_does_not_warn(tmp_path, warnings):
    proj = _project(tmp_path, {},
                    {"static_patches/base.yaml": BASE,
                     "patches/init.yaml": {"env": {"igloo_init": "/bin/sh"}}})
    assert _load(proj)["env"]["igloo_init"] == "/bin/sh"
    assert warnings == []


def test_warns_once_per_process(tmp_path, warnings):
    proj = _project(tmp_path, {"env": {"igloo_init": "/etc/preinit"}},
                    {"static_patches/base.yaml": BASE})
    _load(proj)
    _load(proj)
    assert len(warnings) == 1


def test_verbose_conflict_log_keeps_root_prefixed_names(tmp_path, monkeypatch):
    infos = []
    monkeypatch.setattr(pc.logger, "info", lambda msg, *a, **k: infos.append(str(msg)))
    proj = _project(tmp_path, {"core": {"root_shell": False}},
                    {"static_patches/manual.yaml": {"core": {"root_shell": True}}})
    pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                   resolved_kernel=KERNEL, verbose=True)
    assert any(m.startswith("conflict: core.root_shell:") for m in infos)


# ------------------------------------------------------------ provenance

def _prov_project(tmp_path):
    proj = _project(tmp_path, {"env": {"igloo_init": "/etc/preinit"}, "core": {"mem": "1G"}},
                    {"static_patches/base.yaml": BASE,
                     "static_patches/manual.yaml": {"core": {"root_shell": True}},
                     "patches/init.yaml": {"env": {"igloo_init": "/bin/sh"}}})
    (proj / "init.d").mkdir()
    (proj / "init.d" / "hello.sh").write_text("#!/bin/sh\necho hi\n")
    return proj


def test_explain_lists_layers_in_order(tmp_path, warnings):
    proj = _prov_project(tmp_path)
    prov = provenance.Provenance()
    cfg = _load(proj, prov)
    out = provenance.explain("env.igloo_init", cfg, prov)
    lines = out.splitlines()
    assert lines[1] == "  1. config.yaml: /etc/preinit"
    assert lines[2] == "  2. static_patches/base.yaml: /sbin/init (overrides the previous value)"
    assert lines[3] == "  3. patches/init.yaml: /bin/sh (overrides the previous value)"
    assert lines[4] == "effective value: /bin/sh  (patches/init.yaml)"


def test_explain_unset_key_shows_schema_default(tmp_path, warnings):
    proj = _prov_project(tmp_path)
    prov = provenance.Provenance()
    cfg = _load(proj, prov)
    out = provenance.explain("core.smp", cfg, prov)
    assert "not set by any config file" in out
    assert "schema default: 1" in out


def test_effective_annotates_sources(tmp_path, warnings):
    proj = _prov_project(tmp_path)
    prov = provenance.Provenance()
    cfg = _load(proj, prov, validate=True)
    out = provenance.render_effective(cfg, prov)
    assert "  arch: armel  # static_patches/base.yaml" in out
    assert "  mem: 1G  # config.yaml" in out
    assert "  root_shell: true  # static_patches/manual.yaml" in out
    assert "  igloo_init: /bin/sh  # patches/init.yaml" in out
    assert f"  kernel: {KERNEL}  # loader (kernel resolved from core.kernel)" in out
    assert 'contents: "#!/igloo/utils/sh\\necho hi\\n"  # init.d/hello.sh' in out
    # Parses back to the effective config.
    assert yaml.safe_load(out)["env"]["igloo_init"] == "/bin/sh"


def test_effective_without_patches(tmp_path, warnings):
    proj = _project(tmp_path, {"core": {"arch": "armel", "kernel": "6.13"}})
    prov = provenance.Provenance()
    cfg = _load(proj, prov)
    assert prov.source_of("core.arch") == "config.yaml"
    assert "arch: armel  # config.yaml" in provenance.render_effective(cfg, prov)


def test_validate_cli_explain(tmp_path, warnings, monkeypatch):
    from penguin.__main__ import cli
    proj = _prov_project(tmp_path)
    monkeypatch.setattr(pc, "get_kernel", lambda config, proj_dir: KERNEL)
    res = CliRunner().invoke(cli, ["validate", str(proj), "--explain", "core.root_shell"])
    assert res.exit_code == 0, res.output
    assert "1. static_patches/manual.yaml: true" in res.output
    res = CliRunner().invoke(cli, ["validate", str(proj), "--effective"])
    assert res.exit_code == 0, res.output
    assert "igloo_init: /bin/sh  # patches/init.yaml" in res.output


# ------------------------------------------------------------ generated config

def test_schema_default():
    assert provenance.schema_default("core.root_shell") is False
    assert provenance.schema_default("core.smp") == 1
    assert provenance.schema_default("env.igloo_init") is provenance.MISSING
    assert provenance.is_schema_default("core.root_shell", False)
    assert not provenance.is_schema_default("core.root_shell", True)


def test_generated_config_leaves_out_overridden_defaults(tmp_path):
    builder = gen_config.ConfigBuilder.__new__(gen_config.ConfigBuilder)
    builder.arch = "mipsel"
    patches = {
        "base": ({"core": {"arch": "armel", "kernel": "6.13"}}, True),
        "manual": ({"core": {"root_shell": True}}, True),
        "auto_explore": ({"core": {"mem": "4G"}}, False),
    }
    omit = gen_config.overridden_defaults(patches)
    assert "core.root_shell" in omit
    assert "core.mem" not in omit  # disabled patch
    config = builder.generate_initial_config(patches)
    out = tmp_path / "config.yaml"
    pc.dump_config(config, str(out), omit_defaults=omit)
    written = yaml.safe_load(out.read_text())
    assert "root_shell" not in written["core"]
    assert written["core"]["arch"] == "mipsel"  # not a default: kept
    assert written["core"]["mem"]  # defaults nothing overrides are still written
