"""
core.arch, core.kernel and env.igloo_init live in config.yaml (#923).

- ``penguin init`` writes them into config.yaml, not static_patches/base.yaml,
  and leaves the arch-specific /igloo/serial device to the loader.
- The loader derives /igloo/serial from core.arch when no layer sets it, and
  warns when core.arch differs from the arch in static/ArchId.yaml.
- ``penguin refresh`` keeps them out of base.yaml when config.yaml sets them,
  never edits them, and writes config.yaml.new when the analyses now differ.
- Projects with the older layout (values in base.yaml) load and refresh as
  before.

Rootfs fixtures are synthetic header-only ELF files.
"""

import struct
import tarfile
from pathlib import Path

import pytest
import yaml

from penguin import arch_registry, gen_config
from penguin import penguin_config as pc
from penguin.init_plugin import InitPlugin, cached_analysis
from penguin.init_runner import load_manifest
from pyplugins.init import base_patch as base_patch_mod
from pyplugins.init.arch_id import ArchId
from pyplugins.init.base_patch import BasePatch

KERNEL = "/igloo_static/kernels/6.13/vmlinux"
EM_MIPS = 8
EF_MIPS_ARCH_64R2 = 0x80000000

# What the stub analyses report; tests change these to simulate a refresh
# that now detects something else.
DETECTED = {"kernel": "6.13", "init": "/sbin/init"}


class KernelVersionFinder(InitPlugin):
    @cached_analysis
    def versions(self):
        return {"selected_kernel": DETECTED["kernel"]}


class InitFinder(InitPlugin):
    @cached_analysis
    def inits(self):
        return [DETECTED["init"]] if DETECTED["init"] else []


PLUGINS = [ArchId, BasePatch, KernelVersionFinder, InitFinder]


def mips64eb_elf():
    ident = b"\x7fELF" + bytes([2, 2, 1]) + b"\x00" * 9
    return ident + struct.pack(">HHIQQQIHHHHHH", 2, EM_MIPS, 1, 0, 0, 0,
                               EF_MIPS_ARCH_64R2, 64, 0, 0, 0, 0, 0)


def _fresh_manager():
    from penguin.plugin_manager import IGLOOPluginManager
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance
    return IGLOOPluginManager()


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    d = tmp_path / "igloo_static"
    (d / "guest-utils" / "scripts").mkdir(parents=True)
    monkeypatch.setattr(base_patch_mod, "STATIC_DIR", str(d))
    monkeypatch.setitem(DETECTED, "kernel", "6.13")
    monkeypatch.setitem(DETECTED, "init", "/sbin/init")
    monkeypatch.setattr(gen_config, "discover_init_plugins", lambda dirs: list(PLUGINS))
    real_runner = gen_config.InitPluginRunner
    monkeypatch.setattr(
        gen_config, "InitPluginRunner",
        lambda *a, **k: real_runner(*a, manager=_fresh_manager(), **k))
    monkeypatch.setattr(pc, "_warned_overrides", set())


@pytest.fixture
def warnings(monkeypatch):
    seen = []
    monkeypatch.setattr(pc.logger, "warning", lambda msg, *a, **k: seen.append(str(msg)))
    return seen


@pytest.fixture
def genlog(monkeypatch):
    """Warnings refresh logs (gen_config)."""
    seen = []
    monkeypatch.setattr(gen_config.logger, "warning", lambda msg, *a, **k: seen.append(str(msg)))
    return seen


def _fs_archive(tmp_path):
    fs = tmp_path / "src_fs"
    (fs / "bin").mkdir(parents=True)
    for i in range(3):
        (fs / "bin" / f"tool{i}").write_bytes(mips64eb_elf())
    tar_path = tmp_path / "fw.tar.gz"
    with tarfile.open(tar_path, "w:gz") as t:
        t.add(fs, arcname=".")
    return tar_path


def _init(tmp_path, arch=None):
    proj = tmp_path / "proj"
    gen_config.ConfigBuilder(str(_fs_archive(tmp_path)), proj, jobs=1, arch=arch)
    return proj


def _read(path):
    return yaml.safe_load(Path(path).read_text())


def _load(proj):
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                          resolved_kernel=KERNEL)


# ------------------------------------------------------------------- init

def test_init_writes_values_into_config_yaml(tmp_path):
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    assert cfg["core"]["arch"] == "mips64eb"
    assert cfg["core"]["kernel"] == "6.13"
    assert cfg["env"]["igloo_init"] == "/sbin/init"
    base = _read(proj / "static_patches" / "base.yaml")
    assert "arch" not in base.get("core", {})
    assert "kernel" not in base.get("core", {})
    assert "igloo_init" not in base.get("env", {})
    assert "/igloo/serial" not in base["static_files"]
    # The rest of the base patch is still there.
    assert "/igloo/init" in base["static_files"]


def test_init_with_arch_override(tmp_path):
    proj = _init(tmp_path, arch="arm")
    assert _read(proj / "config.yaml")["core"]["arch"] == "armel"


def test_init_unknown_init_lands_in_config_yaml(tmp_path, monkeypatch):
    monkeypatch.setitem(DETECTED, "init", None)
    proj = _init(tmp_path)
    assert _read(proj / "config.yaml")["env"]["igloo_init"] == BasePatch.UNKNOWN_INIT


def test_new_project_loads_without_override_warnings(tmp_path, warnings):
    proj = _init(tmp_path)
    cfg = _load(proj)
    assert cfg["core"]["arch"] == "mips64eb"
    assert cfg["env"]["igloo_init"] == "/sbin/init"
    major, minor = arch_registry.spec("mips64eb").serial
    assert cfg["static_files"]["/igloo/serial"]["major"] == major
    assert cfg["static_files"]["/igloo/serial"]["minor"] == minor
    assert not [w for w in warnings if "core.arch" in w or "Patches are applied" in w]


def test_editing_values_in_config_yaml_takes_effect(tmp_path, warnings):
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    cfg["core"]["arch"] = "armel"
    cfg["env"]["igloo_init"] = "/bin/other_init"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg))

    loaded = _load(proj)
    assert loaded["core"]["arch"] == "armel"
    assert loaded["env"]["igloo_init"] == "/bin/other_init"
    # The serial device follows the arch.
    major, minor = arch_registry.spec("armel").serial
    assert (loaded["static_files"]["/igloo/serial"]["major"],
            loaded["static_files"]["/igloo/serial"]["minor"]) == (major, minor)
    # Utilities follow the arch through the {{ arch_dir }} template.
    utils = loaded["static_files"]["/igloo/utils/*"]["host_path"]
    assert utils.endswith(f"/{arch_registry.spec('armel').canonical}/*") or "armel" in utils
    # The per-arch analyses are stale until refresh.
    stale = [w for w in warnings if "static/ArchId.yaml" not in w and "penguin refresh" in w]
    assert len(stale) == 1
    assert "'armel'" in stale[0] and "'mips64eb'" in stale[0]


def test_a_layer_that_sets_serial_wins(tmp_path):
    proj = _init(tmp_path)
    (proj / "patches").mkdir()
    (proj / "patches" / "serial.yaml").write_text(yaml.safe_dump({"static_files": {
        "/igloo/serial": {"type": "dev", "devtype": "char", "major": 1, "minor": 2,
                          "mode": 0o666}}}))
    assert _load(proj)["static_files"]["/igloo/serial"]["major"] == 1


# ---------------------------------------------------------------- refresh

def test_refresh_keeps_values_in_config_yaml(tmp_path):
    proj = _init(tmp_path)
    before = (proj / "config.yaml").read_text()
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "config.yaml").read_text() == before
    assert not (proj / "config.yaml.new").exists()
    base = _read(proj / "static_patches" / "base.yaml")
    assert "core" not in base or "arch" not in base["core"]
    assert "igloo_init" not in base.get("env", {})


def test_refresh_writes_config_yaml_new_when_analysis_differs(tmp_path, monkeypatch, genlog):
    proj = _init(tmp_path)
    before = (proj / "config.yaml").read_text()
    monkeypatch.setitem(DETECTED, "init", "/sbin/procd")
    monkeypatch.setitem(DETECTED, "kernel", "4.10")
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "config.yaml").read_text() == before
    text = (proj / "config.yaml.new").read_text()
    assert text.startswith(gen_config.PROPOSAL_HEADER)
    header = [ln for ln in text.splitlines() if ln.startswith("#")]
    assert any("env.igloo_init" in ln and "/sbin/procd" in ln for ln in header)
    assert any("core.kernel" in ln and "4.10" in ln for ln in header)
    new = yaml.safe_load(text)
    assert new["env"]["igloo_init"] == "/sbin/procd"
    assert new["core"]["kernel"] == "4.10"
    assert new["core"]["arch"] == "mips64eb"
    # Everything else is config.yaml as it stands.
    old = _read(proj / "config.yaml")
    assert new["patches"] == old["patches"]
    assert new["init_plugins"] == old["init_plugins"]
    assert any("chose '/sbin/procd'" in w and "'/sbin/init' before" in w for w in genlog)

    # A second refresh with the same analysis keeps the proposal and does
    # not warn again.
    genlog.clear()
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "config.yaml.new").read_text() == text
    assert not [w for w in genlog if "analysis now chose" in w]

    # Once config.yaml agrees with the analyses, the proposal is removed.
    # The user took the init; the kernel analysis went back to 6.13, which
    # config.yaml has unquoted (a YAML float, compared as a string).
    monkeypatch.setitem(DETECTED, "kernel", "6.13")
    cfg = _read(proj / "config.yaml")
    cfg["env"]["igloo_init"] = "/sbin/procd"
    cfg["core"]["kernel"] = "KERNEL"
    (proj / "config.yaml").write_text(
        yaml.safe_dump(cfg, sort_keys=False).replace("KERNEL", "6.13"))
    assert _read(proj / "config.yaml")["core"]["kernel"] == 6.13
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert not (proj / "config.yaml.new").exists()


def test_refresh_keeps_user_chosen_init(tmp_path, genlog):
    """A user's edit is not proposed over while the analysis is unchanged."""
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    cfg["env"]["igloo_init"] = "/bin/mine"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    for _ in range(2):
        assert gen_config.refresh_project(str(proj), jobs=1)
        assert _read(proj / "config.yaml")["env"]["igloo_init"] == "/bin/mine"
        assert not (proj / "config.yaml.new").exists()
    assert not [w for w in genlog if "igloo_init" in w]
    assert _load(proj)["env"]["igloo_init"] == "/bin/mine"


def test_refresh_leaves_a_foreign_config_yaml_new_alone(tmp_path):
    proj = _init(tmp_path)
    (proj / "config.yaml.new").write_text("mine: true\n")
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "config.yaml.new").read_text() == "mine: true\n"


def test_refresh_never_proposes_unknown_init(tmp_path, monkeypatch):
    # Init found nothing; the user fixed it.
    monkeypatch.setitem(DETECTED, "init", None)
    proj = _init(tmp_path)
    assert _read(proj / "config.yaml")["env"]["igloo_init"] == BasePatch.UNKNOWN_INIT
    cfg = _read(proj / "config.yaml")
    cfg["env"]["igloo_init"] = "/bin/sh_fixed"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert not (proj / "config.yaml.new").exists()


def test_refresh_does_not_propose_unknown_init_when_analysis_loses_it(tmp_path, monkeypatch):
    proj = _init(tmp_path)
    monkeypatch.setitem(DETECTED, "init", None)
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert not (proj / "config.yaml.new").exists()
    assert _read(proj / "config.yaml")["env"]["igloo_init"] == "/sbin/init"


def test_refresh_records_generated_values(tmp_path, monkeypatch):
    proj = _init(tmp_path)
    entry = gen_config.base_manifest_entry(load_manifest(proj / "static"))
    assert entry["generated"] == {"core.arch": "mips64eb", "core.kernel": "6.13",
                                  "env.igloo_init": "/sbin/init"}
    monkeypatch.setitem(DETECTED, "kernel", "4.10")
    assert gen_config.refresh_project(str(proj), jobs=1)
    entry = gen_config.base_manifest_entry(load_manifest(proj / "static"))
    assert entry["generated"]["core.kernel"] == "4.10"


def test_refresh_after_arch_edit_regenerates_for_it(tmp_path, warnings):
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    cfg["core"]["arch"] = "armel"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert yaml.safe_load((proj / "static" / "ArchId.yaml").read_text()) == "armel"
    assert not (proj / "config.yaml.new").exists()
    warnings.clear()
    assert _load(proj)["core"]["arch"] == "armel"
    assert not [w for w in warnings if "penguin refresh" in w]


def test_refresh_with_arch_alias_in_config_proposes_nothing(tmp_path, warnings):
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    cfg["core"]["arch"] = "arm64"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert not (proj / "config.yaml.new").exists()
    assert _read(proj / "config.yaml")["core"]["arch"] == "arm64"
    warnings.clear()
    assert _load(proj)["core"]["arch"] == "aarch64"
    assert not [w for w in warnings if "penguin refresh" in w]


# ------------------------------------------------------- old (v2) layout

def _old_layout_project(tmp_path, config_extra=None):
    """A project as an older penguin init made it: values in base.yaml."""
    proj = tmp_path / "old"
    (proj / "base").mkdir(parents=True)
    with tarfile.open(proj / "base" / "fs.tar.gz", "w:gz") as t:
        src = tmp_path / "old_fs"
        (src / "bin").mkdir(parents=True)
        for i in range(3):
            (src / "bin" / f"tool{i}").write_bytes(mips64eb_elf())
        t.add(src, arcname=".")
    (proj / "static_patches").mkdir()
    base = {
        "core": {"arch": "mips64eb", "kernel": "6.13"},
        "env": {"igloo_init": "/sbin/init"},
        "static_files": {"/igloo/serial": {
            "type": "dev", "devtype": "char", "major": 4, "minor": 65, "mode": 0o666}},
    }
    (proj / "static_patches" / "base.yaml").write_text(yaml.safe_dump(base))
    cfg = {
        "core": {"version": 2, "auto_patching": True},
        "patches": ["static_patches/base.yaml"],
        "env": {}, "pseudofiles": {}, "nvram": {}, "lib_inject": {},
        "static_files": {}, "plugins": {}, "init_plugins": {},
    }
    for section, values in (config_extra or {}).items():
        cfg[section].update(values)
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    return proj


def test_old_layout_loads_unchanged(tmp_path, warnings):
    proj = _old_layout_project(tmp_path)
    cfg = _load(proj)
    assert cfg["core"]["arch"] == "mips64eb"
    assert cfg["env"]["igloo_init"] == "/sbin/init"
    assert cfg["static_files"]["/igloo/serial"]["major"] == 4
    assert not [w for w in warnings if "core.arch" in w or "Patches are applied" in w]


def test_old_layout_refresh_keeps_values_in_base_yaml(tmp_path):
    proj = _old_layout_project(tmp_path)
    before = _read(proj / "config.yaml")
    assert gen_config.refresh_project(str(proj), jobs=1)
    base = _read(proj / "static_patches" / "base.yaml")
    assert base["core"]["arch"] == "mips64eb"
    assert base["core"]["kernel"] == "6.13"
    assert base["env"]["igloo_init"] == "/sbin/init"
    assert "/igloo/serial" in base["static_files"]
    after = _read(proj / "config.yaml")
    assert "arch" not in after["core"] and "igloo_init" not in after["env"]
    assert after["core"] == before["core"]
    assert not (proj / "config.yaml.new").exists()


def test_old_layout_refresh_moves_a_value_config_yaml_sets(tmp_path, warnings):
    """
    An older project where the user set env.igloo_init in config.yaml (which
    base.yaml overrides, with a warning): refresh leaves it out of base.yaml,
    so the config.yaml value applies.
    """
    proj = _old_layout_project(tmp_path, {"env": {"igloo_init": "/bin/mine"}})
    assert _load(proj)["env"]["igloo_init"] == "/sbin/init"
    hint = [w for w in warnings if "env.igloo_init" in w]
    assert hint and "penguin refresh" in hint[0]

    assert gen_config.refresh_project(str(proj), jobs=1)
    base = _read(proj / "static_patches" / "base.yaml")
    assert "igloo_init" not in base.get("env", {})
    assert base["core"]["arch"] == "mips64eb"  # not set in config.yaml: stays
    assert _load(proj)["env"]["igloo_init"] == "/bin/mine"


def _old_init(tmp_path, monkeypatch, kernel="6.13"):
    """
    A project as an older penguin init made it, with static/manifest.yaml:
    values in base.yaml, none in config.yaml, no generated-values record.
    """
    with monkeypatch.context() as m:
        m.setattr(gen_config, "lift_config_values", lambda patches, keys=None: {})
        m.setattr(gen_config, "record_generated_values", lambda patches, manifest: None)
        m.setitem(DETECTED, "kernel", kernel)
        proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    assert "kernel" not in cfg["core"] and "igloo_init" not in cfg["env"]
    base = _read(proj / "static_patches" / "base.yaml")
    assert base["core"]["kernel"] == kernel and "/igloo/serial" in base["static_files"]
    return proj


def _set_config(proj, section, key, value):
    cfg = _read(proj / "config.yaml")
    cfg.setdefault(section, {})[key] = value
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))


def test_old_layout_with_manifest_refresh_is_a_no_op(tmp_path, monkeypatch, genlog):
    proj = _old_init(tmp_path, monkeypatch)
    base_before = (proj / "static_patches" / "base.yaml").read_bytes()
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "static_patches" / "base.yaml").read_bytes() == base_before
    assert not (proj / "static_patches" / "base.yaml.new").exists()
    assert not (proj / "config.yaml.new").exists()
    assert not genlog


def test_old_layout_unedited_base_hands_value_to_config_yaml(tmp_path, monkeypatch,
                                                             warnings, genlog):
    """config.yaml has a kernel that base.yaml was overriding (#923)."""
    proj = _old_init(tmp_path, monkeypatch, kernel="4.10")
    _set_config(proj, "core", "kernel", "6.13")
    _load(proj)
    hint = [w for w in warnings if w.startswith("core.kernel")]
    assert hint and "penguin refresh" in hint[0] and "base.yaml.new" in hint[0]

    monkeypatch.setitem(DETECTED, "kernel", "4.10")
    assert gen_config.refresh_project(str(proj), jobs=1)
    base = _read(proj / "static_patches" / "base.yaml")
    assert "kernel" not in base["core"]
    assert base["env"]["igloo_init"] == "/sbin/init"  # not in config.yaml: stays
    msg = [w for w in genlog if w.startswith("core.kernel")]
    assert msg == ["core.kernel: now taken from config.yaml ('6.13'); "
                   "static_patches/base.yaml used to set '4.10'"]
    assert not (proj / "config.yaml.new").exists()
    warnings.clear()
    assert _load_raw_kernel(proj, monkeypatch) == "6.13"
    assert not [w for w in warnings if w.startswith("core.kernel")]


def _load_raw_kernel(proj, monkeypatch):
    """core.kernel as merged, before the loader resolves it to a path."""
    monkeypatch.setattr(pc, "get_kernel", lambda conf, proj_dir: str(conf["core"]["kernel"]))
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=False)["core"]["kernel"]


def test_old_layout_edited_base_keeps_it_and_says_to_merge(tmp_path, monkeypatch, genlog):
    proj = _old_init(tmp_path, monkeypatch, kernel="4.10")
    base_path = proj / "static_patches" / "base.yaml"
    base = _read(base_path)
    base["env"]["igloo_init"] = "/bin/edited"
    base_path.write_text(yaml.safe_dump(base))
    _set_config(proj, "core", "kernel", "6.13")

    monkeypatch.setitem(DETECTED, "kernel", "4.10")
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert _read(base_path)["core"]["kernel"] == "4.10"  # preserved
    new_base = _read(proj / "static_patches" / "base.yaml.new")
    assert "kernel" not in new_base["core"]
    msg = [w for w in genlog if w.startswith("core.kernel")]
    assert len(msg) == 1 and "base.yaml.new" in msg[0] and "'4.10'" in msg[0]
    assert not (proj / "config.yaml.new").exists()
    assert _load_raw_kernel(proj, monkeypatch) == "4.10"


# ------------------------------------------------------- loader / warnings

def test_stale_arch_check_normalizes_detection_spelling(tmp_path, warnings):
    proj = _init(tmp_path, arch="x86_64")
    assert yaml.safe_load((proj / "static" / "ArchId.yaml").read_text()) == "intel64"
    assert _load(proj)["core"]["arch"] == "x86_64"
    assert not [w for w in warnings if "penguin refresh" in w]


def test_arch_set_only_in_a_patch_renders_base_yaml(tmp_path, warnings):
    """Following the override hint (arch in a patch, not config.yaml)."""
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    del cfg["core"]["arch"]
    # config.yaml's own templates render against the patch's arch too.
    cfg["static_files"]["/mine"] = {"type": "host_file", "mode": 0o644,
                                    "host_path": "/x/{{ arch_dir }}/f"}
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    (proj / "patches").mkdir()
    (proj / "patches" / "arch.yaml").write_text(yaml.safe_dump({"core": {"arch": "mipsel"}}))
    loaded = _load(proj)
    assert loaded["core"]["arch"] == "mipsel"
    from penguin.utils import get_arch_subdir
    sub = get_arch_subdir({"core": {"arch": "mipsel"}})
    assert loaded["static_files"]["/igloo/utils/*"]["host_path"].endswith(f"/{sub}/*")
    assert loaded["static_files"]["/mine"]["host_path"] == f"/x/{sub}/f"
    # The arch is not from config.yaml, so refresh would not use it: no
    # "run penguin refresh" stale warning.
    assert not [w for w in warnings if "static analyses" in w]


def test_patch_arch_retargets_base_yaml_templates(tmp_path):
    """A patch's core.arch now also picks base.yaml's utilities."""
    proj = _init(tmp_path)
    (proj / "patches").mkdir()
    (proj / "patches" / "arch.yaml").write_text(yaml.safe_dump({"core": {"arch": "armel"}}))
    from penguin.utils import get_arch_subdir
    sub = get_arch_subdir({"core": {"arch": "armel"}})
    assert _load(proj)["static_files"]["/igloo/utils/*"]["host_path"].endswith(f"/{sub}/*")


def test_missing_arch_is_a_clear_error(tmp_path, monkeypatch):
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    del cfg["core"]["arch"]
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    errors = []
    monkeypatch.setattr(pc.logger, "error", lambda msg, *a, **k: errors.append(str(msg)))
    with pytest.raises(SystemExit):
        _load(proj)
    assert errors and "core.arch is not set" in errors[0]


def test_arch_override_from_user_patch_hint(tmp_path, warnings):
    proj = _init(tmp_path)
    (proj / "patches").mkdir()
    (proj / "patches" / "arch.yaml").write_text(yaml.safe_dump({"core": {"arch": "armel"}}))
    _load(proj)
    msg = [w for w in warnings if w.startswith("core.arch")]
    assert len(msg) == 1
    assert "Set core.arch in config.yaml rather than in a patch" in msg[0]
    assert "penguin refresh" in msg[0]
    assert not [w for w in warnings if "static analyses" in w]


def test_user_patch_over_init_written_value_does_not_warn(tmp_path, warnings):
    proj = _init(tmp_path)
    (proj / "patches").mkdir()
    (proj / "patches" / "init.yaml").write_text(yaml.safe_dump(
        {"env": {"igloo_init": "/init.sh"}, "core": {"kernel": "4.10"}}))
    loaded = _load(proj)
    assert loaded["env"]["igloo_init"] == "/init.sh"
    assert not [w for w in warnings if "Patches are applied" in w]


def test_user_patch_over_edited_value_still_warns(tmp_path, warnings):
    proj = _init(tmp_path)
    _set_config(proj, "env", "igloo_init", "/bin/edited")
    (proj / "patches").mkdir()
    (proj / "patches" / "init.yaml").write_text(yaml.safe_dump({"env": {"igloo_init": "/init.sh"}}))
    _load(proj)
    msg = [w for w in warnings if "Patches are applied" in w]
    assert len(msg) == 1 and "'/bin/edited'" in msg[0]


# ----------------------------------------------------------------- helper

def test_lift_config_values():
    data = {"core": {"arch": "armel", "kernel": "6.13", "x": 1},
            "env": {"igloo_init": "/sbin/init"},
            "static_files": {"/igloo/serial": {}, "/igloo/init": {}}}
    patches = {"base": (data, True)}
    assert gen_config.lift_config_values(patches, ["env.igloo_init"]) == {
        "env.igloo_init": "/sbin/init"}
    assert "env" not in data and "/igloo/serial" in data["static_files"]
    assert gen_config.lift_config_values(patches) == {
        "core.arch": "armel", "core.kernel": "6.13"}
    assert data["core"] == {"x": 1}
    assert list(data["static_files"]) == ["/igloo/init"]
    assert gen_config.lift_config_values({}) == {}


@pytest.mark.parametrize("where", ["patches/50_arch.yaml", "patch_arch.yaml"])
def test_auto_discovered_patch_sets_the_arch_that_templates_use(tmp_path, where):
    """core.auto_patching is on unless the config says otherwise, both when the
    patches are merged and when their arch is looked up for {{ arch }}."""
    def dylib(core):
        proj = tmp_path / ("off" if "auto_patching" in core else "on")
        proj.mkdir()
        (proj / where).parent.mkdir(exist_ok=True)
        (proj / where).write_text("core: {arch: aarch64}\n")
        (proj / "config.yaml").write_text(yaml.safe_dump({
            "core": {"arch": "armel", "version": 2, **core}, "patches": [], "pseudofiles": {},
            "nvram": {}, "lib_inject": {}, "plugins": {}, "env": {"ARCH": "{{ arch }}"},
            "static_files": {}}))
        cfg = pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                             resolved_kernel="/igloo_static/kernels/6.13/vmlinux")
        return cfg["core"]["arch"], cfg["env"]["ARCH"]

    assert dylib({}) == ("aarch64", "aarch64")
    assert dylib({"auto_patching": False}) == ("armel", "armel")
