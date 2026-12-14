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
        return [DETECTED["init"]]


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
    monkeypatch.setattr(InitFinder, "inits", property(lambda self: []))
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


def test_refresh_writes_config_yaml_new_when_analysis_differs(tmp_path, monkeypatch):
    proj = _init(tmp_path)
    before = (proj / "config.yaml").read_text()
    monkeypatch.setitem(DETECTED, "init", "/sbin/procd")
    monkeypatch.setitem(DETECTED, "kernel", "4.10")
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert (proj / "config.yaml").read_text() == before
    new = _read(proj / "config.yaml.new")
    assert new["env"]["igloo_init"] == "/sbin/procd"
    assert new["core"]["kernel"] == "4.10"
    assert new["core"]["arch"] == "mips64eb"
    # Everything else is config.yaml as it stands.
    old = _read(proj / "config.yaml")
    assert new["patches"] == old["patches"]
    assert new["init_plugins"] == old["init_plugins"]


def test_refresh_keeps_user_chosen_init(tmp_path):
    """A user's edit is kept; config.yaml.new offers the detected value."""
    proj = _init(tmp_path)
    cfg = _read(proj / "config.yaml")
    cfg["env"]["igloo_init"] = "/bin/mine"
    (proj / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    assert gen_config.refresh_project(str(proj), jobs=1)
    assert _read(proj / "config.yaml")["env"]["igloo_init"] == "/bin/mine"
    assert _read(proj / "config.yaml.new")["env"]["igloo_init"] == "/sbin/init"
    assert _load(proj)["env"]["igloo_init"] == "/bin/mine"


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
