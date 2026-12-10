"""
A user-set core.arch must take effect, or fail loudly (#923).

``static_patches/base.yaml`` is generated at init with the detected arch (and
the kernel, serial device and utilities chosen for it), and patches are
applied on top of config.yaml. So:

- load_config refuses a config.yaml core.arch that a patch would silently
  replace, and says how to fix it;
- ``penguin init --arch`` and ``penguin refresh`` (which honors core.arch in
  config.yaml) make the generated patches match the user's choice.

Rootfs fixtures are synthetic header-only ELF files.
"""

import struct
import tarfile
import textwrap
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from penguin import arch_registry, gen_config
from penguin import penguin_config as pc
from penguin.init_plugin import InitContext, InitPlugin, cached_analysis
from penguin.init_runner import InitPluginRunner
from pyplugins.init.arch_id import ArchId
from pyplugins.init import base_patch as base_patch_mod
from pyplugins.init.base_patch import BasePatch

EM_MIPS = 8
EF_MIPS_ARCH_64R2 = 0x80000000


def mips64eb_elf():
    ident = b"\x7fELF" + bytes([2, 2, 1]) + b"\x00" * 9
    return ident + struct.pack(">HHIQQQIHHHHHH", 2, EM_MIPS, 1, 0, 0, 0,
                               EF_MIPS_ARCH_64R2, 64, 0, 0, 0, 0, 0)


# --------------------------------------------------------- load_config check

def _project(tmp_path, config_core, patches):
    proj = tmp_path / "proj"
    (proj / "base").mkdir(parents=True)
    with tarfile.open(proj / "base" / "fs.tar.gz", "w"):
        pass
    for rel, arch in patches.items():
        (proj / rel).parent.mkdir(parents=True, exist_ok=True)
        (proj / rel).write_text(yaml.safe_dump({"core": {"arch": arch, "kernel": "6.13"}}))
    core = "\n".join(f"  {k}: {v}" for k, v in config_core.items())
    (proj / "config.yaml").write_text(textwrap.dedent("""\
        core:
        {core}
        patches: {patches}
        env: {{}}
        pseudofiles: {{}}
        nvram: {{}}
        lib_inject: {{}}
        static_files: {{}}
        plugins: {{}}
        """).format(core=core, patches=list(patches)))
    return proj


def _load(proj):
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                          resolved_kernel="/igloo_static/kernels/6.13/vmlinux")


@pytest.fixture
def errors(monkeypatch):
    seen = []
    monkeypatch.setattr(pc.logger, "error", lambda msg, *a, **k: seen.append(str(msg)))
    return seen


def test_config_arch_replaced_by_generated_patch_fails_loudly(tmp_path, errors):
    proj = _project(tmp_path, {"version": 2, "arch": "armel"},
                    {"static_patches/base.yaml": "mips64eb"})
    with pytest.raises(SystemExit):
        _load(proj)
    assert len(errors) == 1
    msg = errors[0]
    assert "'armel'" in msg and "'mips64eb'" in msg
    assert "static_patches/base.yaml" in msg
    assert "penguin refresh" in msg


def test_config_arch_replaced_by_user_patch_fails_loudly(tmp_path, errors):
    proj = _project(tmp_path, {"version": 2, "arch": "armel"},
                    {"my_patches/arch.yaml": "mipsel"})
    with pytest.raises(SystemExit):
        _load(proj)
    assert "Change or remove core.arch" in errors[0]


def test_same_arch_in_another_spelling_is_fine(tmp_path, errors):
    proj = _project(tmp_path, {"version": 2, "arch": "x86_64"},
                    {"static_patches/base.yaml": "intel64"})
    cfg = _load(proj)
    assert cfg["core"]["arch"] == "x86_64"
    assert errors == []


def test_arch_only_in_patch_still_applies(tmp_path, errors):
    # The usual project: config.yaml has no arch; base.yaml provides it.
    proj = _project(tmp_path, {"version": 2},
                    {"static_patches/base.yaml": "mipsel"})
    assert _load(proj)["core"]["arch"] == "mipsel"
    assert errors == []


def test_patches_may_still_override_each_other(tmp_path, errors):
    proj = _project(tmp_path, {"version": 2},
                    {"static_patches/base.yaml": "mipsel", "arches/armel.yaml": "armel"})
    assert _load(proj)["core"]["arch"] == "armel"
    assert errors == []


# ------------------------------------------------- ArchId/BasePatch override

class KernelVersionFinder(InitPlugin):
    @cached_analysis
    def versions(self):
        return {"selected_kernel": "6.13"}


class InitFinder(InitPlugin):
    @cached_analysis
    def inits(self):
        return ["/sbin/init"]


@pytest.fixture(autouse=True)
def static_dir(tmp_path, monkeypatch):
    # BasePatch lists the guest utility scripts shipped in the container.
    d = tmp_path / "igloo_static"
    (d / "guest-utils" / "scripts").mkdir(parents=True)
    monkeypatch.setattr(base_patch_mod, "STATIC_DIR", str(d))
    return d


def _fresh_manager():
    from penguin.plugin_manager import IGLOOPluginManager
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance
    return IGLOOPluginManager()


def _mips64_rootfs(root: Path):
    (root / "bin").mkdir(parents=True)
    for i in range(3):
        (root / "bin" / f"tool{i}").write_bytes(mips64eb_elf())


def _run_init(tmp_path, arch):
    fs = tmp_path / "fs"
    _mips64_rootfs(fs)
    tar_path = tmp_path / "fs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as t:
        t.add(fs, arcname=".")
    ctx = InitContext(tar_path, fs, tmp_path, tmp_path / "static",
                      tmp_path / "static_patches", options={"arch": arch})
    runner = InitPluginRunner([ArchId, BasePatch, KernelVersionFinder, InitFinder],
                              ctx, manager=_fresh_manager(), jobs=1)
    patches = runner.run()
    return patches, runner


def test_no_override_uses_detection(tmp_path):
    patches, _ = _run_init(tmp_path, None)
    assert patches["base"][0]["core"]["arch"] == "mips64eb"


@pytest.mark.parametrize("override,canonical,detected_spelling", [
    ("armel", "armel", "armel"),
    ("arm", "armel", "armel"),
    ("x86_64", "x86_64", "intel64"),
    ("powerpc", "powerpc", "ppc"),
    ("mips64eb_octeon", "mips64eb_octeon", "mips64eb_octeon"),
])
def test_override_replaces_detection(tmp_path, override, canonical, detected_spelling):
    patches, _ = _run_init(tmp_path, override)
    base = patches["base"][0]
    assert base["core"]["arch"] == canonical
    major, minor = arch_registry.spec(canonical).serial
    assert base["static_files"]["/igloo/serial"]["major"] == major
    assert base["static_files"]["/igloo/serial"]["minor"] == minor
    assert yaml.safe_load((tmp_path / "static" / "ArchId.yaml").read_text()) == detected_spelling


def test_unknown_override_fails_the_analysis(tmp_path):
    patches, runner = _run_init(tmp_path, "vax")
    assert "base" not in patches
    assert runner.manifest["ArchId"]["status"] == "failed"
    assert "vax" in runner.manifest["ArchId"]["error"]


def test_initial_config_records_override():
    builder = gen_config.ConfigBuilder.__new__(gen_config.ConfigBuilder)
    builder.arch = "armel"
    assert builder.generate_initial_config({})["core"]["arch"] == "armel"
    builder.arch = None
    assert "arch" not in builder.generate_initial_config({})["core"]


# ---------------------------------------------------------- refresh / CLI

def test_refresh_honors_config_arch(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    fs = tmp_path / "src_fs"
    _mips64_rootfs(fs)
    (proj / "base").mkdir(parents=True)
    with tarfile.open(proj / "base" / "fs.tar.gz", "w:gz") as t:
        t.add(fs, arcname=".")
    (proj / "config.yaml").write_text(yaml.safe_dump({
        "core": {"arch": "armel"},
        "patches": ["static_patches/base.yaml"],
        "init_plugins": {},
    }))
    monkeypatch.setattr(gen_config, "discover_init_plugins",
                        lambda dirs: [ArchId, BasePatch, KernelVersionFinder, InitFinder])
    # refresh_project builds its runner on the process-wide plugin manager;
    # give it a private one so this test can't leak plugins into later tests.
    real_runner = gen_config.InitPluginRunner
    monkeypatch.setattr(
        gen_config, "InitPluginRunner",
        lambda *a, **k: real_runner(*a, manager=_fresh_manager(), **k))
    assert gen_config.refresh_project(str(proj), jobs=1)
    base = yaml.safe_load((proj / "static_patches" / "base.yaml").read_text())
    assert base["core"]["arch"] == "armel"
    # And the project now loads cleanly with no conflict.
    cfg = _load(proj)
    assert cfg["core"]["arch"] == "armel"


def test_init_rejects_unknown_arch(tmp_path):
    from penguin.__main__ import cli
    fw = tmp_path / "fw.tar.gz"
    with tarfile.open(fw, "w:gz"):
        pass
    res = CliRunner().invoke(cli, ["init", str(fw), "--output", str(tmp_path / "p"),
                                   "--arch", "vax"])
    assert res.exit_code != 0
    assert "unknown architecture 'vax'" in res.output
