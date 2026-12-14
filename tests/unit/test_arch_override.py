"""
Choosing the guest arch instead of detecting it (#923).

``static_patches/base.yaml`` is generated at init with the detected arch (and
the kernel, serial device and utilities chosen for it), and patches are
applied on top of config.yaml. ``penguin init --arch`` and ``penguin refresh``
(which honors core.arch in config.yaml) make the generated patches match the
user's choice.

Rootfs fixtures are synthetic header-only ELF files.
"""

import struct
import tarfile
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


def _load(proj):
    return pc.load_config(str(proj), str(proj / "config.yaml"), validate=False,
                          resolved_kernel="/igloo_static/kernels/6.13/vmlinux")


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
    report = yaml.safe_load((tmp_path / "static" / "ArchIdReport.yaml").read_text())
    assert report == {"arch": canonical, "override": True}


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
    # config.yaml sets core.arch, so refresh leaves it out of base.yaml.
    base = yaml.safe_load((proj / "static_patches" / "base.yaml").read_text())
    assert "arch" not in base.get("core", {})
    assert yaml.safe_load((proj / "static" / "ArchId.yaml").read_text()) == "armel"
    # And the project now loads with the chosen arch.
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
