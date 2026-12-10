"""
Octeon end to end through init: synthetic MIPS64 ELFs carrying the Octeon
EF_MIPS_MACH tag -> ArchId -> BasePatch -> generated config, and the runtime
lookups that take core.arch (CPU model, kernel, qemu library, ISF, ABI info).

BasePatch used to raise TypeError on a mips64{eb,el}_octeon detection because
arch_end() returned no endianness for those names.
"""

import struct
import tempfile
from pathlib import Path

import pytest

from penguin import arch_registry
from penguin.arch import (
    EF_MIPS_MACH_OCTEON,
    EF_MIPS_MACH_OCTEON2,
    EF_MIPS_MACH_OCTEON3,
    arch_end,
)
from penguin.init_plugin import InitContext, InitPlugin, cached_analysis
from penguin.init_runner import InitPluginRunner
from penguin.plugin_manager import _import_plugin_classes

REPO = Path(__file__).resolve().parents[2]
EF_MIPS_ARCH_64R2 = 0x80000000
EM_MIPS = 8


def mips_elf(bits: int, big: bool, mach: int = 0) -> bytes:
    """A header-only MIPS ELF (no sections/segments) with the given e_flags MACH."""
    end = ">" if big else "<"
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 2 if big else 1, 1]) + b"\0" * 9
    flags = EF_MIPS_ARCH_64R2 | mach
    if bits == 64:
        rest = struct.pack(end + "HHIQQQIHHHHHH", 2, EM_MIPS, 1, 0, 0, 0, flags, 64, 0, 0, 64, 0, 0)
    else:
        rest = struct.pack(end + "HHIIIIIHHHHHH", 2, EM_MIPS, 1, 0, 0, 0, flags, 52, 0, 0, 40, 0, 0)
    return ident + rest


class KernelVersionFinder(InitPlugin):
    @cached_analysis
    def versions(self):
        return {"selected_kernel": "6.13"}


class InitFinder(InitPlugin):
    @cached_analysis
    def inits(self):
        return ["/sbin/init"]


def _plugin(name, path):
    return dict(_import_plugin_classes(str(REPO / path)))[name]


def run_init(files):
    """Run the real ArchId + BasePatch over a rootfs holding ``files``."""
    from penguin.plugin_manager import IGLOOPluginManager
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance

    base_patch = _plugin("BasePatch", "pyplugins/init/base_patch.py")
    classes = [_plugin("ArchId", "pyplugins/init/arch_id.py"), base_patch, KernelVersionFinder, InitFinder]
    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        tmp = Path(tmp)
        # BasePatch lists the container's guest scripts; give it an empty dir.
        (tmp / "static" / "guest-utils" / "scripts").mkdir(parents=True)
        mp.setitem(base_patch.patch.__globals__, "STATIC_DIR", str(tmp / "static"))
        fs = tmp / "fs"
        for rel, data in files.items():
            (fs / rel).parent.mkdir(parents=True, exist_ok=True)
            (fs / rel).write_bytes(data)
        ctx = InitContext(tmp / "fs.tar.gz", fs, tmp, tmp / "out", tmp / "static_patches")
        runner = InitPluginRunner(classes, ctx, manager=IGLOOPluginManager(), jobs=1)
        patches = runner.run()
        assert runner.manifest["BasePatch"]["status"] == "ok", runner.manifest["BasePatch"]
        return runner.manager.ArchId.arch, patches["base"][0]


@pytest.mark.parametrize("mach", [EF_MIPS_MACH_OCTEON, EF_MIPS_MACH_OCTEON2, EF_MIPS_MACH_OCTEON3])
@pytest.mark.parametrize("big,arch", [(True, "mips64eb_octeon"), (False, "mips64el_octeon")])
def test_octeon_rootfs_generates_octeon_config(mach, big, arch):
    detected, base = run_init({
        "bin/busybox": mips_elf(64, big, mach),
        "sbin/init": mips_elf(64, big, mach),
    })
    assert detected == arch
    assert base["core"]["arch"] == arch
    assert base["core"]["kernel"] == "6.13"
    # MIPS serial device, base mips64 guest utilities
    assert base["static_files"]["/igloo/serial"]["major"] == 4


@pytest.mark.parametrize("big,arch", [(True, "mips64eb_octeon"), (False, "mips64el_octeon")])
def test_split_vote_still_picks_octeon(big, arch):
    # Generic mips64 ELFs outnumber the Octeon-tagged one; the Octeon CPU model
    # runs both, the generic one does not.
    files = {f"bin/tool{i}": mips_elf(64, big) for i in range(5)}
    files["bin/busybox"] = mips_elf(64, big, EF_MIPS_MACH_OCTEON2)
    detected, base = run_init(files)
    assert detected == arch
    assert base["core"]["arch"] == arch


def test_generic_mips64_rootfs_unchanged():
    detected, base = run_init({"bin/busybox": mips_elf(64, True), "sbin/init": mips_elf(64, True)})
    assert detected == "mips64eb"
    assert base["core"]["arch"] == "mips64eb"


def test_octeon_tag_on_32bit_rootfs_stays_generic():
    detected, base = run_init({"bin/busybox": mips_elf(32, True, EF_MIPS_MACH_OCTEON)})
    assert base["core"]["arch"] == "mipseb"


@pytest.mark.parametrize("name,expected", [
    ("mips64eb_octeon", ("mips64", "eb")),
    ("mips64el_octeon", ("mips64", "el")),
    ("octeon", ("mips64", "eb")),
    ("octeonel", ("mips64", "el")),
    ("mips64eb", ("mips64", "eb")),
    ("intel64", ("intel64", "el")),
    ("ppc64le", ("powerpc64", "el")),
])
def test_arch_end(name, expected):
    assert arch_end(name) == expected


@pytest.mark.parametrize("arch,base", [("mips64eb_octeon", "mips64eb"), ("mips64el_octeon", "mips64el")])
def test_runtime_lookups_use_base_arch(arch, base):
    from penguin.q_config import load_q_config
    from penguin.abi_info import arch_abi_info
    from penguin import penguin_prep

    q = load_q_config({"core": {"arch": arch}})
    assert q["cpu"] == "Octeon68XX"                       # #849
    assert q["kernel_whole"] == f"vmlinux.{base}"         # stock mips64 kernel
    assert q["arch"] == arch_registry.qemu_arch(base)
    assert arch_registry.base_arch(arch) == base          # qemu lib, ISF, unwind
    assert arch_abi_info(arch) == arch_abi_info(base)
    assert penguin_prep.ARCH_ABI_INFO[arch_registry.spec(arch).abi_key] is penguin_prep.ARCH_ABI_INFO[base]


def test_non_variant_base_is_itself():
    for name in arch_registry.canonical_names():
        if not name.endswith("_octeon"):
            assert arch_registry.base_arch(name) == name


def test_resolve_arch_asset_falls_back_to_base(tmp_path):
    from penguin.utils import resolve_arch_asset
    (tmp_path / "mips64eb").mkdir()
    assert resolve_arch_asset("mips64eb_octeon", str(tmp_path)) == "mips64eb"
    (tmp_path / "mips64eb_octeon").mkdir()
    assert resolve_arch_asset("mips64eb_octeon", str(tmp_path)) == "mips64eb_octeon"


@pytest.mark.parametrize("arch,order", [("mips64eb_octeon", "big"), ("mips64el_octeon", "little")])
def test_qemu_mem_byteorder(arch, order):
    from types import SimpleNamespace
    # Only the module-level helper is needed; avoid importing the plugin body.
    src = (REPO / "pyplugins/hyperfile/qemu_mem.py").read_text()
    start = src.index("def _guest_byteorder")
    end = src.index("\nclass ", start)
    ns = {}
    exec(src[start:end], ns)
    plugin = SimpleNamespace(plugins=SimpleNamespace(args={"conf": {"core": {"arch": arch}}}))
    assert ns["_guest_byteorder"](plugin) == order
