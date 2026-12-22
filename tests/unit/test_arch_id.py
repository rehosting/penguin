"""
ArchId architecture selection (#922).

The guest arch is chosen by ISA family first (32- and 64-bit counted
together), then 64-bit is preferred within that family (#286). A stray 64-bit
binary of a different ISA must not select the whole guest architecture.

Fixtures are synthetic: header-only ELF files (no sections, no code).
"""

import io
import struct
import tarfile
from pathlib import Path

import pytest
import yaml
from elftools.elf.elffile import ELFFile

from penguin.arch import arch_filter
from penguin.init_plugin import InitContext
from penguin.init_runner import InitPluginRunner
from pyplugins.init.arch_id import ArchId, arch_family, select_arch

EM_386, EM_MIPS, EM_ARM, EM_X86_64, EM_AARCH64 = 3, 8, 40, 62, 183
EF_MIPS_ABI_O32 = 0x00001000
EF_MIPS_ABI2 = 0x20
EF_MIPS_ARCH_32R2 = 0x70000000
EF_MIPS_ARCH_64R2 = 0x80000000


def elf_header(machine, bits=32, big_endian=False, flags=0):
    """A minimal valid ELF header: no program or section headers."""
    end = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([
        2 if bits == 64 else 1,      # EI_CLASS
        2 if big_endian else 1,      # EI_DATA
        1,                           # EI_VERSION
    ]) + b"\x00" * 9
    if bits == 64:
        rest = struct.pack(end + "HHIQQQIHHHHHH",
                           2, machine, 1, 0, 0, 0, flags, 64, 0, 0, 0, 0, 0)
    else:
        rest = struct.pack(end + "HHIIIIIHHHHHH",
                           2, machine, 1, 0, 0, 0, flags, 52, 0, 0, 0, 0, 0)
    return ident + rest


ARM32 = dict(machine=EM_ARM)
AARCH64 = dict(machine=EM_AARCH64, bits=64)
MIPSEB32 = dict(machine=EM_MIPS, big_endian=True, flags=EF_MIPS_ARCH_32R2 | EF_MIPS_ABI_O32)
MIPSEL32 = dict(machine=EM_MIPS, flags=EF_MIPS_ARCH_32R2 | EF_MIPS_ABI_O32)
MIPS64EB = dict(machine=EM_MIPS, bits=64, big_endian=True, flags=EF_MIPS_ARCH_64R2)
MIPSN32EB = dict(machine=EM_MIPS, big_endian=True, flags=EF_MIPS_ARCH_64R2 | EF_MIPS_ABI2)
X86_64 = dict(machine=EM_X86_64, bits=64)


def make_rootfs(root: Path, files: dict, symlinks: dict = None):
    for rel, spec in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(elf_header(**spec) if isinstance(spec, dict) else spec)
    for rel, target in (symlinks or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.symlink_to(target)


def run_arch_id(tmp_path, files, symlinks=None):
    from penguin.plugin_manager import IGLOOPluginManager
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance

    fs = tmp_path / "fs"
    fs.mkdir()
    make_rootfs(fs, files, symlinks)
    tar_path = tmp_path / "fs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as t:
        t.add(fs, arcname=".")
    ctx = InitContext(tar_path, fs, tmp_path, tmp_path / "static", tmp_path / "static_patches")
    runner = InitPluginRunner([ArchId], ctx, manager=IGLOOPluginManager(), jobs=1)
    runner.run()
    static = tmp_path / "static"
    arch_file = static / "ArchId.yaml"
    arch = yaml.safe_load(arch_file.read_text()) if arch_file.exists() else None
    report_file = static / "ArchIdReport.yaml"
    report = yaml.safe_load(report_file.read_text()) if report_file.exists() else None
    return arch, report, runner.manifest["ArchId"]


def many(prefix, n, spec):
    return {f"{prefix}{i}": spec for i in range(n)}


# ---------------------------------------------------------------- select_arch

def test_stray_64bit_of_other_isa_does_not_win():
    sel = select_arch({"armel": 515}, {"mips64eb": 1})
    assert sel.arch == "armel"
    assert sel.ignored == {"mips64eb": 1}
    assert not sel.ambiguous


def test_64bit_preferred_within_family():
    # #286: one mips64 binary among mips32 still selects mips64.
    assert select_arch({"mipseb": 100}, {"mips64eb": 1}).arch == "mips64eb"
    assert select_arch({"mipsel": 100}, {"mips64el": 1}).arch == "mips64el"
    assert select_arch({"armel": 100}, {"aarch64": 1}).arch == "aarch64"
    assert select_arch({"ppc": 100}, {"ppc64": 1}).arch == "ppc64"
    assert select_arch({"mipseb": 100}, {"mips64eb_octeon": 1}).arch == "mips64eb_octeon"


def test_aarch64_modules_alone_do_not_select_aarch64():
    # #617: a 64-bit vendor kernel with an all-32-bit userland.
    sel = select_arch({"armel": 100}, {"aarch64": 30}, module_counts64={"aarch64": 30})
    assert sel.arch == "armel"
    assert sel.family == "arm"
    assert "kernel modules" in sel.warnings[0]
    # Modules outnumbering the userland makes no difference.
    assert select_arch({"armel": 10}, {"aarch64": 90}, module_counts64={"aarch64": 90}).arch == "armel"


def test_any_aarch64_userland_binary_selects_aarch64():
    sel = select_arch({"armel": 100}, {"aarch64": 31}, module_counts64={"aarch64": 30})
    assert sel.arch == "aarch64"
    assert not sel.ambiguous


def test_aarch64_modules_with_no_32bit_userland_select_aarch64():
    assert select_arch({}, {"aarch64": 5}, module_counts64={"aarch64": 5}).arch == "aarch64"


def test_armv8_32bit_userland_keeps_aarch64():
    sel = select_arch({"armel": 100}, {"aarch64": 30},
                      module_counts64={"aarch64": 30}, armv8_32bit=2)
    assert sel.arch == "aarch64"
    assert "ARMv8" in sel.warnings[0]


def test_mips64_modules_still_select_mips64():
    # The exception is ARM-only: the module may be what shows the CPU is Octeon.
    sel = select_arch({"mipseb": 100}, {"mips64eb_octeon": 3},
                      module_counts64={"mips64eb_octeon": 3})
    assert sel.arch == "mips64eb_octeon"


def test_any_octeon_elf_upgrades_generic_mips64():
    # Octeon-tagged ELFs are counted apart from generic mips64 ones; the Octeon
    # CPU model runs both, so one Octeon ELF upgrades the generic pick.
    sel = select_arch({"mipseb": 40}, {"mips64eb": 5, "mips64eb_octeon": 1})
    assert sel.arch == "mips64eb_octeon"
    assert sel.family == "mipseb"
    assert not sel.ambiguous
    assert select_arch({}, {"mips64el": 5, "mips64el_octeon": 1}).arch == "mips64el_octeon"
    # Endianness is preserved: an Octeon ELF of the other endianness is a
    # different family and does not upgrade the pick.
    sel = select_arch({}, {"mips64eb": 5, "mips64el_octeon": 1})
    assert sel.arch == "mips64eb"
    assert sel.ignored == {"mips64el_octeon": 1}
    # No Octeon ELF: generic mips64 stays generic.
    assert select_arch({}, {"mips64eb": 5}).arch == "mips64eb"


def test_endianness_is_part_of_the_family():
    sel = select_arch({"mipsel": 50}, {"mips64eb": 3})
    assert sel.arch == "mipsel"
    assert arch_family("mips64eb") != arch_family("mipsel")


def test_x86_leftovers_still_dropped_even_when_majority():
    sel = select_arch({"mipseb": 10}, {"intel64": 300})
    assert sel.arch == "mipseb"
    assert sel.ignored == {"intel64": 300}


def test_pure_x86_still_detected():
    assert select_arch({"intel": 5}, {"intel64": 20}).arch == "intel64"


def test_single_family_unchanged():
    for arch in ("armel", "mipsel", "mipseb", "ppc"):
        assert select_arch({arch: 7}, {}).arch == arch
    for arch in ("aarch64", "mips64el", "mips64eb", "riscv64", "loongarch64", "ppc64le"):
        assert select_arch({}, {arch: 7}).arch == arch


def test_close_runner_up_is_reported_ambiguous():
    sel = select_arch({"armel": 60, "mipsel": 40}, {})
    assert sel.arch == "armel"
    assert sel.ambiguous
    assert "mipsel" in sel.warnings[0]


def test_tie_broken_by_shell_and_reported():
    sel = select_arch({"armel": 10, "mipsel": 10}, {}, shell_arch="mipsel")
    assert sel.arch == "mipsel"
    assert sel.ambiguous
    # Without a shell hint the tie is broken deterministically.
    assert select_arch({"armel": 10, "mipsel": 10}, {}).arch == "armel"


def test_shell_disagreeing_with_majority_is_reported():
    sel = select_arch({"armel": 100, "mipsel": 2}, {}, shell_arch="mipsel")
    assert sel.arch == "armel"
    assert sel.ambiguous
    assert any("/bin/sh" in w for w in sel.warnings)


def test_unknown_majority_still_fails():
    with pytest.raises(ValueError):
        select_arch({"armel": 2}, {}, unknown=10)


def test_unknown_compared_against_whole_family():
    # 10 mips32 + 1 mips64 vs 5 unknown: the family has 11, so this resolves.
    assert select_arch({"mipseb": 10}, {"mips64eb": 1}, unknown=5).arch == "mips64eb"


def test_nothing_identified_fails():
    with pytest.raises(ValueError):
        select_arch({}, {})


# ------------------------------------------------------ ArchId on a rootfs

def test_rootfs_with_stray_mips64_binary(tmp_path):
    files = many("bin/tool", 20, ARM32)
    files.update(many("lib/libx.so.", 10, ARM32))
    files["usr/sbin/sibling_util"] = MIPSN32EB  # n32 counts as 64-bit
    files["etc/not_elf"] = b"#!/bin/sh\n"
    arch, report, entry = run_arch_id(tmp_path, files)
    assert entry["status"] == "ok"
    assert arch == "armel"
    assert report["family"] == "arm"
    assert report["ignored"] == {"mips64eb": 1}
    assert report["ambiguous"] is False


def test_rootfs_mips32_with_one_mips64_still_mips64(tmp_path):
    files = many("bin/tool", 20, MIPSEB32)
    files["usr/bin/helper64"] = MIPS64EB
    arch, report, _ = run_arch_id(tmp_path, files)
    assert arch == "mips64eb"
    assert report["ignored"] == {}


def test_rootfs_x86_leftovers_ignored(tmp_path):
    files = many("bin/tool", 3, MIPSEL32)
    files.update(many("usr/bin/hostbuild", 9, X86_64))
    arch, report, _ = run_arch_id(tmp_path, files)
    assert arch == "mipsel"
    assert report["ignored"] == {"intel64": 9}


def test_rootfs_tie_uses_bin_sh(tmp_path):
    files = many("bin/a", 4, ARM32)
    files.update(many("usr/bin/m", 3, MIPSEL32))
    files["bin/busybox"] = MIPSEL32
    arch, report, _ = run_arch_id(tmp_path, files, symlinks={"bin/sh": "busybox"})
    assert arch == "mipsel"
    assert report["ambiguous"] is True


def test_rootfs_absolute_shell_symlink_is_rerooted(tmp_path):
    files = many("bin/a", 5, AARCH64)
    files["bin/busybox"] = ARM32
    arch, report, _ = run_arch_id(tmp_path, files, symlinks={"bin/sh": "/bin/busybox"})
    # Same family: aarch64 wins and nothing is ambiguous.
    assert arch == "aarch64"
    assert report["ambiguous"] is False


def arm_elf(cpu_arch, more_attrs=()):
    """A 32-bit ARM ELF whose .ARM.attributes section says Tag_CPU_arch."""
    attrs = bytes([6, cpu_arch, *more_attrs])                     # Tag_CPU_arch
    file_attrs = b"\x01" + struct.pack("<I", 5 + len(attrs)) + attrs   # Tag_File
    vendor = b"aeabi\0" + file_attrs
    section = b"A" + struct.pack("<I", 4 + len(vendor)) + vendor
    names = b"\0.ARM.attributes\0.shstrtab\0"
    sections_at = 52 + len(section) + len(names)
    header = bytearray(elf_header(EM_ARM))
    struct.pack_into("<I", header, 32, sections_at)               # e_shoff
    struct.pack_into("<HHH", header, 46, 40, 3, 2)                # shentsize, shnum, shstrndx

    def shdr(name, kind, offset, size):
        return struct.pack("<10I", name, kind, 0, 0, offset, size, 0, 0, 1, 0)

    return (bytes(header) + section + names + shdr(0, 0, 0, 0)
            + shdr(1, 0x70000003, 52, len(section))
            + shdr(names.index(b".shstrtab"), 3, 52 + len(section), len(names)))


@pytest.mark.parametrize("cpu_arch, expected", [(10, "armel"), (14, "aarch64")])
def test_plugin_32bit_arm_userland_with_aarch64_modules(tmp_path, cpu_arch, expected):
    files = {"bin/busybox": arm_elf(cpu_arch), **many("sbin/tool", 3, ARM32)}
    files.update({f"lib/modules/5.4.1/m{i}.ko": AARCH64 for i in range(9)})
    arch, report, _ = run_arch_id(tmp_path, files)
    assert arch == expected
    assert report["counts_64bit"] == {"aarch64": 9}
    assert report["ambiguous"]


def test_plugin_one_aarch64_library_still_selects_aarch64(tmp_path):
    files = {**many("bin/tool", 5, ARM32), "lib/modules/5.4.1/m.ko": AARCH64,
             "lib64/libc.so.6": AARCH64}
    arch, _, _ = run_arch_id(tmp_path, files)
    assert arch == "aarch64"


# ---------------------------------------------- when armel and aarch64 both fit

MODULES = many("lib/modules/5.4.1/m", 3, AARCH64)
MODULES = {f"{k}.ko": v for k, v in MODULES.items()}


@pytest.mark.parametrize("armv8, shell, user64, expected", [
    (0, "armel", 0, ("armel", "aarch64")),
    (2, "armel", 0, ("aarch64", "armel")),
    (0, "armel", 1, ("aarch64", "armel")),     # a stray 64-bit program
    (0, "aarch64", 1, ("aarch64", None)),
    (0, "armel", 100, ("aarch64", None)),      # mostly 64-bit
])
def test_alternative(armv8, shell, user64, expected):
    sel = select_arch({"armel": 50}, {"aarch64": 3 + user64}, shell_arch=shell,
                      module_counts64={"aarch64": 3}, armv8_32bit=armv8)
    assert (sel.arch, sel.alternative) == expected
    assert sel.ambiguous == bool(sel.alternative) == bool(sel.reason)


def test_no_alternative_for_plain_firmware():
    for counts in (({"armel": 50}, {}), ({}, {"aarch64": 50}), ({"mipseb": 50}, {"mips64eb": 3})):
        sel = select_arch(*counts, shell_arch="armel" if "armel" in counts[0] else None)
        assert sel.alternative is None
        assert "alternative" not in sel.report()


@pytest.mark.parametrize("path", ["init", "opt/vendor/bin/daemon", "usr/libexec/helper"])
def test_plugin_aarch64_program_outside_the_usual_directories(tmp_path, path):
    # An armel guest could not run it.
    files = {**many("bin/tool", 5, ARM32), **MODULES, path: AARCH64}
    arch, report, _ = run_arch_id(tmp_path, files, symlinks={"bin/sh": "tool0"})
    assert arch == "aarch64"
    assert f"(1: /{path})" in report["reason"]


def test_plugin_armv8_32bit_program_outside_the_usual_directories(tmp_path):
    files = {**many("bin/tool", 5, ARM32), **MODULES, "opt/daemon": arm_elf(14)}
    arch, report, _ = run_arch_id(tmp_path, files)
    assert (arch, report["alternative"]) == ("aarch64", "armel")


def test_plugin_vendor_kernel_files_are_not_programs(tmp_path):
    files = {**many("bin/tool", 5, ARM32), **MODULES,
             "lib/modules/5.4.1/vdso/vdso.so": AARCH64,
             "lib/firmware/dsp.elf": AARCH64, "boot/vmlinux-5.4.1": AARCH64}
    arch, report, _ = run_arch_id(tmp_path, files)
    assert (arch, report["alternative"]) == ("armel", "aarch64")


def test_arm_attributes_after_an_unknown_tag_are_optional():
    # pyelftools raises on a tag it doesn't know; what came before still counts.
    info = arch_filter(ELFFile(io.BytesIO(arm_elf(10, [28, 1, 99, 3]))))   # Tag_ABI_VFP_args
    assert (info.arch, info.abi, info.arm_cpu_arch) == ("armel", "hard_float", 10)
