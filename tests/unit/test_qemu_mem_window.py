"""Where the qemu_mem plugin puts its mmap aperture. QEMU gives it the lowest
priority in the guest's memory map, so RAM or a device at the same address hides
it, and a guest that maps a modelled file gets that memory instead."""
from pathlib import Path

import pytest

from penguin.testing import harness, load_module

QEMU_MEM = Path(__file__).resolve().parents[2] / "pyplugins" / "hyperfile" / "qemu_mem.py"
MIB, GIB = 1 << 20, 1 << 30
SIZE = 16 * MIB
# From `info mtree -f`: devices and PCI windows whose place doesn't depend on
# core.mem. (first, last) of each, above the first 16 MiB.
FIXED = {
    # The firmware puts PCI BARs just below 0xfec00000; leave them 128 MiB.
    "x86_64": [(0xf6c00000, 0xffffffff)],
    "riscv64": [(0x2000000, 0x100fffff), (0x20000000, 0x7fffffff), (0x400000000, 0x7ffffffff)],
    "loongarch64": [(0x10000000, 0x100fffff), (0x16000000, 0x1fffffff), (0x20000000, 0x27ffffff),
                    (0x2ff00000, 0x2fffffff), (0x40000000, 0x7fffffff)],
    "armel": [(0x8000000, 0xa003fff), (0xc000000, 0xdffffff), (0x10000000, 0x3fffffff)],
    "aarch64": [(0x8000000, 0xa003fff), (0xc000000, 0xdffffff), (0x10000000, 0x3fffffff),
                (0x4010000000, 0x401fffffff), (0x8000000000, 0xffffffffff)],
    "powerpc64": [(0x200000000000, 0x7ffffffffffff)],
}
FIXED["powerpc64le"] = FIXED["powerpc64"]
for _arch in ("mipsel", "mipseb", "mips64el", "mips64eb"):
    FIXED[_arch] = [(0x10000000, 0x1bffffff), (0x1e000000, 0x1fffffff)]
# RAM (first, last) QEMU showed for a small, the default and a large core.mem.
RAM = [
    ("x86_64", 256 * MIB, [(0, 0xfffffff)]),
    ("x86_64", 2 * GIB, [(0, 0x7fffffff)]),
    ("x86_64", 3300 * MIB, [(0, 0xce3fffff)]),
    ("x86_64", 6 * GIB, [(0, 0xbfffffff), (0x100000000, 0x1bfffffff)]),
    ("riscv64", 256 * MIB, [(0x80000000, 0x8fffffff)]),
    ("riscv64", 2 * GIB, [(0x80000000, 0xffffffff)]),
    ("riscv64", 8 * GIB, [(0x80000000, 0x27fffffff)]),
    ("loongarch64", 256 * MIB, [(0, 0xfffffff)]),
    ("loongarch64", 2 * GIB, [(0, 0xfffffff), (0x80000000, 0xefffffff)]),
    ("loongarch64", 8 * GIB, [(0, 0xfffffff), (0x80000000, 0x26fffffff)]),
    ("armel", 256 * MIB, [(0x40000000, 0x4fffffff)]),
    ("armel", 2 * GIB, [(0x40000000, 0xbfffffff)]),
    ("armel", 3 * GIB, [(0x40000000, 0xffffffff)]),
    ("aarch64", 2 * GIB, [(0x40000000, 0xbfffffff)]),
    ("aarch64", 8 * GIB, [(0x40000000, 0x23fffffff)]),
    ("powerpc64", 2 * GIB, [(0, 0x7fffffff)]),
    ("powerpc64", 8 * GIB, [(0, 0x1ffffffff)]),
    ("powerpc64le", 8 * GIB, [(0, 0x1ffffffff)]),
] + [
    (arch, mem, ram) for arch in ("mipsel", "mipseb", "mips64el", "mips64eb") for mem, ram in (
        (256 * MIB, [(0, 0xfffffff), (0x80000000, 0x8fffffff)]),
        (2 * GIB, [(0, 0xfffffff), (0x20000000, 0x7fffffff), (0x80000000, 0xffffffff)]))
]

# A cut-down `info mtree -f`, with QEMU's line endings.
MTREE = "\r\n".join([
    'FlatView #0', ' AS "I/O", root: io', ' Root memory region: io',
    '  0000000090000000-0000000090ffffff (prio 0, i/o): not guest memory', '',
    'FlatView #1', ' AS "memory", root: system', ' AS "cpu-memory-0", root: system', ' Root memory region: system',
    '  0000000000000000-000000007fffffff (prio 0, ram): pc.ram KVM',
    '  0000000090000000-0000000090ffffff (prio -1000, i/o): penguin-mmap-aperture',
    '  00000000fe000000-00000000fe000fff (prio 0, i/o): virtio-pci-common-virtio-9p',
    '  00000000fe001000-00000000feffffff (prio -1000, i/o): penguin-mmap-aperture @0000000000001000', ''])


@pytest.fixture(scope="module")
def qm():
    return load_module(str(QEMU_MEM))[0]


def _plugin(qm, args=None, core=None, mtree=MTREE):
    mod, manager = load_module(str(QEMU_MEM))
    manager.args["conf"] = {"core": core or {"arch": "intel64", "mem": "2G"}}
    plugin = harness._construct(mod.QemuMem, manager, manager.panda, dict(args or {}))
    plugin._installed = True
    plugin._memory_map = lambda: mtree
    plugin.log = []

    class Log:
        def __getattr__(self, level):
            return lambda msg, *a: plugin.log.append((level, msg % a))
    plugin.logger = Log()
    return plugin


@pytest.mark.parametrize("arch,mem,ram", RAM, ids=lambda v: v if isinstance(v, str) else hex(v) if isinstance(v, int) else "")
def test_default_window_is_clear_of_ram_and_devices(qm, arch, mem, ram):
    for size in (SIZE, 32 * MIB) if arch != "armel" or mem < 3 * GIB else (SIZE,):
        base = qm.default_mmap_base(arch, mem, size)
        assert base % (64 * 1024) == 0
        for first, last in ram + FIXED[arch]:
            assert last < base or base + size <= first, f"0x{base:x} hits 0x{first:x}-0x{last:x}"


@pytest.mark.parametrize("arch,mem,ram", RAM, ids=lambda v: v if isinstance(v, str) else hex(v) if isinstance(v, int) else "")
def test_ram_ranges_match_qemu(qm, arch, mem, ram):
    assert [(start, end - 1) for start, end in qm.ram_ranges(arch, mem)] == ram


def test_every_arch_with_a_machine_has_a_default(qm):
    from penguin.arch_registry import _SPECS
    for spec in _SPECS:
        if spec.qemu_machine:
            assert qm.default_mmap_base(spec.base, 2 * GIB, SIZE)


def test_no_room_says_what_to_do(qm):
    with pytest.raises(ValueError, match="mmap_size.*mmap_base"):
        qm.default_mmap_base("mipsel", 2 * GIB, 64 * MIB)


@pytest.mark.parametrize("text,size", [
    ("2G", 2 * GIB), ("512M", 512 * MIB), ("512", 512 * MIB), ("1.5g", 3 * GIB // 2), ("16K", 16384)])
def test_mem_is_read_like_qemu_reads_it(qm, text, size):
    assert qm._mem_bytes(text) == size


def test_plugin_default_follows_arch_and_mem(qm):
    assert _plugin(qm).base == 0x90000000
    assert _plugin(qm, core={"arch": "intel64", "mem": "4G"}).base == 0xd0000000
    assert _plugin(qm, core={"arch": "mips64eb_octeon", "mem": "2G"}).base == 0x1c000000


@pytest.mark.parametrize("value", [0xfe000000, "0xfe000000"])
def test_explicit_base_wins(qm, value):
    assert _plugin(qm, {"mmap_base": value}).base == 0xfe000000


def test_overlaps(qm):
    assert qm.aperture_overlaps(MTREE, 0x90000000, SIZE) == []
    assert qm.aperture_overlaps(MTREE, 0xfe000000, SIZE) == [
        (0xfe000000, 0xfe000fff, "virtio-pci-common-virtio-9p")]
    # RAM all over it, and no trace of the aperture
    assert qm.aperture_overlaps(MTREE, 0x40000000, SIZE) == [(0x40000000, 0x40ffffff, "pc.ram")]
    assert qm.aperture_overlaps(MTREE, 0xa0000000, SIZE) == [(0xa0000000, 0xa0ffffff, "nothing")]
    not_ready = "Command 'info mtree' not available until machine initialization has completed.\r\n"
    assert qm.aperture_overlaps(not_ready, 0x90000000, SIZE) is None


class _File:
    PATH = "/dev/x"
    SIZE = 4096
    _data = b"model"


def test_file_in_a_clear_window_is_mapped(qm):
    plugin = _plugin(qm)
    assert plugin.allocate_file(_File()) == 0x90000000
    assert [level for level, _ in plugin.log if level in ("error", "warning")] == []


def test_hidden_file_is_not_mapped_and_is_reported(qm):
    plugin = _plugin(qm, {"mmap_base": 0xfe000000})
    assert plugin.allocate_file(_File()) == 0
    assert plugin.allocate_file(_File()) == 0xfe001000  # clear of the device
    errors = [text for level, text in plugin.log if level == "error"]
    assert "virtio-pci-common-virtio-9p" in errors[0] and "mmap_base" in errors[0]
    assert "/dev/x" in errors[1] and len(errors) == 2


@pytest.mark.parametrize("mtree", [None, "something else"])
def test_unreadable_memory_map_warns_and_carries_on(qm, mtree):
    plugin = _plugin(qm, mtree=mtree)
    assert plugin.allocate_file(_File()) == 0x90000000
    assert "nothing checked" in [text for level, text in plugin.log if level == "warning"][0]


# loongarch64 can have 64 KiB pages too; Penguin's kernel uses 16 KiB.
@pytest.mark.parametrize("arch,page", [
    ("powerpc64", 0x10000), ("powerpc64el", 0x10000), ("loongarch64", 0x10000), ("aarch64", 0x1000), ("mipsel", 0x1000)])
def test_files_do_not_share_a_guest_page(qm, arch, page):
    plugin = _plugin(qm, core={"arch": arch, "mem": "2G"}, mtree=None)
    first, second = plugin.allocate_file(_File()), plugin.allocate_file(_File())
    assert first % page == 0 and second - first == page
    assert _plugin(qm, {"mmap_alignment": "128K"}, {"arch": arch}).alignment == 0x20000


def test_no_test_project_overrides_the_default():
    arches = QEMU_MEM.parents[2] / "tests/integration/test_target/patches/arches"
    for option in ("mmap_base", "mmap_alignment"):
        assert [p.name for p in arches.glob("*.yaml") if option in p.read_text()] == []
