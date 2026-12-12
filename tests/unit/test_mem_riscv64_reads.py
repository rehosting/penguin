"""riscv64: direct host reads for kernel addresses only.

On riscv64 a host read of a *user* address always fails: S-mode can touch U
pages only while ``sstatus.SUM`` is set, the kernel sets it only inside
uaccess, and QEMU's debug translation honours it. So ``try_panda`` stays off
there (no wasted attempt before every user read), but kernel addresses, which
read fine and match the guest's own read, take the direct path again
(``direct_kernel_reads``). Writes are unchanged.

Same harness pattern as test_mem_required_reads.py: ``__init__`` is skipped
and the attributes the readers touch are set directly (except in the two
``__init__`` tests, which run it against a minimal panda stand-in).
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")

KERNEL = 0xFFFFFFD800001000
USER = 0x0000003FFF001000


def _load(tmp_path, isf, try_panda=False, direct_kernel_reads=True, fail=()):
    lp = load_pyplugin(MEM, outdir=tmp_path, real_isf=isf, call_init=False)
    m = lp.plugin
    m.endian_format = "<"
    m.endian_str = "little"
    m.try_panda = try_panda
    m.direct_kernel_reads = direct_kernel_reads
    m._get_cpu = lambda: None
    m._rsize = 4072
    m.ptr_size = 8
    m.ptr_typ = "uint64_t"
    m.addr_mask = 0xFFFFFFFFFFFFFFFF
    m.kernel_floor = 1 << 63
    m.read_ptr = m.read_long
    m.direct_reads = []

    def read_panda(cpu, addr, size):
        m.direct_reads.append((addr, size))
        if addr in fail:
            raise ValueError("unmapped")
        return bytes([0x41]) * (size - 1) + b"\x00"
    m.read_bytes_panda = read_panda
    m.direct_writes = []
    m.write_bytes_panda = lambda cpu, addr, data: m.direct_writes.append((addr, bytes(data)))
    return m, type(m).read_bytes.__globals__["hop"]


def _drive(gen, responses=()):
    """Run a portal generator; return (yielded commands, return value)."""
    cmds, it = [], iter(responses)
    try:
        cmds.append(gen.send(None))
        while True:
            cmds.append(gen.send(next(it, None)))
    except StopIteration as e:
        return cmds, e.value


def test_kernel_read_is_direct(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    cmds, data = _drive(m.read_bytes(KERNEL, 16))
    assert cmds == []
    assert m.direct_reads == [(KERNEL, 16)]
    assert len(data) == 16


def test_user_read_skips_the_direct_attempt(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    cmds, data = _drive(m.read_bytes(USER, 16), [b"u" * 16])
    assert m.direct_reads == []
    assert [(c.op, c.addr, c.size) for c in cmds] == [(hop.HYPER_OP_READ, USER, 16)]
    assert data == b"u" * 16


def test_multi_chunk_kernel_read_is_direct(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    cmds, data = _drive(m.read_bytes(KERNEL, 10000))
    assert cmds == []
    assert m.direct_reads == [(KERNEL, 4072), (KERNEL + 4072, 4072), (KERNEL + 8144, 1856)]
    assert len(data) == 10000


def test_multi_chunk_user_read_goes_through_the_guest(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    cmds, data = _drive(m.read_bytes(USER, 5000), [b"a" * 4072, b"b" * 928])
    assert m.direct_reads == []
    assert [c.op for c in cmds] == [hop.HYPER_OP_READ] * 2
    assert data == b"a" * 4072 + b"b" * 928


def test_failed_kernel_read_falls_back_to_the_guest(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf, fail=(KERNEL,))
    cmds, data = _drive(m.read_bytes(KERNEL, 8), [b"k" * 8])
    assert m.direct_reads == [(KERNEL, 8)]
    assert [(c.op, c.addr) for c in cmds] == [(hop.HYPER_OP_READ, KERNEL)]
    assert data == b"k" * 8


def test_kernel_string_is_read_directly(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    cmds, s = _drive(m.read_str(KERNEL))
    assert cmds == []
    assert m.direct_reads and m.direct_reads[0][0] == KERNEL
    assert s and set(s) == {"A"}


def test_user_string_goes_through_the_guest(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    cmds, s = _drive(m.read_str(USER), [b"hello\x00"])
    assert m.direct_reads == []
    assert [c.op for c in cmds] == [hop.HYPER_OP_READ_STR]
    assert s == "hello"


def test_try_panda_still_reads_user_memory_directly(tmp_path, igloo_ko_isf):
    """Other arches: unchanged, user addresses are tried directly too."""
    m, _ = _load(tmp_path, igloo_ko_isf, try_panda=True)
    cmds, _data = _drive(m.read_bytes(USER, 16))
    assert cmds == []
    assert m.direct_reads == [(USER, 16)]


def test_both_off_reads_nothing_directly(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf, direct_kernel_reads=False)
    cmds, _data = _drive(m.read_bytes(KERNEL, 8), [b"k" * 8])
    assert m.direct_reads == []
    assert [c.op for c in cmds] == [hop.HYPER_OP_READ]


def test_kernel_writes_are_unchanged(tmp_path, igloo_ko_isf):
    """Only reads changed: with try_panda off, a kernel write still goes
    through the guest."""
    m, hop = _load(tmp_path, igloo_ko_isf)
    cmds, n = _drive(m.write_bytes(KERNEL, b"ab"))
    assert m.direct_writes == []
    assert [(c.op, c.addr) for c in cmds] == [(hop.HYPER_OP_WRITE, KERNEL)]


def _init(tmp_path, isf, arch, bits=64):
    lp = load_pyplugin(MEM, outdir=tmp_path, real_isf=isf, call_init=False)
    m = lp.plugin
    m.panda = SimpleNamespace(
        arch=arch, arch_name=arch, bits=bits, endianness="little",
        ffi=None, libpanda=SimpleNamespace(
            panda_virtual_memory_read_external=None,
            panda_virtual_memory_write_external=None),
        get_cpu=lambda: None)
    type(m).__init__(m)
    return m


@pytest.mark.parametrize("arch,try_panda", [
    ("riscv64", False), ("x86_64", True), ("aarch64", True), ("mips64", True)])
def test_init_flags(tmp_path, igloo_ko_isf, arch, try_panda):
    m = _init(tmp_path, igloo_ko_isf, arch)
    assert m.try_panda is try_panda
    assert m.direct_kernel_reads is True
    assert m._read_direct(KERNEL) is True
    assert m._read_direct(USER) is try_panda
