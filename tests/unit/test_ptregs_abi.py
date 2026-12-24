"""
pt_regs wrappers: which calling convention a set of registers gets.

On a 64-bit kernel a 32-bit program's registers arrive in the 64-bit pt_regs,
and get_pt_regs_wrapper() has to pick the 32-bit convention from the registers
themselves (from thread_info on MIPS).
"""
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pyplugins"))
from wrappers import ptregs_wrap  # noqa: E402

SP = 0x7fff0000
WIDE = {"kind": "function", "parameters": [
    {"name": "int", "type": {"kind": "base", "name": "int"}},
    {"name": "off", "type": {"kind": "base", "name": "loff_t"}},
    {"name": "n", "type": {"kind": "base", "name": "int"}}]}


class Mem:
    """Guest memory: word `size` bytes at SP + offset, and MIPS thread flags."""

    def __init__(self, endian, stack=b"", tif=0):
        self.endian, self.stack, self.tif = endian, stack, tif

    def read_bytes_panda(self, cpu, addr, size):
        if addr >= 1 << 63:  # thread_info.flags at the bottom of the kernel stack
            assert addr == 0x9800000001230000 + 8
            return self.tif.to_bytes(size, self.endian)
        return self.stack[addr - SP:addr - SP + size]


@pytest.fixture
def wrap(monkeypatch):
    def make(arch, regs, endian="little", stack=b"", tif=0, bits=64, **context):
        ffi = SimpleNamespace(get_type=lambda name: SimpleNamespace(
            fields={"flags": SimpleNamespace(offset=8)}) if name == "thread_info" else None)
        monkeypatch.setattr(ptregs_wrap, "plugins", SimpleNamespace(
            mem=Mem(endian, stack, tif), kffi=SimpleNamespace(ffi=ffi)))
        panda = SimpleNamespace(bits=bits, endianness=endian, get_cpu=lambda: object(), arch_name=arch)
        return ptregs_wrap.get_pt_regs_wrapper(panda, regs, extra_context=context)
    return make


def words(endian, *values):
    return struct.pack((">" if endian == "big" else "<") + f"{len(values)}I", *values)


def arm_regs(pstate=0x10):
    regs = list(range(11, 11 + 31))
    regs[13], regs[14] = SP, 0x8123
    return SimpleNamespace(regs=regs, sp=0xdead, pc=0x8000, pstate=pstate, orig_x0=11, syscallno=4)


def mips_regs(status=0x10, addr=0x9800000001233e90):
    regs = [0] * 32
    regs[4:12] = [11, 12, 13, 14, 0x71, 0x72, 0x73, 0x74]
    regs[29], regs[31] = SP, 0x400100
    return SimpleNamespace(regs=regs, cp0_epc=0x400000, cp0_status=status, _base_address=addr)


def ppc_regs(msr=1 << 14):
    gpr = [0] * 32
    gpr[1] = SP
    gpr[3:11] = [11, 12, 13, 14, 15, 16, 17, 18]
    return SimpleNamespace(gpr=gpr, nip=0x10000000, msr=msr, link=0x10000200, orig_gpr3=11)


def x86_regs(cs=0x23):
    return SimpleNamespace(cs=cs, ss=0x2b, sp=SP, ip=0x8048000, ax=4, bx=1, cx=2, dx=3, si=5, di=6,
                           bp=7, orig_ax=4, flags=0x246, r8=8, r9=9, r10=10)


def test_arm_program_on_arm64(wrap):
    r = wrap("aarch64", arm_regs(), stack=words("little", 15, 16))
    assert r.get_args(6) == [11, 12, 13, 14, 15, 16]
    assert r.get_syscall_arg(0) == 11 and r.r7 == 18 and r.x7 == 18
    assert (r.get_sp(), r.get_pc(), r.get_retaddr()) == (SP, 0x8000, 0x8123)
    r.retval = -5
    assert r.retval == 0xfffffffb and r._obj.regs[0] == 0xfffffffb
    assert not r.in_kernel()


def test_arm64_program_and_kernel_are_unchanged(wrap):
    for pstate, kernel in ((0, False), (5, True)):
        r = wrap("aarch64", arm_regs(pstate))
        assert type(r) is ptregs_wrap.AArch64PtRegsWrapper
        assert r.get_sp() == 0xdead and r.get_args(8) == list(range(11, 19))
        assert r.in_kernel() is kernel


@pytest.mark.parametrize("endian,arch", [("little", "mips64el"), ("big", "mips64")])
def test_o32_program_on_mips64(wrap, endian, arch):
    r = wrap(arch, mips_regs(), endian, words(endian, 0, 0, 0, 0, 15, 16), tif=3 << 22)
    assert r.get_args(6) == [11, 12, 13, 14, 15, 16]
    r.retval = -5
    assert r.retval == 0xfffffffb
    # A MIPS64 register holds a 32-bit value sign-extended
    assert r._obj.regs[2] == 0xfffffffffffffffb


def test_n32_and_n64_programs_pass_eight_registers(wrap):
    for tif in (1 << 23, 0):
        assert wrap("mips64el", mips_regs(), tif=tif).get_args(8)[4:] == [0x71, 0x72, 0x73, 0x74]


def test_mips_kernel_registers(wrap):
    assert wrap("mips64el", mips_regs(status=2)).in_kernel()        # EXL set, KSU 0
    assert not wrap("mips64el", mips_regs(status=0x12)).in_kernel()


def test_ppc_program_on_ppc64(wrap):
    r = wrap("ppc64", ppc_regs(), "big", words("big", 0, 0, 19, 20))
    assert r.get_args(10) == list(range(11, 21))
    assert type(wrap("ppc64", ppc_regs(1 << 63 | 1 << 14), "big")) is ptregs_wrap.PowerPC64PtRegsWrapper
    assert wrap("ppc64", ppc_regs(1 << 63), "big").in_kernel()
    # What the driver's direct trampolines pass for a kernel function
    assert type(wrap("ppc64", ppc_regs(0), "big")) is ptregs_wrap.PowerPC64PtRegsWrapper


def test_riscv32_program_on_riscv64(wrap):
    regs = SimpleNamespace(**{f"a{i}": 11 + i for i in range(8)}, sp=SP, epc=0x10000, ra=0x10100,
                           status=0x100000020, orig_a0=11)
    r = wrap("riscv64", regs, stack=words("little", 19, 20))
    assert r.get_args(10) == list(range(11, 21)) and not r.in_kernel()
    regs.status = 0x200000020
    assert type(wrap("riscv64", regs)) is ptregs_wrap.Riscv64PtRegsWrapper


def test_i386_program_on_x86_64(wrap):
    r = wrap("x86_64", x86_regs(), stack=words("little", 0x8048100, 11, 12))
    assert r.get_args(2) == [11, 12] and r.get_retaddr() == 0x8048100
    assert [r.get_syscall_arg(i) for i in range(6)] == [1, 2, 3, 5, 6, 7]
    assert r.eax == r.rax == 4 and not r.in_kernel()


def test_x86_64_mode(wrap):
    for cs, kernel in ((0x33, False), (0x10, True)):
        r = wrap("x86_64", x86_regs(cs))
        assert type(r) is ptregs_wrap.X86_64PtRegsWrapper and r.in_kernel() is kernel


def test_64_bit_argument_of_a_32_bit_program(wrap):
    # (int, loff_t, int): the pair starts at an even register, or on i386 at the next slot
    arm = arm_regs()
    arm.regs[2:4] = [0x10, 0x1]
    assert wrap("aarch64", arm, stack=words("little", 7), func_type=WIDE).get_args(3) == [11, 0x100000010, 7]
    ppc = ppc_regs()
    ppc.gpr[5:8] = [0x1, 0x10, 7]
    assert wrap("ppc64", ppc, "big", func_type=WIDE).get_args(3) == [11, 0x100000010, 7]
    x86 = wrap("x86_64", x86_regs(), stack=words("little", 0, 11, 0x10, 0x1, 7), func_type=WIDE)
    assert x86.get_args(3) == [11, 0x100000010, 7]


@pytest.mark.parametrize("arch", ["riscv64", "loongarch64"])
def test_first_syscall_argument_is_not_the_enosys_in_a0(wrap, arch):
    enosys = 0xffffffffffffffda
    regs = SimpleNamespace(a0=enosys, a1=2, orig_a0=1, regs=[0] * 4 + [enosys, 2] + [0] * 26, status=0, csr_prmd=3)
    r = wrap(arch, regs)
    assert [r.get_syscall_arg(0), r.get_syscall_arg(1)] == [1, 2]
