"""kffi.call's 32-bit integer arguments on mips64, riscv64 and loongarch64.

Those ABIs keep a 32-bit integer in a 64-bit register sign-extended, whatever
its signedness, and callee code may rely on it. kffi used to zero-extend an
unsigned value >= 2**31 (0x80000000 arrived as 0x00000000_80000000, not
0xffffffff_80000000). Other 64-bit ABIs (x86_64, aarch64, ppc64) leave the
upper half alone or extend by signedness, so nothing changes there. A
callback's 32-bit return gets the same treatment on those three.

KFFI is built without its __init__; only what _prepare_ffi_call reads is set.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import RealKffi, drive, load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
KFFI_PY = REPO_ROOT / "pyplugins" / "apis" / "kffi.py"

UINT = {"kind": "base", "name": "unsigned int"}
INT = {"kind": "base", "name": "int"}
# Sized explicitly: the test ISF is a 32-bit one, where long is 4 bytes.
ULONG = {"kind": "base", "name": "long unsigned int", "size": 8}
U64 = {"kind": "base", "name": "long long unsigned int"}
USHORT = {"kind": "base", "name": "short unsigned int"}


@pytest.fixture(scope="module")
def mod(igloo_ko_isf):
    m, _mgr = load_module(str(KFFI_PY), real_isf=igloo_ko_isf)
    return m


@pytest.fixture(scope="module")
def ffi(igloo_ko_isf):
    return RealKffi([igloo_ko_isf]).ffi


class _FFI:
    def __init__(self, ffi, functions):
        self._ffi, self._functions = ffi, functions

    def get_function(self, name):
        return self._functions.get(name)

    def __getattr__(self, name):
        return getattr(self._ffi, name)


class _Call:
    def __init__(self):
        self.args = [0] * 8

    def __bytes__(self):
        return b""


def _words(mod, ffi, arch, params, args):
    """The argument words kffi.call hands the driver for a function taking
    ``params``, on ``arch`` (a 64-bit kernel)."""
    k = mod.KFFI.__new__(mod.KFFI)
    k.ffi = _FFI(ffi, {"f": SimpleNamespace(parameters=list(params), return_type=INT)})
    k.panda = SimpleNamespace(arch_name=arch, bits=64)
    k._is_32bit = False
    k._is_big_endian = arch == "mips64"
    k.logger = SimpleNamespace(debug=lambda *a, **kw: None)
    built = []
    k.new = lambda t: built.append(_Call()) or built[-1]
    drive(k._prepare_ffi_call(0xffffffff80001000, list(args), "f"))
    return built[0].args[:len(args)]


@pytest.mark.parametrize("value, int32, sext, want", [
    (0x80000000, True, True, 0xffffffff80000000),
    (0xffffffff, True, True, 0xffffffffffffffff),
    (0x7fffffff, True, True, 0x7fffffff),
    (-1, True, True, 0xffffffffffffffff),
    (0x180000000, True, True, 0xffffffff80000000),   # only the low 32 bits are the int
    (0x80000000, True, False, 0x80000000),
    (0x80000000, False, True, 0x80000000),
    (-1, False, False, 0xffffffffffffffff),
])
def test_abi_word(mod, value, int32, sext, want):
    assert mod.abi_word(value, int32, sext) == want


@pytest.mark.parametrize("arch", ["mips64", "mips64el", "riscv64", "loongarch64"])
def test_unsigned_int_sign_extended(mod, ffi, arch):
    w = _words(mod, ffi, arch, [UINT, INT, ULONG, U64, USHORT],
               [0x80000000, 0x80000000, 0x80000000, 0xffffffff, 0x8000])
    assert w == [0xffffffff80000000, 0xffffffff80000000, 0x80000000, 0xffffffff, 0x8000]


@pytest.mark.parametrize("arch", ["x86_64", "aarch64", "ppc64", "ppc64le"])
def test_other_64bit_abis_unchanged(mod, ffi, arch):
    w = _words(mod, ffi, arch, [UINT, INT], [0x80000000, -1])
    assert w == [0x80000000, 0xffffffffffffffff]


def test_enum_sign_extended(mod, ffi):
    enum = {"kind": "enum", "name": "HYPER_OP"}
    assert _words(mod, ffi, "riscv64", [enum], [0x80000000]) == [0xffffffff80000000]


def test_varargs_without_type_unchanged(mod, ffi):
    """No parameter type, no way to know the width: passed as given."""
    assert _words(mod, ffi, "mips64", [UINT], [1, 0x80000000]) == [1, 0x80000000]
