"""kffi.call's 32-bit integer arguments on mips64, riscv64 and loongarch64.

Those ABIs keep a 32-bit integer in a 64-bit register sign-extended, whatever
its signedness, and callee code may rely on it. kffi used to zero-extend an
unsigned value >= 2**31 (0x80000000 arrived as 0x00000000_80000000, not
0xffffffff_80000000). Other 64-bit ABIs (x86_64, aarch64, ppc64) leave the
upper half alone or extend by signedness, so nothing changes there. A
callback's 32-bit return gets the same treatment on those three.

Both call layouts get it: the older driver's eight typed arguments, and word
mode (a driver advertising PORTAL_FFI_MAX_WORDS), where the arguments are laid
out as argument words.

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
    """The real ISF's ffi plus ``functions``. ``word_mode`` says whether the
    enum a word-mode driver advertises (portal_abi.h) is there; without it the
    enum is hidden, as on an older driver that predates it."""

    def __init__(self, ffi, functions, word_mode=False):
        self._ffi, self._functions, self._word_mode = ffi, functions, word_mode

    def get_function(self, name):
        return self._functions.get(name)

    def get_type(self, name):
        if name == "portal_ffi_abi":
            return (SimpleNamespace(constants={"PORTAL_FFI_MAX_WORDS": 16})
                    if self._word_mode else None)
        return self._ffi.get_type(name)

    def __getattr__(self, name):
        return getattr(self._ffi, name)


class _Call:
    def __init__(self, n):
        self.args = [0] * n

    def __bytes__(self):
        return b""


def _words(mod, ffi, arch, params, args, word_mode=False):
    """The argument words kffi.call hands the driver for a function taking
    ``params``, on ``arch`` (a 64-bit kernel), in word mode or the older
    driver's layout."""
    k = mod.KFFI.__new__(mod.KFFI)
    k.ffi = _FFI(ffi, {"f": SimpleNamespace(parameters=list(params), return_type=INT)},
                 word_mode)
    k.panda = SimpleNamespace(arch_name=arch, bits=64)
    k._is_32bit = False
    k._is_big_endian = arch == "mips64"
    k.logger = SimpleNamespace(debug=lambda *a, **kw: None)
    built = []
    k.new = lambda t: built.append(_Call(16 if word_mode else 8)) or built[-1]
    drive(k._prepare_ffi_call(0xffffffff80001000, list(args), "f"))
    c = built[0]
    if word_mode:
        assert c.num_words == len(args) and not hasattr(c, "sig_mask")
    else:
        assert c.num_args == len(args) and not hasattr(c, "num_words")
    return c.args[:len(args)]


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


@pytest.mark.parametrize("word_mode", [False, True], ids=["older-driver", "word-mode"])
@pytest.mark.parametrize("arch", ["mips64", "mips64el", "riscv64", "loongarch64"])
def test_unsigned_int_sign_extended(mod, ffi, arch, word_mode):
    w = _words(mod, ffi, arch, [UINT, INT, ULONG, U64, USHORT],
               [0x80000000, 0x80000000, 0x80000000, 0xffffffff, 0x8000], word_mode)
    assert w == [0xffffffff80000000, 0xffffffff80000000, 0x80000000, 0xffffffff, 0x8000]


@pytest.mark.parametrize("word_mode", [False, True], ids=["older-driver", "word-mode"])
@pytest.mark.parametrize("arch", ["mips64", "mips64el", "riscv64", "loongarch64"])
def test_int_minus_one_sign_extended(mod, ffi, arch, word_mode):
    """int -1 and unsigned int 0xffffffff are the same 32-bit int: all ones."""
    w = _words(mod, ffi, arch, [INT, UINT, UINT], [-1, 0xffffffff, -1], word_mode)
    assert w == [0xffffffffffffffff] * 3


@pytest.mark.parametrize("word_mode", [False, True], ids=["older-driver", "word-mode"])
@pytest.mark.parametrize("arch", ["x86_64", "aarch64", "ppc64", "ppc64le"])
def test_other_64bit_abis_unchanged(mod, ffi, arch, word_mode):
    w = _words(mod, ffi, arch, [UINT, INT], [0x80000000, -1], word_mode)
    assert w == [0x80000000, 0xffffffffffffffff]


@pytest.mark.parametrize("word_mode", [False, True], ids=["older-driver", "word-mode"])
def test_enum_sign_extended(mod, ffi, word_mode):
    enum = {"kind": "enum", "name": "HYPER_OP"}
    assert _words(mod, ffi, "riscv64", [enum], [0x80000000], word_mode) == [0xffffffff80000000]


@pytest.mark.parametrize("word_mode", [False, True], ids=["older-driver", "word-mode"])
def test_varargs_without_type_unchanged(mod, ffi, word_mode):
    """No parameter type, no way to know the width: passed as given."""
    assert _words(mod, ffi, "mips64", [UINT], [1, 0x80000000], word_mode) == [1, 0x80000000]
