"""kffi.callback's two refusals (pyplugins/apis/kffi.py).

* A trampoline passes at most eight argument words to the host (igloo_driver's
  direct trampolines are C functions of eight word parameters). A callback whose
  signature needs more is refused up front with a ValueError, counted per
  architecture: on a 32-bit kernel a 64-bit integer takes two words, plus a pad
  word on arm / mips o32 / ppc32 when it would start at an odd word.
* When the driver hands out no trampoline (all in use), callback raises
  TrampolineError instead of an AttributeError on the missing reply.

KFFI is built without its __init__ (which wants a kernel ISF and a live config):
only the attributes callback() reads are set. Signatures come from the real
igloo.ko ISF where one exists, so the parameter-type dicts are what devfs and
procfs actually pass.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import RealKffi, drive, load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
KFFI_PY = REPO_ROOT / "pyplugins" / "apis" / "kffi.py"

LL = {"kind": "base", "name": "long long int"}
INT = {"kind": "base", "name": "int"}
PTR = {"kind": "pointer", "subtype": {"kind": "struct", "name": "file"}}


def _sig(*params):
    return {"kind": "function", "parameters": list(params), "return_type": INT}


@pytest.fixture(scope="module")
def mod(igloo_ko_isf):
    m, _mgr = load_module(str(KFFI_PY), real_isf=igloo_ko_isf)
    return m


@pytest.fixture(scope="module")
def ffi(igloo_ko_isf):
    return RealKffi([igloo_ko_isf]).ffi


def _kffi(mod, ffi, arch, bits, replies=None):
    """A KFFI with just what callback() touches. ``replies`` are what
    generate_trampoline returns, in order (default: a fresh id each time)."""
    k = mod.KFFI.__new__(mod.KFFI)
    k.ffi = ffi
    k.panda = SimpleNamespace(arch_name=arch, bits=bits)
    k._is_32bit = bits == 32
    k._tramp_callbacks = {}
    k._tramp_addresses = {}
    k.generated = 0
    replies = list(replies) if replies is not None else None

    def generate_trampoline():
        k.generated += 1
        if replies is not None:
            return replies.pop(0)
        i = k.generated - 1
        return {"tramp_id": i, "tramp_addr": 0x1000 + 0x40 * i, "status": 0}
        yield  # noqa: unreachable -- makes this a generator like the real one

    k.generate_trampoline = generate_trampoline
    return k


def _cb(n):
    """A callback taking pt_regs plus ``n`` arguments."""
    names = ", ".join(f"a{i}" for i in range(n))
    ns = {}
    exec(f"def cb_{n}(pt_regs{', ' if n else ''}{names}): return 0", ns)
    return ns[f"cb_{n}"]


# --- tramp_arg_words: the count itself --------------------------------------- #
@pytest.mark.parametrize("is64, is_32bit, align, want", [
    ([False] * 8, True, True, 8),
    ([False] * 8, False, False, 8),
    ([True] * 8, False, False, 8),            # 64-bit kernel: one word each
    ([False, True], True, True, 4),           # ptr, loff_t: pad at word 1
    ([False, True], True, False, 3),          # no alignment rule: no pad
    ([True, False], True, True, 3),           # already even: no pad
    ([False, True, True, False], True, True, 7),         # fsync(file, start, end, ds)
    ([False, True, False, False, False], True, True, 7),  # MTD read/write
    ([False, True, True, True, False], True, True, 9),
    ([False, False, True, True, False], True, True, 7),
])
def test_tramp_arg_words(mod, is64, is_32bit, align, want):
    assert mod.tramp_arg_words(is64, is_32bit, align) == want


# --- callback: the word limit ------------------------------------------------- #
@pytest.mark.parametrize("arch, bits", [("x86_64", 64), ("arm", 32), ("mips", 32), ("aarch64", 64)])
def test_eight_words_accepted(mod, ffi, arch, bits):
    k = _kffi(mod, ffi, arch, bits)
    addr = drive(k.callback(_cb(8)))
    assert addr == 0x1000 and k.generated == 1


@pytest.mark.parametrize("arch, bits", [("x86_64", 64), ("arm", 32), ("mipsel", 32), ("riscv64", 64)])
def test_nine_words_refused_before_any_trampoline(mod, ffi, arch, bits):
    k = _kffi(mod, ffi, arch, bits)
    with pytest.raises(ValueError, match=r"9 argument words .*at most 8"):
        drive(k.callback(_cb(9)))
    assert k.generated == 0 and k._tramp_addresses == {}


def test_real_fsync_signature_fits_on_32bit(mod, ffi):
    """devfs fsync(file, loff_t, loff_t, int) is 7 words on arm -- the widest
    callback Penguin builds -- and must still be accepted."""
    fsync = ffi.get_type("struct igloo_dev_ops").members["fsync"].type_info["subtype"]
    k = _kffi(mod, ffi, "arm", 32)
    assert drive(k.callback(_cb(4), func_type=fsync)) == 0x1000


def test_64bit_pairs_counted_on_32bit_only(mod, ffi):
    """(file, loff_t, loff_t, loff_t, int): 5 words on a 64-bit kernel, 9 on arm
    (file, pad, three pairs, int)."""
    sig = _sig(PTR, LL, LL, LL, INT)
    assert drive(_kffi(mod, ffi, "aarch64", 64).callback(_cb(5), func_type=sig)) == 0x1000
    with pytest.raises(ValueError, match=r"3 of them 64-bit .*9 argument words on arm"):
        drive(_kffi(mod, ffi, "arm", 32).callback(_cb(5), func_type=sig))


def test_alignment_pad_counted(mod, ffi):
    """(int x6, loff_t) is 8 words on arm: the pair starts at word 6, already
    even. (int x5, loff_t, int) would be 8 words without a pad rule but is 9 on
    mips o32, which pads the pair to start at word 6."""
    ok = _sig(INT, INT, INT, INT, INT, INT, LL)
    assert drive(_kffi(mod, ffi, "arm", 32).callback(_cb(7), func_type=ok)) == 0x1000
    pad = _sig(INT, INT, INT, INT, INT, LL, INT)
    with pytest.raises(ValueError, match="9 argument words on mips"):
        drive(_kffi(mod, ffi, "mips", 32).callback(_cb(7), func_type=pad))


def test_pointer_func_type_unwrapped(mod, ffi):
    """A pointer-to-function func_type (as a struct member's type_info) is
    unwrapped the same way the pt_regs reader does."""
    sig = {"kind": "pointer", "subtype": _sig(PTR, LL, LL, LL, INT)}
    with pytest.raises(ValueError):
        drive(_kffi(mod, ffi, "arm", 32).callback(_cb(5), func_type=sig))


def test_only_the_arguments_the_callback_takes_count(mod, ffi):
    """The host reads only as many arguments as the Python callback takes, so a
    wide C signature with a narrow callback is fine."""
    sig = _sig(PTR, LL, LL, LL, INT)
    assert drive(_kffi(mod, ffi, "arm", 32).callback(_cb(2), func_type=sig)) == 0x1000


# --- callback: out of trampolines ---------------------------------------------- #
def test_no_reply_raises_trampoline_error(mod, ffi):
    """Portal returns None when the driver answers READ_FAIL (all in use)."""
    k = _kffi(mod, ffi, "x86_64", 64, replies=[None])
    with pytest.raises(mod.TrampolineError, match="refused to hand one out.*0 handed out"):
        drive(k.callback(_cb(1)))
    assert k._tramp_addresses == {} and k._tramp_callbacks == {}


def test_failed_reply_raises_trampoline_error(mod, ffi):
    k = _kffi(mod, ffi, "arm", 32, replies=[
        {"tramp_id": 0, "tramp_addr": 0x1000, "status": 0},
        {"tramp_id": -1, "tramp_addr": 0, "status": -2},
    ])
    assert drive(k.callback(_cb(1))) == 0x1000
    with pytest.raises(mod.TrampolineError, match=r"\(status -2\).*1 handed out"):
        drive(k.callback(_cb(2)))
    assert mod.TrampolineError.__mro__[1] is RuntimeError


def test_same_function_reuses_its_trampoline(mod, ffi):
    k = _kffi(mod, ffi, "x86_64", 64)
    f = _cb(3)
    assert drive(k.callback(f)) == drive(k.callback(f)) == 0x1000
    assert k.generated == 1
