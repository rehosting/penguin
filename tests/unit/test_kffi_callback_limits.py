"""kffi's argument limits and word layout (pyplugins/apis/kffi.py).

Callbacks (kffi.callback):

* A driver that advertises PORTAL_TRAMP_STACK_ARGS hands the host the caller's
  real stack pointer, so a callback may take any number of argument words. An
  older driver (v0.0.105 and before) passes eight; with it a callback whose signature needs more is refused up front with a ValueError,
  counted per architecture: on a 32-bit kernel a 64-bit integer takes two
  words, plus a pad word on arm / mips o32 / ppc32 when it would start at an
  odd word.
* When the driver hands out no trampoline (all in use), callback raises
  TrampolineError instead of an AttributeError on the missing reply.

Outgoing calls (kffi.call):

* A driver that advertises PORTAL_FFI_MAX_WORDS takes argument WORDS, laid
  out by the host by the same rule (ffi_arg_words): pairs, pads, endian order.
  More than that many words is refused before anything is allocated. An older
  driver takes up to eight arguments and a signature mask.
* A 64-bit return on a big-endian 32-bit kernel keeps both halves.

Both directions refuse a struct or union passed by value.

KFFI is built without its __init__ (which wants a kernel ISF and a live config):
only the attributes the code under test reads are set. Signatures come from the
real igloo.ko ISF where one exists, so the parameter-type dicts are what devfs
and procfs actually pass.
"""
import sys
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


class _AbiFFI:
    """The real ISF's ffi with the portal_abi.h enums replaced by ``abi`` (a
    name mapped to None is hidden, as on an older driver that predates it),
    plus extra function signatures (``functions``)."""

    def __init__(self, ffi, abi=None, functions=None):
        self._ffi = ffi
        self._abi = abi or {}
        self._functions = functions or {}

    def get_type(self, name):
        if name in self._abi:
            consts = self._abi[name]
            return None if consts is None else SimpleNamespace(constants=dict(consts))
        return self._ffi.get_type(name)

    def get_function(self, name):
        if name in self._functions:
            return self._functions[name]
        return self._ffi.get_function(name)

    def __getattr__(self, name):
        return getattr(self._ffi, name)


WORD_MODE = {
    "portal_ffi_abi": {"PORTAL_FFI_MAX_WORDS": 16},
    "portal_tramp_abi": {"PORTAL_TRAMP_STACK_ARGS": 1},
    "portal_ffi_status": {"PORTAL_FFI_OK": 0, "PORTAL_FFI_BAD_FUNC": 1,
                          "PORTAL_FFI_TOO_MANY_WORDS": 2, "PORTAL_FFI_NO_ENDBR": 3},
}

# A driver from before word mode (v0.0.105 and older): none of those enums.
OLDER_DRIVER = {name: None for name in WORD_MODE}


def _kffi(mod, ffi, arch, bits, replies=None, abi=None, functions=None, big_endian=False):
    """A KFFI with just what callback() and the call path touch. ``replies``
    are what generate_trampoline returns, in order (default: a fresh id each
    time). ``abi`` sets the portal_abi.h enums: WORD_MODE for a word-mode
    driver, OLDER_DRIVER (the default) for one that predates them."""
    k = mod.KFFI.__new__(mod.KFFI)
    k.ffi = _AbiFFI(ffi, OLDER_DRIVER if abi is None else abi, functions)
    k.panda = SimpleNamespace(arch_name=arch, bits=bits)
    k._is_32bit = bits == 32
    k._is_big_endian = big_endian
    k.logger = SimpleNamespace(debug=lambda *a, **kw: None, error=lambda *a, **kw: None,
                               warning=lambda *a, **kw: None)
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


# --- callback: word-mode driver ------------------------------------------------ #
def test_pinned_driver_advertises_word_mode(mod, ffi):
    """The pinned release has word mode; WORD_MODE above mirrors its enums."""
    for name, consts in WORD_MODE.items():
        assert dict(ffi.get_type(name).constants) == consts
    k = _kffi(mod, ffi, "x86_64", 64)
    k.ffi = ffi
    assert k._ffi_max_words() == 16 and k._tramp_stack_args()


@pytest.mark.parametrize("arch, bits", [("x86_64", 64), ("arm", 32), ("mipsel", 32), ("riscv64", 64)])
def test_stack_args_driver_takes_wide_callbacks(mod, ffi, arch, bits):
    """With PORTAL_TRAMP_STACK_ARGS the 8-word refusal is gone: the host reads
    stack arguments from the caller's real stack pointer."""
    k = _kffi(mod, ffi, arch, bits, abi=WORD_MODE)
    assert drive(k.callback(_cb(20))) == 0x1000


def test_stack_args_driver_takes_igloo_test_call_cb_signature(mod, ffi):
    """igloo_test_call_cb's callback: 12 parameters, 18 words on arm."""
    sig = _sig(INT, LL, INT, INT, LL, INT, LL, INT, INT, INT, INT, LL)
    with pytest.raises(ValueError, match="18 argument words on arm"):
        drive(_kffi(mod, ffi, "arm", 32).callback(_cb(12), func_type=sig))
    k = _kffi(mod, ffi, "arm", 32, abi=WORD_MODE)
    assert drive(k.callback(_cb(12), func_type=sig)) == 0x1000


STRUCT = {"kind": "struct", "name": "kqid"}
UNION = {"kind": "union", "name": "pm_message"}


@pytest.mark.parametrize("abi", [None, WORD_MODE])
@pytest.mark.parametrize("agg", [STRUCT, UNION, {"name": "q", "type": STRUCT}])
def test_callback_refuses_aggregate_by_value(mod, ffi, abi, agg):
    k = _kffi(mod, ffi, "x86_64", 64, abi=abi)
    with pytest.raises(ValueError, match=r"parameter 1 is a (struct kqid|union pm_message) passed by value"):
        drive(k.callback(_cb(2), func_type=_sig(PTR, agg)))
    assert k.generated == 0


def test_callback_aggregate_past_what_it_reads_is_fine(mod, ffi):
    """Only the parameters the Python callback reads are checked."""
    k = _kffi(mod, ffi, "x86_64", 64)
    assert drive(k.callback(_cb(1), func_type=_sig(PTR, STRUCT))) == 0x1000


def test_callback_pointer_to_struct_is_fine(mod, ffi):
    k = _kffi(mod, ffi, "x86_64", 64, abi=WORD_MODE)
    assert drive(k.callback(_cb(1), func_type=_sig(PTR))) == 0x1000


# --- ffi_arg_words: the outgoing word layout ----------------------------------- #
# igloo_test_mixed16(int a, u64 b, int c, int d, u64 e, int f, u64 g, int h, u64 i)
MIXED16_64 = [False, True, False, False, True, False, True, False, True]
MIXED16_VALS = [1, 0x1111111122222222, 3, 4, 0x5555555566666666, 6,
                0x7777777788888888, 8, 0x99999999aaaaaaaa]


def test_words_mixed16_arm_le(mod):
    """16 words, pads at 1, 9 and 13, pairs low word first."""
    w = mod.ffi_arg_words(MIXED16_VALS, MIXED16_64, True, True, False)
    assert w == [1, 0, 0x22222222, 0x11111111, 3, 4, 0x66666666, 0x55555555, 6,
                 0, 0x88888888, 0x77777777, 8, 0, 0xaaaaaaaa, 0x99999999]


def test_words_mixed16_mips_be(mod):
    """Big-endian o32: same slots, high word first in each pair."""
    w = mod.ffi_arg_words(MIXED16_VALS, MIXED16_64, True, True, True)
    assert w == [1, 0, 0x11111111, 0x22222222, 3, 4, 0x55555555, 0x66666666, 6,
                 0, 0x77777777, 0x88888888, 8, 0, 0x99999999, 0xaaaaaaaa]


def test_words_no_pad_rule(mod):
    """A 32-bit ABI without the even-word rule (i386-like) packs pairs."""
    assert mod.ffi_arg_words([1, 0x100000002], [False, True], True, False, False) == [1, 2, 1]


def test_words_64bit_kernel(mod):
    """One word per argument; negative ints are two's complement."""
    assert mod.ffi_arg_words(MIXED16_VALS + [-1], MIXED16_64 + [False], False, False, False) == \
        MIXED16_VALS + [0xFFFFFFFFFFFFFFFF]


def test_words_32bit_truncates_32bit_args(mod):
    assert mod.ffi_arg_words([-1, 0x1234], [False, False], True, True, False) == [0xFFFFFFFF, 0x1234]


def test_words_count_matches_tramp_arg_words(mod):
    """The packer and the counter agree on every shape (pads at 1, 9, 13...)."""
    import itertools
    for n in range(0, 9):
        for shape in itertools.product([False, True], repeat=n):
            for align in (False, True):
                w = mod.ffi_arg_words([0] * n, shape, True, align, False)
                assert len(w) == mod.tramp_arg_words(shape, True, align)


# --- _prepare_ffi_call: word mode vs the older driver -------------------------- #
class _FfiCall:
    """Stands in for kffi.new("portal_ffi_call") with either driver's fields."""

    def __init__(self, n):
        self.args = [0] * n

    def __bytes__(self):
        return b""


def _call_kffi(mod, ffi, arch, bits, word_mode, big_endian=False, functions=None):
    k = _kffi(mod, ffi, arch, bits, abi=WORD_MODE if word_mode else None,
              functions=functions, big_endian=big_endian)
    k.built = []

    def new(type_):
        assert type_ == "portal_ffi_call"
        c = _FfiCall(16 if word_mode else 8)
        k.built.append(c)
        return c

    def kmalloc(size):
        k.kmallocs = getattr(k, "kmallocs", 0) + 1
        return 0x1000
        yield  # noqa: unreachable

    k.new = new
    k.kmalloc = kmalloc
    return k


def _fn(params, ret=INT):
    return SimpleNamespace(parameters=list(params), return_type=ret)


def test_word_mode_lays_out_words(mod, ffi):
    k = _call_kffi(mod, ffi, "arm", 32, True, functions={
        "igloo_test_mixed16": _fn([INT, LL, INT, INT, LL, INT, LL, INT, LL], ret=LL)})
    _, _, _, ret64 = drive(k._prepare_ffi_call(0xc0001000, MIXED16_VALS, "igloo_test_mixed16"))
    c = k.built[0]
    assert ret64 is True
    assert c.num_words == 16 and c.func_ptr == 0xc0001000
    assert c.args[:3] == [1, 0, 0x22222222] and c.args[13:] == [0, 0xaaaaaaaa, 0x99999999]
    assert not hasattr(c, "sig_mask")


def test_word_mode_sixteen_words_without_signature(mod, ffi):
    """Varargs-style: no DWARF; 64-bit-ness by value. 11 ints + one u64 is
    16 words on arm (the snprintf integration test's shape, after buf/size/fmt)."""
    k = _call_kffi(mod, ffi, "arm", 32, True)
    args = [0x2000, 128, 0x3000] + list(range(11)) + [0x123456789a]
    drive(k._prepare_ffi_call(0xc0001000, args))
    c = k.built[0]
    assert c.num_words == 16 and c.args[14:] == [0x3456789a, 0x12]


@pytest.mark.parametrize("arch, bits, args", [
    ("x86_64", 64, list(range(17))),
    ("arm", 32, [1] * 15 + [0x100000000]),            # 15 + pad + pair = 18
    ("mips", 32, [0x100000000] * 8 + [1]),            # 16 + 1 = 17
])
def test_word_mode_refuses_seventeen_words_before_allocating(mod, ffi, arch, bits, args):
    k = _call_kffi(mod, ffi, arch, bits, True)
    with pytest.raises(ValueError, match="most 16"):
        drive(k._prepare_ffi_call(0xc0001000, args))
    assert k.built == [] and not hasattr(k, "kmallocs")


def test_word_mode_refusal_precedes_string_allocation(mod, ffi):
    k = _call_kffi(mod, ffi, "x86_64", 64, True)
    with pytest.raises(ValueError):
        drive(k._prepare_ffi_call(0xc0001000, ["a string"] + list(range(16))))
    assert not hasattr(k, "kmallocs")


def test_older_driver_keeps_eight_args_and_sig_mask(mod, ffi):
    k = _call_kffi(mod, ffi, "arm", 32, False)
    drive(k._prepare_ffi_call(0xc0001000, [1, 0x100000002, 3]))
    c = k.built[0]
    assert c.num_args == 3 and c.sig_mask == (3 << 8) | 0b010
    assert c.args[:3] == [1, 0x100000002, 3]
    with pytest.raises(ValueError, match="9 > 8"):
        drive(_call_kffi(mod, ffi, "arm", 32, False)._prepare_ffi_call(0xc0001000, list(range(9))))


@pytest.mark.parametrize("word_mode", [False, True])
def test_call_refuses_aggregate_by_value(mod, ffi, word_mode):
    k = _call_kffi(mod, ffi, "x86_64", 64, word_mode,
                   functions={"takes_kqid": _fn([PTR, STRUCT])})
    with pytest.raises(ValueError, match="parameter 1 of takes_kqid is a struct kqid passed by value"):
        drive(k._prepare_ffi_call(0xffff0000, [0, 0], "takes_kqid"))
    assert k.built == []


# --- call_kernel_function: the result ------------------------------------------ #
def _result_of(mod, ffi, arch, bits, big_endian, ret, raw, word_mode=True, status=0):
    """call_kernel_function's return when the driver answers ``raw`` as the
    portal_ffi_call result for a function returning ``ret``."""
    k = _call_kffi(mod, ffi, arch, bits, word_mode, big_endian=big_endian,
                   functions={"f": _fn([INT], ret=ret)})
    k.get_function_address = lambda name: 0xc0001000
    k.from_buffer = lambda t, b: SimpleNamespace(result=raw, status=status)
    portal = SimpleNamespace(PortalCmd=lambda *a, **kw: ("cmd", a, kw))
    saved = sys.modules.get("hyper.portal")
    sys.modules["hyper.portal"] = portal
    try:
        return drive(k.call_kernel_function("f", 1), responses=[b"reply"])
    finally:
        if saved is None:
            sys.modules.pop("hyper.portal", None)
        else:
            sys.modules["hyper.portal"] = saved


U64 = {"kind": "base", "name": "long long unsigned int"}


@pytest.mark.parametrize("word_mode", [False, True])
def test_be32_64bit_return_keeps_both_halves(mod, ffi, word_mode):
    """mipseb: a u64 return is v0:v1 = (high, low), already the whole value.
    It used to be shifted right by 32 like a 32-bit return, keeping only the
    high word."""
    assert _result_of(mod, ffi, "mips", 32, True, U64, 0x1234567889abcdef,
                      word_mode) == 0x1234567889abcdef


def test_be32_32bit_return_is_the_high_half(mod, ffi):
    assert _result_of(mod, ffi, "mips", 32, True, INT, 0x0000002a_deadbeef) == 42


def test_le32_64bit_return(mod, ffi):
    assert _result_of(mod, ffi, "arm", 32, False, U64, 0x1234567889abcdef) == 0x1234567889abcdef


@pytest.mark.parametrize("status", [1, 3])
def test_refused_call_returns_none(mod, ffi, status):
    """A word-mode driver answers a refused call (bad address, IBT-sealed
    target) with a status; the call returns None and logs why."""
    assert _result_of(mod, ffi, "x86_64", 64, False, INT, 0, status=status) is None
    text = _kffi(mod, ffi, "x86_64", 64, abi=WORD_MODE)._ffi_status_text(status)
    assert ("ENDBR" in text) if status == 3 else ("not a kernel address" in text)
