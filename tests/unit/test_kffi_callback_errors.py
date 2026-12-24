"""What the guest gets when a kffi callback (a device model, for one) raises.

The kernel function behind the callback has to return something: an error where
its return type has one, by the C type (KFFI.callback_error_retval). Without it
the guest saw whatever the return register held -- 0 (success) on mips, a kernel
pointer on aarch64. Return types come from the real igloo.ko ISF where it has
one. KFFI is built without its __init__; only what the code under test reads is
set. The guest side is tests/integration/test_target pseudofile_model_errors.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import RealKffi, drive, load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
KFFI_PY = REPO_ROOT / "pyplugins" / "apis" / "kffi.py"
EIO = 5
REGS = 0xC0001000
ARG0 = 0x81234560       # what the return register holds when the callback starts


def _fn(ret):
    return {"kind": "function", "parameters": [], "return_type": ret}


def _base(name):
    return {"kind": "base", "name": name}


class _Mem:
    """One saved return register at REGS."""

    def __init__(self):
        self.fail_writes = False
        self.reset()

    def reset(self):
        self.reg, self.writes = ARG0, 0

    def write_bytes(self, addr, data):
        yield from ()
        assert addr == REGS
        if self.fail_writes:
            raise RuntimeError("no write")
        self.writes += 1
        self.reg = int.from_bytes(data, "little", signed=True)


class _Regs:
    def __init__(self, value):
        self.retval = value

    def set_retval(self, value):
        self.retval = value

    def to_bytes(self):
        return self.retval.to_bytes(9, "little", signed=True)


@pytest.fixture(scope="module")
def loaded(igloo_ko_isf):
    mem = _Mem()
    mod, _mgr = load_module(str(KFFI_PY), real_isf=igloo_ko_isf, doubles={"mem": mem})
    mod.get_pt_regs_wrapper = lambda panda, raw, extra_context=None: raw
    return mod, mem, RealKffi([igloo_ko_isf]).ffi


@pytest.fixture
def env(loaded):
    mod, mem, ffi = loaded
    mem.reset()
    mem.fail_writes = False
    k = mod.KFFI.__new__(mod.KFFI)
    k.ffi = ffi
    k.logged = []
    k.logger = SimpleNamespace(
        debug=lambda *a, **kw: None,
        error=lambda msg, exc_info=None: k.logged.append((msg, exc_info)),
        exception=lambda msg: k.logged.append((msg, True)))
    k._tramp_callbacks = {}
    k._logged_callback_errors = set()
    args = {1: 7, 2: REGS}
    k.panda = SimpleNamespace(
        arch_name="arm", arch=SimpleNamespace(get_arg=lambda cpu, n, convention: args[n]))

    def read_type(addr, name):
        yield from ()
        assert (addr, name) == (REGS, "pt_regs")
        return _Regs(mem.reg)

    k.read_type = read_type
    return k, mem


def _hit(k, callback, func_type):
    k._tramp_callbacks[7] = (callback, 1, func_type)
    drive(k._on_tramp_hit_hypercall(None))


def _raises(ptregs):
    raise RuntimeError("model bug")


@pytest.mark.parametrize("ret, want", [
    (_base("int"), -EIO),
    (_base("long int"), -EIO),
    (_base("long long int"), -EIO),
    (_base("long unsigned int"), -EIO),
    (_base("unsigned int"), 0),
    (_base("short unsigned int"), 0),
    (_base("_Bool"), 0),
    ({"kind": "enum", "name": "irqreturn"}, 0),
    ({"kind": "pointer", "subtype": _base("void")}, 0),
    (_base("void"), ARG0),                                  # nothing is returned
    ({"kind": "struct", "name": "list_head"}, ARG0),
])
def test_error_by_return_type(env, ret, want):
    k, mem = env
    for func_type in (_fn(ret), {"kind": "pointer", "subtype": _fn(ret)}):
        mem.reset()
        _hit(k, _raises, func_type)
        assert mem.reg == want
        assert mem.writes == (0 if want == ARG0 else 1)


def test_unknown_return_type_is_an_error(env):
    k, mem = env
    _hit(k, _raises, None)
    assert mem.reg == -EIO


@pytest.mark.parametrize("op, want", [
    ("open", -EIO), ("read", -EIO), ("write", -EIO), ("ioctl", -EIO), ("lseek", -EIO),
    ("mmap", -EIO), ("get_unmapped_area", -EIO), ("poll", 0),
])
def test_device_operations(env, op, want):
    k, mem = env
    sig = k.ffi.get_type("struct igloo_dev_ops").members[op].type_info["subtype"]
    _hit(k, _raises, sig)
    assert mem.reg == want


def test_result_set_before_the_exception_is_dropped(env):
    k, mem = env

    def late(ptregs):
        ptregs.retval = 4
        yield from ()
        raise RuntimeError("model bug")

    _hit(k, late, _fn(_base("int")))
    assert mem.reg == -EIO


def test_callback_that_returns_is_unchanged(env):
    k, mem = env
    _hit(k, lambda ptregs: 3, _fn(_base("int")))
    assert mem.reg == 3 and k.logged == []


def test_log_names_the_device_and_has_one_traceback(env):
    k, _ = env

    class Node:
        full_path = "/dev/widget"

        def read(self, ptregs):
            raise RuntimeError("model bug")

    node = Node()
    for _ in range(3):
        _hit(k, node.read, _fn(_base("int")))
    assert len(k.logged) == 3
    assert all("read of /dev/widget: RuntimeError: model bug" in msg for msg, _ in k.logged)
    assert [exc is not None for _, exc in k.logged] == [True, False, False]


def test_guest_that_cannot_be_told_is_logged(env):
    k, mem = env
    mem.fail_writes = True
    _hit(k, _raises, _fn(_base("int")))
    assert "Could not return an error" in k.logged[-1][0]
