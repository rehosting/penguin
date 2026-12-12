"""The host side of the pseudofile errno contract and the portal interrupt loop
(pyplugins/hyper/portal.py).

- ``portal_errno`` / ``portal_result_kind``: a pseudofile op answers a positive
  id, or ``-errno`` as HYPER_RESP_READ_NUM (u64, sign-extended). Ids and errnos
  must never be confused, and old drivers' WRITE_FAIL (``None``) stays an error.
- ``_portal_interrupt``: one plugin's exception must not drop the rest of the
  batch; the failing plugin is re-queued a bounded number of times; a guest
  netdev event (PORTAL_EVENT_NETDEV in the window's hypercall argument) wakes
  subscribers; the host is the only writer of the interrupt word.
"""
import struct
from pathlib import Path

import pytest

from penguin.testing import RealKffi, drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")


def _u64(v):
    return v & 0xFFFFFFFFFFFFFFFF


class _Mem:
    """Guest memory double for the 8-byte portal interrupt word."""

    def __init__(self, word=0):
        self.word = word
        self.writes = []

    def read_bytes_panda(self, cpu, addr, size):
        assert size == 8
        return struct.pack("<Q", self.word)

    def write_bytes_panda(self, cpu, addr, buf):
        self.word = struct.unpack("<Q", buf)[0]
        self.writes.append(self.word)


class _KFFI(RealKffi):
    def sizeof(self, name):
        assert name == "region_header"
        return 24


def _load_portal(tmp_path, isf, mem):
    lp = load_pyplugin(PORTAL, outdir=tmp_path, real_isf=isf,
                       args={"conf": {"core": {"smp": 1}}},
                       doubles={"mem": mem, "kffi": _KFFI(isf)})
    lp.plugin.portal_interrupt = 0x1000
    return lp


@pytest.fixture
def portal_mod(tmp_path, portal_isf):
    lp = _load_portal(tmp_path, portal_isf, _Mem())
    return _module_of(lp.plugin)


def _module_of(plugin):
    """The executed plugin module's namespace (the harness doesn't register it
    in sys.modules)."""
    import types
    return types.SimpleNamespace(**type(plugin).__init__.__globals__)


# --- decoding ------------------------------------------------------------- #
@pytest.mark.parametrize("err", [1, 2, 11, 17, 20, 95, 4095])
def test_u64_negative_errno_decodes(portal_mod, err):
    assert portal_mod.portal_errno(_u64(-err)) == err


@pytest.mark.parametrize("err", [11, 95])
def test_u32_negative_errno_decodes(portal_mod, err):
    # defensively accepted: a 32-bit guest truncating the sign extension
    assert portal_mod.portal_errno((-err) & 0xFFFFFFFF) == err


def test_already_negative_int_decodes(portal_mod):
    assert portal_mod.portal_errno(-95) == 95


@pytest.mark.parametrize("value", [None, 0, 1, 2, 7, 4096, 0x7FFFFFFF,
                                   0x80000000, 0xC0001234, _u64(-4096),
                                   0xFFFFFFFF00000000, True, "x", b"\x01"])
def test_ids_pointers_and_non_ints_are_not_errnos(portal_mod, value):
    assert portal_mod.portal_errno(value) is None


@pytest.mark.parametrize("value,kind", [
    (5, "ok"),
    (None, "error"),           # old driver WRITE_FAIL
    (0, "error"),
    (_u64(-95), "refused"),    # EOPNOTSUPP
    (_u64(-20), "refused"),    # ENOTDIR
    (_u64(-17), "refused"),    # EEXIST
    (_u64(-11), "defer"),      # EAGAIN
    (_u64(-2), "gone"),        # ENOENT
    (_u64(-12), "error"),      # ENOMEM
    (_u64(-5), "error"),       # EIO
    ((1 << 31) - 1, "ok"),     # largest id a C int can carry
    (1 << 31, "error"),        # not an id, not an errno: never cache it
    (_u64(-4096), "error"),    # just outside the errno window
    (True, "error"),
])
def test_result_kind(portal_mod, value, kind):
    assert portal_mod.portal_result_kind(value) == kind


def test_contract_values_come_from_the_driver_isf(portal_mod):
    # Nothing is declared in portal.py: every value is the ISF's.
    assert (portal_mod.PORTAL_ENOENT, portal_mod.PORTAL_EAGAIN) == (2, 11)
    assert portal_mod.PORTAL_REFUSAL_ERRNOS == {95, 20, 17}
    assert portal_mod.PORTAL_PSEUDOFILE_ABI == 1
    assert portal_mod.PORTAL_EVENT_NETDEV == 0x2


def test_mips_errnos_come_from_a_mips_isf(tmp_path, igloo_ko_isf, portal_abi_fragment):
    # The driver sends the guest arch's own numbers: EOPNOTSUPP is 122 on MIPS.
    lp = _load_portal(tmp_path, [portal_abi_fragment("mips"), igloo_ko_isf], _Mem())
    m = _module_of(lp.plugin)
    assert m.portal_result_kind(_u64(-122)) == "refused"
    assert m.portal_errno_name(122) == "EOPNOTSUPP"
    assert m.portal_result_kind(_u64(-95)) == "error"


def test_driver_without_the_enums_decodes_no_errnos(tmp_path, igloo_ko_isf):
    # A driver that predates the contract never sends errnos or event bits.
    from dwarffi.dffi import DFFI
    if DFFI([igloo_ko_isf]).get_type("portal_errno") is not None:
        pytest.skip("the pinned driver already has the portal enums")
    lp = _load_portal(tmp_path, [igloo_ko_isf], _Mem())
    m = _module_of(lp.plugin)
    assert m.portal_errno(_u64(-95)) is None
    assert m.portal_result_kind(_u64(-11)) == "error"
    assert m.portal_result_kind(5) == "ok"
    assert m.PORTAL_EVENT_NETDEV == 0 and m.PORTAL_PSEUDOFILE_ABI is None


def test_errno_names(portal_mod):
    assert portal_mod.portal_errno_name(95) == "EOPNOTSUPP"
    assert "old driver" in portal_mod.portal_errno_name(None)


class _Log:
    def __init__(self):
        self.records = []

    def warning(self, msg, *a):
        self.records.append(("warning", msg))

    def error(self, msg, *a):
        self.records.append(("error", msg))


@pytest.mark.parametrize("value,level", [
    (_u64(-95), "warning"), (_u64(-11), "warning"),
    (None, "error"), (0, "error"), (_u64(-12), "error")])
def test_log_portal_op_failure_levels(portal_mod, value, level):
    log = _Log()
    portal_mod.log_portal_op_failure(log, "proc 'x'", value)
    assert log.records[0][0] == level


# --- interrupt loop -------------------------------------------------------- #
def _handler(calls, name, exc=None, cmds=0):
    def fn():
        calls.append(name)
        for _ in range(cmds):
            yield "cmd"
        if exc:
            raise exc
        return False
    return fn


def test_one_handler_raising_does_not_drop_the_batch(tmp_path, portal_isf):
    mem = _Mem()
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    calls = []
    p.register_interrupt_handler("bad", _handler(calls, "bad", RuntimeError("boom"), cmds=1))
    p.register_interrupt_handler("good", _handler(calls, "good", cmds=1))
    p._pending_interrupts = {"bad", "good"}
    drive(p._portal_interrupt(None))
    assert sorted(calls) == ["bad", "good"]
    # the failing plugin is re-queued for another window, the good one is not
    assert p._pending_interrupts == {"bad"}


def test_failing_handler_requeue_is_bounded(tmp_path, portal_isf):
    mem = _Mem()
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    max_retries = _module_of(p).PORTAL_HANDLER_MAX_RETRIES
    calls = []
    p.register_interrupt_handler("bad", _handler(calls, "bad", ValueError("x")))
    p._pending_interrupts = {"bad"}
    for _ in range(max_retries + 3):
        drive(p._portal_interrupt(None))
    assert len(calls) == max_retries + 1
    assert "bad" not in p._pending_interrupts


def test_success_resets_failure_count(tmp_path, portal_isf):
    mem = _Mem()
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    outcomes = [RuntimeError("1"), None, RuntimeError("2")]

    def fn():
        exc = outcomes.pop(0)
        if exc:
            raise exc
        return False
        yield  # pragma: no cover

    p.register_interrupt_handler("flaky", fn)
    for _ in range(3):
        p._pending_interrupts.add("flaky")
        drive(p._portal_interrupt(None))
    assert p._handler_failures == {"flaky": 1}


class _Arch:
    """panda.arch double: hypercall argument 2 carries the guest event bits."""

    def __init__(self, events=0):
        self.events = events

    def get_arg(self, cpu, idx, convention=None):
        assert idx == 2 and convention == "syscall"
        return self.events


def _with_events(p, events):
    arch = _Arch(events)
    p.panda.arch = arch
    return arch


CPU = object()


def test_netdev_event_wakes_subscribers_and_bumps_seq(tmp_path, portal_isf):
    mem = _Mem(word=0x1)
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    _with_events(p, 0x2)  # PORTAL_EVENT_NETDEV from the guest
    calls = []
    p.register_interrupt_handler("sysfs", _handler(calls, "sysfs"))
    p.register_interrupt_handler("other", _handler(calls, "other"))
    p.subscribe_netdev_events("sysfs")
    drive(p._portal_interrupt(CPU))
    assert calls == ["sysfs"] and p.netdev_event_seq == 1
    assert mem.word == 0  # cleared


def test_no_netdev_bit_no_wakeup(tmp_path, portal_isf):
    mem = _Mem(word=0x1)
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    arch = _with_events(p, 0)
    calls = []
    p.register_interrupt_handler("sysfs", _handler(calls, "sysfs"))
    p.subscribe_netdev_events("sysfs")
    drive(p._portal_interrupt(CPU))
    assert calls == [] and p.netdev_event_seq == 0
    p.unsubscribe_netdev_events("sysfs")
    arch.events = 0x2
    drive(p._portal_interrupt(CPU))
    assert calls == [] and p.netdev_event_seq == 1


def test_event_bits_in_the_word_are_ignored(tmp_path, portal_isf):
    """The word is host-only: a stray 0x2 there is not a guest event."""
    mem = _Mem(word=0x2)
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    _with_events(p, 0)
    p.subscribe_netdev_events("sysfs")
    p.register_interrupt_handler("sysfs", _handler([], "sysfs"))
    drive(p._portal_interrupt(CPU))
    assert p.netdev_event_seq == 0


def test_set_interrupt_never_reads_the_word(tmp_path, portal_isf):
    class _WriteOnly(_Mem):
        def read_bytes_panda(self, cpu, addr, size):
            raise AssertionError("the host must not read-modify-write the word")

    mem = _WriteOnly(word=0)
    lp = _load_portal(tmp_path, portal_isf, mem)
    lp.plugin._portal_set_interrupt()
    lp.plugin._portal_set_interrupt()
    assert mem.writes == [0x1, 0x1]


def test_clear_happens_before_the_pending_snapshot(tmp_path, portal_isf):
    """Work queued by a handler during the window must leave the word set."""
    mem = _Mem(word=0x1)
    lp = _load_portal(tmp_path, portal_isf, mem)
    p = lp.plugin
    _with_events(p, 0)

    def requeue():
        p.queue_interrupt("b")
        return False
        yield  # pragma: no cover

    p.register_interrupt_handler("a", requeue)
    p.register_interrupt_handler("b", _handler([], "b"))
    p._pending_interrupts = {"a"}
    drive(p._portal_interrupt(CPU))
    assert p._pending_interrupts == {"b"}
    assert mem.word == 0x1  # queued during the window: the next one is asked for


# --- host_abi handshake ------------------------------------------------------ #
class _Rec:
    def __init__(self):
        self.errors = []

    def error(self, msg, *a, **k):
        self.errors.append(msg)

    def debug(self, *a, **k):
        pass


class _FakeType:
    def __init__(self, members):
        self.members = {m: None for m in members}


class _FakeFFI:
    def __init__(self, types):
        self.types = types

    def get_type(self, name):
        return self.types.get(name)


class _FakeKffi:
    def __init__(self, types):
        self.ffi = _FakeFFI(types)


def test_abi_fields_new_driver(portal_mod):
    log = _Rec()
    k = _FakeKffi({"struct r": _FakeType(["path", "host_abi"])})
    assert portal_mod.pseudofile_abi_fields(k, "struct r", log) == {
        "host_abi": portal_mod.PORTAL_PSEUDOFILE_ABI}
    assert log.errors == []


def test_abi_fields_old_driver_logs_once(portal_mod):
    log = _Rec()
    k = _FakeKffi({"struct r": _FakeType(["path"])})
    for _ in range(3):
        assert portal_mod.pseudofile_abi_fields(k, "struct r", log) == {}
    assert len(log.errors) == 1 and "older than this Penguin" in log.errors[0]


def test_abi_fields_unknown_struct_is_an_old_driver(portal_mod):
    log = _Rec()
    k = _FakeKffi({})
    assert portal_mod.pseudofile_abi_fields(k, "struct missing", log) == {}
    assert len(log.errors) == 1
