"""What ``mem.write_bytes`` reports for a user write the portal defers.

Two rules meet here: ``write_bytes`` returns the bytes actually written
(WRITE_FAIL -> 0), and inside a ``portal.wrap`` handler a user-address write is
queued and performed by the guest later (``HYPER_OP_WRITE_LAST`` when it ends
the call). These tests pin down what each caller gets:

* a queued write returns ``len(data)`` ("queued");
* ``flush_deferred`` sends the queue, waits, and returns the refused bytes;
* a queued write sent before the handler's next guest op is checked by the
  portal itself, and a refusal is counted and logged;
* the handler's own (unqueued) write behind the queue still gets its
  WRITE_OK/WRITE_FAIL;
* ``verify=True`` is never queued, so its count is real;
* the write that ends the call (WRITE_LAST) gets no reply at all.

The pinned driver ISF may predate ``HYPER_OP_WRITE_LAST``; the portal tests
give the wrapper one so the deferral path runs.
"""
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")

KERNEL = 0xFFFF888000001000
USER = 0x00007FFF00001000


def _mem(tmp_path, isf):
    lp = load_pyplugin(MEM, outdir=tmp_path / "mem", real_isf=isf, call_init=False)
    m = lp.plugin
    m.endian_format = "<"
    m.try_panda = True
    m._get_cpu = lambda: None
    m._rsize = 4072
    m.addr_mask = 0xFFFFFFFFFFFFFFFF
    m.kernel_floor = 1 << 63
    m.direct = []
    m.write_bytes_panda = lambda cpu, addr, data: m.direct.append((addr, bytes(data)))
    return m, type(m).write_bytes.__globals__["hop"]


def _drive(gen, responses=()):
    cmds, it = [], iter(responses)
    try:
        cmds.append(gen.send(None))
        while True:
            cmds.append(gen.send(next(it, None)))
    except StopIteration as e:
        return cmds, e.value


# --- mem alone ---------------------------------------------------------------

def test_queued_write_returns_len_and_sends_nothing(tmp_path, igloo_ko_isf):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab"))
    assert (cmds, n) == ([], 2)
    assert m._deferred == [(USER, b"ab")]


def test_flush_returns_refused_bytes(tmp_path, igloo_ko_isf):
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m._deferred = [(USER, b"ab"), (USER + 8, b"cde")]
    cmds, refused = _drive(m.flush_deferred(), [True, False])
    assert [c.op for c in cmds] == [hop.HYPER_OP_WRITE] * 2
    assert refused == 3
    assert m.deferred_write_failures == 1
    assert m._deferred == []


def test_flush_of_an_empty_queue_is_zero(tmp_path, igloo_ko_isf):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m._deferred = []
    assert _drive(m.flush_deferred()) == ([], 0)


def test_verify_is_not_queued_and_reports_a_refusal(tmp_path, igloo_ko_isf):
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab", verify=True), [False])
    assert [c.op for c in cmds] == [hop.HYPER_OP_WRITE]
    assert n == 0 and m._deferred == []


# --- through portal.wrap -------------------------------------------------------

class _HopWithWriteLast:
    """The ISF's HYPER_OP enum, plus HYPER_OP_WRITE_LAST if it has none."""

    def __init__(self, hop):
        self._hop = hop
        try:
            self.HYPER_OP_WRITE_LAST = hop.HYPER_OP_WRITE_LAST
        except (AttributeError, KeyError):
            self.HYPER_OP_WRITE_LAST = 0x7FFF

    def __getattr__(self, name):
        return getattr(self._hop, name)


def _portal(tmp_path, isf, m, monkeypatch):
    lp = load_pyplugin(PORTAL, outdir=tmp_path / "portal", real_isf=isf, call_init=False)
    p = lp.plugin
    regs = {"memregion": 0x5000, "op": 0}
    p.panda = SimpleNamespace(arch=SimpleNamespace(
        call_conventions={"syscall": [None, None, None, "memregion", "op"]},
        get_reg=lambda cpu, reg: regs[reg]))
    p._get_cpu = lambda: None
    p._pending_interrupts = False
    p.regions_size = 4072
    p.bounce_addr = 0                   # no guest bounce buffer
    sent = []
    p._write_portalcmd = lambda cpum, cmd: sent.append((cmd.op, cmd.addr, cmd.data))
    g = type(p).wrap.__globals__
    hop = _HopWithWriteLast(g["hop"])
    monkeypatch.setitem(g, "hop", hop)
    monkeypatch.setitem(g, "plugins", SimpleNamespace(mem=m))
    return p, regs, hop, sent


def test_write_ending_the_call_is_last_and_unreported(tmp_path, igloo_ko_isf, monkeypatch):
    # The C4 case: the handler's only user write is sent with the end of the
    # call. Nothing comes back, so the handler's count is the queued length;
    # a fault there is reported to the guest caller (-EFAULT on a direct
    # trampoline), never to the host.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        return (yield from m.write_bytes(USER, b"ab"))

    assert p.wrap(handler)() == 2
    assert sent == [(hop.HYPER_OP_WRITE_LAST, USER, b"ab")]
    assert m._deferred is None          # the portal restored it


def test_flush_in_a_handler_gets_the_refusal(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        n = yield from m.write_bytes(USER, b"ab")
        refused = yield from m.flush_deferred()
        return n, refused

    w = p.wrap(handler)
    assert w() is None
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == (2, 2)
    assert m.deferred_write_failures == 1
    assert sent[-1][0] == hop.HYPER_OP_NONE


def test_queue_sent_before_the_next_op_is_checked_and_the_handlers_write_answered(
        tmp_path, igloo_ko_isf, monkeypatch):
    # A queued user write goes out ahead of the handler's next guest op, here
    # an unqueued write (explicit pid). Both are refused: the queued one is
    # counted by the portal, the handler's own gets its 0.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        a = yield from m.write_bytes(USER, b"ab")
        b = yield from m.write_bytes(USER + 8, b"cd", pid=7)
        return a, b

    w = p.wrap(handler)
    w()
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    w()                                 # reply to the queued write
    assert m.deferred_write_failures == 1
    assert sent[-1] == (hop.HYPER_OP_WRITE, USER + 8, b"cd")
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == (2, 0)                # reply to the handler's own write


def test_several_queued_writes_end_with_one_write_last(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        yield from m.write_bytes(USER, b"ab")
        yield from m.write_bytes(USER + 8, b"cd")
        return "done"

    w = p.wrap(handler)
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == "done"
    assert [s[0] for s in sent] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_WRITE_LAST]
    assert m.deferred_write_failures == 1


def test_a_probe_context_handler_does_not_defer(tmp_path, igloo_ko_isf, monkeypatch):
    # kprobes wraps its handlers with defer_user_writes=False: in probe
    # context a write that needs a fault fails, and the handler gets that.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        return (yield from m.write_bytes(USER, b"ab"))

    w = p.wrap(handler, defer_user_writes=False)
    assert w() is None
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == 0
