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
* the write that ends the call (WRITE_LAST) gets no reply at all;
* a handler wrapped with ``defer_user_writes=False`` (kprobes: probe context)
  never queues, so every write, partial ones included, gets its real result.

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
    p.mask = 0xFFFFFFFFFFFFFFFF          # read by _report_failure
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
    # a fault there never reaches the host (once igloo_driver#123 is in, a
    # direct trampoline returns -EFAULT to the guest caller for it).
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
    # an unqueued write (verify=True). Both are refused: the queued one is
    # counted by the portal, the handler's own gets its 0.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        a = yield from m.write_bytes(USER, b"ab")
        b = yield from m.write_bytes(USER + 8, b"cd", verify=True)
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


# --- more of mem alone -------------------------------------------------------

def test_note_deferred_write_failed_counts_and_warns(tmp_path, igloo_ko_isf):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    seen = []
    m.logger = SimpleNamespace(warning=seen.append)
    m.note_deferred_write_failed(USER, 5)
    m.note_deferred_write_failed(USER + 8, 1)
    assert m.deferred_write_failures == 2
    assert len(seen) == 2 and f"{USER:#x}" in seen[0] and "5 bytes" in seen[0]
    # The counter is per instance; the class default stays 0 for a Mem built
    # without __init__.
    assert type(m).deferred_write_failures == 0


def test_queued_large_write_is_queued_whole(tmp_path, igloo_ko_isf):
    # The portal splits it into regions (or hands it over in the bounce
    # buffer); write_bytes queues it as one item.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m._deferred = []
    data = bytes(range(256)) * 40       # 10240 bytes: three 4072-byte regions
    cmds, n = _drive(m.write_bytes(USER, data))
    assert (cmds, n) == ([], len(data))
    assert m._deferred == [(USER, data)]


def test_flush_stops_a_large_write_at_its_first_refused_region(tmp_path, igloo_ko_isf):
    # Like an unqueued write: the region after the refused one is not sent,
    # and everything from the refused region on counts as not written. The
    # next queued write still goes out.
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m._deferred = [(USER, b"x" * 10240), (USER + 0x10000, b"ab")]
    failed = []
    m.note_deferred_write_failed = lambda a, n: failed.append((a, n))
    cmds, refused = _drive(m.flush_deferred(), [True, False, True])
    assert [(c.op, c.addr, c.size) for c in cmds] == [
        (hop.HYPER_OP_WRITE, USER, 4072),
        (hop.HYPER_OP_WRITE, USER + 4072, 4072),
        (hop.HYPER_OP_WRITE, USER + 0x10000, 2),
    ]
    assert refused == 10240 - 4072
    assert failed == [(USER + 4072, 10240 - 4072)]
    assert m._deferred == []


def test_flush_of_a_large_write_that_lands(tmp_path, igloo_ko_isf):
    m, hop = _mem(tmp_path, igloo_ko_isf)
    data = bytes(range(256)) * 40
    m._deferred = [(USER, data)]
    cmds, refused = _drive(m.flush_deferred(), [True, True, True])
    assert [c.size for c in cmds] == [4072, 4072, 2096]
    assert b"".join(c.data for c in cmds) == data
    assert refused == 0 and m.deferred_write_failures == 0


def test_flush_counts_no_reply_as_written(tmp_path, igloo_ko_isf):
    # None is what a generator gets outside portal.wrap (or from an old
    # portal): there is no result, so nothing is reported as refused.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m._deferred = [(USER, b"ab"), (USER + 8, b"cd")]
    cmds, refused = _drive(m.flush_deferred(), [None, None])
    assert len(cmds) == 2 and refused == 0
    assert m.deferred_write_failures == 0


def test_flush_with_no_queue_at_all_is_zero(tmp_path, igloo_ko_isf):
    # _deferred is None outside a deferring handler (e.g. a kprobe handler).
    m, _ = _mem(tmp_path, igloo_ko_isf)
    assert m._deferred is None
    assert _drive(m.flush_deferred()) == ([], 0)


def test_a_reads_flush_counts_a_refusal_and_the_read_still_happens(tmp_path, igloo_ko_isf):
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m.try_panda = False
    m._deferred = [(USER, b"ab")]
    cmds, data = _drive(m.read_bytes(USER, 2), [False, b"zz"])
    assert [c.op for c in cmds] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_READ]
    assert data == b"zz"
    assert m.deferred_write_failures == 1


def test_verify_is_not_queued_and_reports_a_full_write(tmp_path, igloo_ko_isf):
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m.try_panda = False
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab", verify=True), [True, b"ab"])
    assert [c.op for c in cmds] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_READ]
    assert n == 2 and m._deferred == []


def test_verify_multi_chunk_partial_write_while_deferring(tmp_path, igloo_ko_isf):
    # verify inside a deferring handler: chunks are sent one by one, the
    # write stops at the refused second chunk, and only the first chunk is
    # read back.
    m, hop = _mem(tmp_path, igloo_ko_isf)
    m.try_panda = False
    m._deferred = []
    data = b"y" * 10240
    cmds, n = _drive(m.write_bytes(USER, data, verify=True),
                     [True, False, b"y" * 4072])
    assert [(c.op, c.addr) for c in cmds] == [
        (hop.HYPER_OP_WRITE, USER),
        (hop.HYPER_OP_WRITE, USER + 4072),
        (hop.HYPER_OP_READ, USER),
    ]
    assert n == 4072 and m._deferred == []


# --- more through portal.wrap --------------------------------------------------

def test_queued_writes_that_all_land_report_nothing(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        a = yield from m.write_bytes(USER, b"ab")
        b = yield from m.write_bytes(USER + 8, b"cd")
        refused = yield from m.flush_deferred()
        return a, b, refused

    w = p.wrap(handler)
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    assert w() is None
    assert w() == (2, 2, 0)
    assert [s[:2] for s in sent] == [(hop.HYPER_OP_WRITE, USER),
                                     (hop.HYPER_OP_WRITE, USER + 8),
                                     (hop.HYPER_OP_NONE, 0)]
    assert m.deferred_write_failures == 0


def test_every_queued_write_but_the_last_is_checked(tmp_path, igloo_ko_isf, monkeypatch):
    # Three queued writes at the end of the call: the first two go out as
    # WRITE and their replies are checked (both refused here), the third is
    # WRITE_LAST. The handler's return value is given only with the last one.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        for i in range(3):
            yield from m.write_bytes(USER + 8 * i, b"%d" % i)
        return "done"

    w = p.wrap(handler)
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() is None
    assert w() == "done"
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"0"),
                    (hop.HYPER_OP_WRITE, USER + 8, b"1"),
                    (hop.HYPER_OP_WRITE_LAST, USER + 16, b"2")]
    assert m.deferred_write_failures == 2


def test_inflight_replies_are_tracked_per_region(tmp_path, igloo_ko_isf, monkeypatch):
    # Two CPUs (portal regions) each have a queued write in flight. A refusal
    # on one must be charged to that region's write only.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    failed = []
    monkeypatch.setattr(m, "note_deferred_write_failed",
                        lambda a, n: failed.append(a))

    def handler(addr):
        yield from m.write_bytes(addr, b"ab")
        yield from m.write_bytes(addr + 8, b"cd")
        return addr

    w = p.wrap(handler)
    A, B = 0x5000, 0x6000
    regs["memregion"] = A
    w(USER)                             # region A: first write out
    regs["memregion"] = B
    w(USER + 0x100)                     # region B: first write out
    regs["memregion"], regs["op"] = A, hop.HYPER_RESP_WRITE_OK
    assert w(USER) == USER              # A's reply: OK, WRITE_LAST goes out
    regs["memregion"], regs["op"] = B, hop.HYPER_RESP_WRITE_FAIL
    assert w(USER + 0x100) == USER + 0x100
    assert failed == [USER + 0x100]


def test_queued_writes_go_out_before_the_handlers_next_read(tmp_path, igloo_ko_isf, monkeypatch):
    # A handler that queues a write and then issues some other guest op (here
    # a raw READ, as kffi/osi helpers do): the queued write is sent first, its
    # reply is not given to the handler, and the read's reply is.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    PortalCmd = type(p).wrap.__globals__["PortalCmd"]
    p._read_memregion_state_and_data = lambda cpum: (None, None, b"RD")

    def handler():
        yield from m.write_bytes(USER, b"ab")
        got = yield PortalCmd(hop.HYPER_OP_READ, KERNEL, 2, None)
        return got

    w = p.wrap(handler)
    assert w() is None
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() is None                  # reply to the queued write
    assert sent[-1][:2] == (hop.HYPER_OP_READ, KERNEL)
    assert m.deferred_write_failures == 1
    regs["op"] = hop.HYPER_RESP_READ_OK
    assert w() == b"RD"


def test_verify_write_behind_a_queued_write_keeps_order_and_gets_its_result(
        tmp_path, igloo_ko_isf, monkeypatch):
    # Flush ordering: a queued write to an address, then a verify write to the
    # same address. The queued one must reach the guest first, or it would
    # overwrite the newer data; the verify write gets its own real result.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m.try_panda = False
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    p._read_memregion_state_and_data = lambda cpum: (None, None, b"NE")

    def handler():
        yield from m.write_bytes(USER, b"OL")
        return (yield from m.write_bytes(USER, b"NE", verify=True))

    w = p.wrap(handler)
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    w()                                 # queued OL acknowledged; NE goes out
    w()                                 # NE acknowledged; read-back goes out
    regs["op"] = hop.HYPER_RESP_READ_OK
    assert w() == 2
    assert [s[:3] for s in sent[:3]] == [(hop.HYPER_OP_WRITE, USER, b"OL"),
                                         (hop.HYPER_OP_WRITE, USER, b"NE"),
                                         (hop.HYPER_OP_READ, USER, None)]


def test_a_handler_error_drops_the_queue(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    errors = []
    p.logger = SimpleNamespace(error=lambda *a: errors.append(a),
                               debug=lambda *a: None)

    def handler():
        yield from m.write_bytes(USER, b"ab")
        raise RuntimeError("boom")

    w = p.wrap(handler)
    try:
        w()
    except RuntimeError:
        pass
    else:
        raise AssertionError("the handler's error was swallowed")
    assert [s[0] for s in sent] == [hop.HYPER_OP_NONE]
    assert any("dropping 1 deferred" in str(e[0] % e[1:]) for e in errors)
    # write_bytes had counted it as written; the drop is a failure.
    assert m._deferred is None and m.deferred_write_failures == 1


# --- the no-defer (probe-context) path ----------------------------------------

def test_a_probe_context_handler_gets_each_writes_own_result(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    queues = []

    def handler():
        queues.append(m._deferred)
        a = yield from m.write_bytes(USER, b"ab")
        b = yield from m.write_bytes(USER + 8, b"cd")
        return a, b

    w = p.wrap(handler, defer_user_writes=False)
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    assert w() == (0, 2)
    assert queues == [None]             # write_bytes never saw a queue
    # Plain WRITEs answered one at a time, then the ordinary end of the call;
    # never WRITE_LAST.
    assert [s[0] for s in sent] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_WRITE,
                                    hop.HYPER_OP_NONE]
    # The refusal went to the handler, not to the deferred-failure counter.
    assert m.deferred_write_failures == 0


def test_a_probe_context_handlers_partial_multi_chunk_write(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def handler():
        return (yield from m.write_bytes(USER, b"z" * 10240))

    w = p.wrap(handler, defer_user_writes=False)
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == 4072                  # the second chunk was refused
    assert [(s[0], s[1]) for s in sent] == [(hop.HYPER_OP_WRITE, USER),
                                            (hop.HYPER_OP_WRITE, USER + 4072),
                                            (hop.HYPER_OP_NONE, 0)]


def test_a_probe_context_handlers_read_sends_no_flush(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    m.try_panda = False
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    p._read_memregion_state_and_data = lambda cpum: (None, None, b"ab")

    def handler():
        yield from m.write_bytes(USER, b"ab")
        return (yield from m.read_bytes(USER, 2))

    w = p.wrap(handler, defer_user_writes=False)
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    w()
    regs["op"] = hop.HYPER_RESP_READ_OK
    assert w() == b"ab"
    assert [s[0] for s in sent] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_READ,
                                    hop.HYPER_OP_NONE]


def test_a_deferring_and_a_probe_context_wrapper_do_not_share_a_queue(
        tmp_path, igloo_ko_isf, monkeypatch):
    # The same portal wraps a syscall-style handler (defers) and a kprobe
    # handler (does not). The kprobe handler runs between two of the other's
    # calls on another region; it must neither see nor send the other's queue.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)

    def deferring():
        yield from m.write_bytes(USER, b"ab")
        yield from m.write_bytes(USER + 8, b"cd")
        return "d"

    def probe():
        return (yield from m.write_bytes(USER + 0x100, b"kp"))

    wd = p.wrap(deferring)
    wp = p.wrap(probe, defer_user_writes=False)
    regs["memregion"] = 0x5000
    wd()                                # first queued write out
    regs["memregion"] = 0x6000
    wp()
    assert sent[-1] == (hop.HYPER_OP_WRITE, USER + 0x100, b"kp")
    assert m._deferred is None
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    assert wp() == 2
    regs["memregion"] = 0x5000
    assert wd() == "d"
    assert sent[-1] == (hop.HYPER_OP_WRITE_LAST, USER + 8, b"cd")
    assert m.deferred_write_failures == 0


def test_without_write_last_in_the_driver_nothing_is_deferred(tmp_path, igloo_ko_isf, monkeypatch):
    # An older driver: the default wrap behaves like defer_user_writes=False.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    old = SimpleNamespace(**{k: getattr(hop, k) for k in dir(hop._hop)
                             if k.startswith("HYPER_") and k != "HYPER_OP_WRITE_LAST"})
    monkeypatch.setitem(type(p).wrap.__globals__, "hop", old)

    def handler():
        return (yield from m.write_bytes(USER, b"ab"))

    w = p.wrap(handler)
    w()
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == 0


# --- kprobes ---------------------------------------------------------------------

KPROBES = str(REPO_ROOT / "pyplugins" / "apis" / "kprobes.py")
UPROBES = str(REPO_ROOT / "pyplugins" / "apis" / "uprobes.py")
SYSCALLS = str(REPO_ROOT / "pyplugins" / "apis" / "syscalls.py")


def _wrap_calls(path, tmp_path, isf):
    lp = load_pyplugin(path, outdir=tmp_path, real_isf=isf)
    return [kw for name, _, kw in lp.calls if name == "plugins.portal.wrap"]


def test_kprobes_wraps_its_handler_without_deferral(tmp_path, igloo_ko_isf):
    assert _wrap_calls(KPROBES, tmp_path / "k", igloo_ko_isf) == [
        {"defer_user_writes": False}]


def test_process_context_handlers_keep_deferral(tmp_path, igloo_ko_isf):
    # uprobes and syscalls run in the task's own context, where a user write
    # can fault; they keep the default.
    assert _wrap_calls(UPROBES, tmp_path / "u", igloo_ko_isf) == [{}]
    assert _wrap_calls(SYSCALLS, tmp_path / "s", igloo_ko_isf) == [{}]


def test_a_kprobe_handlers_refused_write_reaches_it(tmp_path, igloo_ko_isf, monkeypatch):
    # The real Kprobes._kprobe_event, wrapped by the real portal through
    # Kprobes.__init__, with a driver that has WRITE_LAST: an entry handler's
    # user write is sent at once and its refusal comes back as 0.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    p.register_interrupt_handler = lambda name, fn: None
    lp = load_pyplugin(KPROBES, outdir=tmp_path / "kp", real_isf=igloo_ko_isf,
                       doubles={"portal": p, "mem": m})
    kp = lp.plugin
    g = type(kp)._kprobe_event.__globals__
    sce = SimpleNamespace(id=7, regs=SimpleNamespace(address=KERNEL), tgid=1, tid=1)
    monkeypatch.setitem(g, "plugins", SimpleNamespace(
        kffi=SimpleNamespace(read_type_panda=lambda cpu, addr, t: sce if t == "portal_event" else b"R"),
        mem=m))
    monkeypatch.setitem(g, "get_pt_regs_wrapper", lambda panda, raw: raw)
    kp.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda *a, **k: 0))
    got = []

    def on_hit(regs, is_enter):
        got.append((yield from m.write_bytes(USER, b"KP")))
        got.append(m._deferred)

    kp._hooks[7] = (on_hit, False, True, on_hit, kp._analyze_signature(on_hit))
    kp._kprobe_event(None, True)
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"KP")]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    kp._kprobe_event(None, True)
    assert got == [0, None]
    assert [s[0] for s in sent] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_NONE]
    assert m.deferred_write_failures == 0


# --- a refused region of a large queued write, through portal.wrap -------------

def test_a_refused_region_stops_the_rest_of_that_queued_write(tmp_path, igloo_ko_isf, monkeypatch):
    # Queued: a 10240-byte write (3 regions), then a 2-byte one, then the
    # handler's own read. The large write's first region is refused: its
    # other two regions are not sent, the failure covers all 10240 bytes, and
    # the next queued write and the read still go out.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    PortalCmd = type(p).wrap.__globals__["PortalCmd"]
    p._read_memregion_state_and_data = lambda cpum: (None, None, b"RD")
    failed = []
    m.note_deferred_write_failed = lambda a, n: failed.append((a, n))

    def handler():
        yield from m.write_bytes(USER, b"x" * 10240)
        yield from m.write_bytes(USER + 0x10000, b"ab")
        return (yield PortalCmd(hop.HYPER_OP_READ, KERNEL, 2, None))

    w = p.wrap(handler)
    assert w() is None
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() is None
    assert failed == [(USER, 10240)]
    assert sent[-1][:2] == (hop.HYPER_OP_WRITE, USER + 0x10000)
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    assert w() is None
    assert sent[-1][:2] == (hop.HYPER_OP_READ, KERNEL)
    regs["op"] = hop.HYPER_RESP_READ_OK
    assert w() == b"RD"
    assert [s[1] for s in sent[:3]] == [USER, USER + 0x10000, KERNEL]


def test_a_refused_region_of_the_final_write_ends_the_call_without_the_rest(
        tmp_path, igloo_ko_isf, monkeypatch):
    # The last queued write is large: its regions go out as WRITE, WRITE and
    # finally WRITE_LAST. If the first region is refused, the rest is not
    # sent; the call ends with a plain NONE and the handler's return value.
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    failed = []
    m.note_deferred_write_failed = lambda a, n: failed.append((a, n))

    def handler():
        yield from m.write_bytes(USER, b"x" * 10240)
        return "done"

    w = p.wrap(handler)
    assert w() is None
    assert sent == [(hop.HYPER_OP_WRITE, USER, b"x" * 4072)]
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == "done"
    assert [s[0] for s in sent] == [hop.HYPER_OP_WRITE, hop.HYPER_OP_NONE]
    assert failed == [(USER, 10240)]


def test_a_refused_last_but_one_region_skips_only_that_writes_tail(
        tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    failed = []
    m.note_deferred_write_failed = lambda a, n: failed.append((a, n))

    def handler():
        yield from m.write_bytes(USER, b"x" * 10240)
        yield from m.write_bytes(USER + 0x10000, b"ab")
        return "done"

    w = p.wrap(handler)
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    w()                                 # region 1 ok; region 2 out
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    w()                                 # region 2 refused: region 3 skipped
    assert failed == [(USER + 4072, 10240 - 4072)]
    assert sent[-1] == (hop.HYPER_OP_WRITE_LAST, USER + 0x10000, b"ab")


def test_an_error_noting_a_refusal_does_not_strand_the_queue(tmp_path, igloo_ko_isf, monkeypatch):
    m, _ = _mem(tmp_path, igloo_ko_isf)
    p, regs, hop, sent = _portal(tmp_path, igloo_ko_isf, m, monkeypatch)
    errors = []
    p.logger = SimpleNamespace(error=errors.append, debug=lambda *a: None)

    def boom(a, n):
        raise RuntimeError("log handler broke")
    m.note_deferred_write_failed = boom

    def handler():
        yield from m.write_bytes(USER, b"ab")
        yield from m.write_bytes(USER + 8, b"cd")
        return "done"

    w = p.wrap(handler)
    w()
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert w() == "done"
    assert sent[-1][0] == hop.HYPER_OP_WRITE_LAST
    assert errors and "log handler broke" in errors[0]
    # The next call on this region starts the handler afresh.
    assert w() is None
    assert sent[-1] == (hop.HYPER_OP_WRITE, USER, b"ab")


KFFI = str(REPO_ROOT / "pyplugins" / "apis" / "kffi.py")


def test_kffi_trampoline_handler_is_wrapped_without_deferral(tmp_path, igloo_ko_isf):
    # A trampoline can be hit in atomic context, like a kprobe.
    lp = load_pyplugin(KFFI, outdir=tmp_path / "kffi", real_isf=igloo_ko_isf, call_init=False)
    # The lazy trampoline setup imports hyper.consts; loading a plugin that
    # imports it at module level has the harness build it.
    load_pyplugin(KPROBES, outdir=tmp_path / "kp", real_isf=igloo_ko_isf, call_init=False)
    lp.plugin.tramp_init = False
    lp.plugin._KFFI__init_tramp_functionality()
    assert [kw for name, _, kw in lp.calls if name == "plugins.portal.wrap"] == [
        {"defer_user_writes": False}]
