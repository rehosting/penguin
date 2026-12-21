"""Deterministic log ring transport tests: no QEMU, guest, wall-clock sleeps
or native libraries. A fake machine holds the control array and the rings in
a bytearray and fires the host timer by hand."""

import importlib.util
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

# Avoid importing apis.__init__ (loads runtime plugins).
spec = importlib.util.spec_from_file_location(
    "log_ring", Path(__file__).resolve().parents[2] / "pyplugins/apis/log_ring.py"
)
lr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lr)
MS = 1_000_000
MASK = 0xFFFFFFFF


def record(seq, typ=lr.REC_SYSCALL, body=b""):
    return lr.HDR.pack(lr.REC_MAGIC_VER, typ, 32 + len(body), seq, seq * 100, 3, 7) + body


class Machine:
    """Byte-addressed RAM, two CPUs, fake CFFI and a manually fired timer."""

    NULL = None
    new = staticmethod(lambda typ, n: bytearray(n))
    buffer = staticmethod(lambda buf, n: buf)
    from_buffer = staticmethod(memoryview)
    callback = staticmethod(lambda typ, fn: fn)

    def __init__(self, endian="<", mode="host", flags=0):
        self.now = 123_456
        self.due = None
        self.ram = bytearray(1024)
        self.snapshots = 0
        self.r = r = lr.LogRing(None, Mock(), endian)
        r._ffi = r._lib = self
        r.configured(lr.MODES[mode], 2, 64, 128, 256, flags)
        r.seqs = []
        self.received = []
        r.consumers[lr.REC_SYSCALL] = lambda rs: self.received.extend(x.seq for x in rs)
        for cpu in range(2):
            r._ctl.pack_into(self.ram, self.ctl(cpu), 0, 0, 0, 256, self.data(cpu), 0, 0, 0, 0, 0)

    def ctl(self, cpu):
        return 128 + cpu * 64

    def data(self, cpu):
        return 512 + cpu * 256

    def head(self, cpu):
        return self.r._ctl.unpack_from(self.ram, self.ctl(cpu))[0]

    def write(self, cpu, pos, buf):
        for i, byte in enumerate(buf):
            self.ram[self.data(cpu) + ((pos + i) & 255)] = byte

    def publish(self, cpu, buf, dropped=0):
        """Append raw bytes and move head past them."""
        pos = self.ctl(cpu)
        head, tail = self.r._ctl.unpack_from(self.ram, pos)[:2]
        assert ((head - tail) & MASK) + len(buf) <= 256
        self.write(cpu, head, buf)
        struct.pack_into(self.r.e + "III", self.ram, pos, (head + len(buf)) & MASK, tail, dropped)

    def append(self, cpu, *recs):
        """Append whole records, each followed by its commit word, as a
        driver with F_COMMIT does."""
        pos = self.head(cpu)
        buf = b""
        for rec in recs:
            buf += rec + lr.commit_word(pos + len(buf), rec)
        self.publish(cpu, buf)

    def cpu_physical_memory_read(self, addr, buf, n):
        if addr == self.ctl(0) and buf is self.r._cbuf:
            assert self.r.lock.locked()
            self.snapshots += 1
        buf[:] = self.ram[addr:addr + n]

    def cpu_physical_memory_write(self, addr, buf, n):
        self.ram[addr:addr + n] = buf

    def qemu_clock_get_ns(self, kind):
        assert kind == 0
        return self.now

    def timer_init_full(self, timer, group, kind, scale, attrs, cb, opaque):
        self.cb = cb
        self.scale = scale

    def timer_mod(self, timer, due):
        self.due = due * self.scale

    def timer_del(self, timer):
        self.due = None

    def fire(self, late=0):
        self.now = self.due + late
        self.cb(None)
        self.r.logger.error.assert_not_called()


@pytest.fixture
def clock(monkeypatch):
    def install(m):
        monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=lambda: m.now,
                                                        perf_counter_ns=lambda: m.now))
        return m
    return install


@pytest.fixture
def m(clock):
    machine = clock(Machine())
    machine.r.start_timer(10)
    return machine


def _ordered(m):
    """A ring configured by a driver that stamps seqs at reserve time."""
    m.r.configured(m.r.mode, 2, 64, 128, 256, lr.F_SEQ_AT_RESERVE)
    return m


def _direct(ring, monkeypatch, *seqs):
    buf = b"".join(record(seq) for seq in seqs)
    args = (None, 512, len(buf), 0, 0)
    ring.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: buf)
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    ring.on_records_hypercall(None)


# ---- framing, wrap, merge ----

@pytest.mark.parametrize("endian", ["<", ">"])
def test_wrap_native_control_le_records_and_cross_cpu_merge(endian):
    m = Machine(endian)
    struct.pack_into(endian + "II", m.ram, m.ctl(0), 2**32 - 8, 2**32 - 8)
    m.publish(0, record(3) + record(1))
    m.publish(1, record(2))
    assert m.r.drain("doorbell") == 3
    assert m.received == [1, 2, 3]
    assert [c["tail"] for c in m.r.read_ctl()] == [56, 32]
    assert m.r.drain("exit") == 0
    assert m.r.stats["empty_exit_fast"] == 1
    assert m.snapshots == 2


def test_successive_holes_share_deadline_but_new_suffix_waits(m):
    r = m.r
    m.publish(0, record(2) + record(4) + record(6))
    r.drain("exit")
    m.now += 9 * MS - 1
    m.publish(1, record(1) + record(8))
    r.drain("exit")
    assert m.received == [1, 2]
    m.now += 1
    r.drain("exit")  # unchanged ctl must not hide expired gaps
    assert m.received == [1, 2, 4, 6]
    assert r.stats["gap_seqs_skipped"] == 2
    m.publish(0, record(5) + record(3) + record(7))
    r.drain("exit")
    assert m.received == [1, 2, 4, 6, 3, 5, 7, 8]
    assert r.stats["late"] == 2
    assert r.summary()["seq_missing"] == r.summary()["seq_dupes"] == 0


def test_unrelated_drop_cannot_release_uncommitted_prefix(m):
    r = m.r
    # CPU 1 is still writing seq 1. CPU 0 has committed 2, dropped 3.
    m.publish(0, record(2), dropped=1)
    r.drain("exit")
    assert not m.received and r.stats["dropped"] == 1
    m.now += MS
    m.publish(1, record(1) + record(4))
    r.drain("doorbell")
    assert m.received == [1, 2] and r.stats["late"] == 0
    assert r.stats["gaps_skipped"] == 0
    m.fire()
    assert m.received == [1, 2, 4]
    assert r.stats["gap_seqs_skipped"] == r.summary()["seq_missing"] == 1


def test_drop_only_exit_u32_wrap_and_independent_gap_expiry(m):
    r = m.r
    r.on_loss = Mock()
    r.drop_reported[0] = MASK
    r.drop_reported[1] = 0x7FFFFFFF
    m.publish(0, record(3), MASK)
    m.publish(1, b"", 0x7FFFFFFF)
    r.drain("exit")
    assert not m.received
    m.publish(0, b"", 0)
    m.publish(1, b"", 0x80000000)
    r.drain("exit")
    assert not m.received and r.stats["dropped"] == 2
    m.publish(0, record(6), 1)
    r.drain("exit")
    m.fire()
    assert m.received == [3, 6]
    assert r.stats["dropped"] == 3
    assert r.stats["gaps_skipped"] == 2 and r.stats["gap_seqs_skipped"] == 4
    assert [c.args for c in r.on_loss.call_args_list] == [("ring_full", 0, 1), ("ring_full", 1, 1),
                                                          ("ring_full", 0, 1)]


def test_shutdown_merges_held_unread_and_drops_once(m):
    r = m.r
    m.publish(1, record(4))
    r.drain("exit")
    m.publish(0, record(1) + record(5), 1)
    r.final_drain()
    r.final_drain()
    m.cb(None)  # stale timer cannot rearm
    assert m.due is None and not r.held
    assert m.received == [1, 4, 5]
    assert r.stats["final_records"] == 3
    assert r.stats["gap_seqs_skipped"] == 2 and r.stats["dropped"] == 1
    assert all(c["tail"] == c["head"] for c in r.stats["ctl_final"])
    assert r.drain("exit") == r.drain("final") == 0


def test_guest_shutdown_does_not_hold_for_missing_prefix():
    m = Machine(mode="guest")
    m.publish(0, record(9))
    m.publish(1, record(7))
    m.r.final_drain()
    assert m.received == [7, 9]


def test_exec_and_syscall_types_keep_sequence_order():
    machine = Machine()
    machine.r.consumers[lr.REC_EXEC] = machine.r.consumers[lr.REC_SYSCALL]
    machine.publish(0, record(1) + record(2, lr.REC_EXEC) + record(3))
    machine.r.final_drain()
    assert machine.received == [1, 2, 3]


def test_a_failing_consumer_is_a_loss_not_a_stall(m):
    m.r.on_loss = Mock()
    m.r.consumers[lr.REC_EXEC] = Mock(side_effect=RuntimeError("boom"))
    m.publish(0, record(1) + record(2, lr.REC_EXEC) + record(3))
    m.r.drain("doorbell")
    assert m.received == [1, 3]
    m.r.on_loss.assert_called_once_with("consumer_failed", -1, 1)
    m.r.logger.exception.assert_called_once()


def test_unclaimed_type_is_a_loss(m):
    m.r.on_loss = Mock()
    m.publish(0, record(1, typ=77))
    m.r.drain("doorbell")
    m.r.on_loss.assert_called_once_with("unclaimed", -1, 1)


def test_test_record_checksum_and_truncated_header(m):
    good = lr.TEST_FIXED.pack(0, 0, 1, 2) + struct.pack("<II", 1, 0)
    m.publish(0, record(1, lr.REC_TEST, good) + record(2, lr.REC_TEST, good) + b"short")
    m.fire()
    assert m.r.stats["test_records"] == 2
    assert m.r.stats["test_bad"] == 1
    assert m.r.bad == ["5 trailing bytes"]
    assert m.r.stats["framing_errors"] == 1
    # Tail stops at the last whole record; the rest is retried, then
    # skipped and counted at the final drain.
    assert m.r.read_ctl()[0]["tail"] == 2 * (32 + len(good))
    assert m.r.stats["unparsed_retries"] == 1
    m.r.final_drain()
    assert m.r.stats["skipped_bytes"] == 5 and m.r.stats["skipped_regions"] == 1
    assert m.r.read_ctl()[0]["tail"] == m.r.read_ctl()[0]["head"]


# ---- the timer: the time bound ----

@pytest.mark.parametrize("ms", [10, 50, 100])
def test_timer_idle_burst_busy_skip_and_cadence(m, ms):
    r = m.r
    r.stop_timer()
    r.start_timer(ms)
    t = ms * MS
    assert m.due == m.now + t and r.gap_ns == t * 9 // 10
    m.fire()
    m.publish(1, record(1))
    with r.lock:
        m.fire()
    assert r.stats["timer_skipped_busy"] == 1
    m.fire()
    assert m.received == [1]
    # Missed ticks are skipped, not replayed.
    m.publish(0, record(2))
    due = m.due
    m.fire(late=t + 1)
    assert m.due == due + 2 * t
    assert m.received == [1, 2]
    assert r.summary()["timer"] == {"period_ms": ms, "fires": 4, "empty": 1}


def test_timer_disabled_no_indefinite_hold():
    m = Machine()
    m.r.start_timer(0)
    assert m.r._timer is None and m.r.gap_ns == 0
    m.publish(1, record(2))
    m.r.drain("exit")
    assert m.received == [2]


def test_timer_releases_a_held_record_within_two_periods(m):
    m.fire()
    m.publish(0, record(2))
    m.fire()          # read, held behind seq 1
    assert not m.received
    m.fire(late=1)    # one period later: the gap has expired
    assert m.received == [2]


def test_guest_gap_expires_after_one_period_without_reading_rings(clock):
    """The guest's timer rings only while its rings hold data, so an idle
    guest cannot release a record held behind a gap; the host tick does."""
    m = clock(Machine(mode="guest"))
    r = m.r
    r.start_timer(10)
    m.publish(0, record(2))
    r.drain("guest_timer")
    assert not m.received and r.held
    snapshots = m.snapshots
    m.fire()  # one period after the read: the gap has expired
    assert m.received == [2] and not r.held
    assert r.stats["gaps_skipped"] == 1 and r.stats["gap_seqs_skipped"] == 1
    assert m.snapshots == snapshots  # the host tick never reads the rings
    m.fire()
    assert r.summary()["timer"]["empty"] == 1


def test_guest_gap_expiry_skips_busy_and_retries(clock):
    m = clock(Machine(mode="guest"))
    r = m.r
    r.start_timer(10)
    read = m.now
    m.publish(0, record(2))
    r.drain("guest_timer")
    with r.lock:
        m.fire()
    assert not m.received and r.stats["timer_skipped_busy"] == 1
    m.fire()
    assert m.received == [2] and m.now - read <= 2 * 10 * MS


def test_ring_timer_calls_on_tick(m):
    m.r.on_tick = Mock()
    m.fire()
    m.r.on_tick.assert_called_once_with()


# ---- direct records and live handlers: predecessors first ----

@pytest.mark.parametrize("finish", ["arrival", "timeout", "final"])
def test_sync_releases_committed_prefix_only(m, monkeypatch, finish):
    r = m.r
    r.next_seq = 10
    start = m.now
    m.publish(0, record(11) + record(13) + record(15))
    r.drain("exit")
    m.now += MS
    _direct(r, monkeypatch, 12)
    assert m.received == [11, 12] and r.next_seq == 10
    assert r.gap_since == start and r.stats["gap_seqs_skipped"] == 0
    m.now += MS
    _direct(r, monkeypatch, 14)
    assert m.received == [11, 12, 13, 14]
    assert r.stats["sync_prefix_records"] == r.stats["sync_overtakes"] == 2
    assert r.gap_since == start and r.stats["dropped"] == 0
    if finish == "arrival":
        m.publish(1, record(10))
        r.drain("exit")
    elif finish == "timeout":
        m.now = start + r.gap_ns
        r.drain("exit")
    else:
        r.final_drain()
    assert m.received == [11, 12, 13, 14] + ([10] if finish == "arrival" else []) + [15]
    assert r.next_seq == 16 and not r.held
    assert r.stats["gap_seqs_skipped"] == (0 if finish == "arrival" else 1)
    assert r.stats["late"] == r.summary()["seq_dupes"] == 0


def test_direct_batch_interleaves_committed_predecessors(m, monkeypatch):
    m.publish(0, record(2) + record(4) + record(6))
    _direct(m.r, monkeypatch, 5, 3)
    assert m.received == [2, 3, 4, 5]
    m.publish(1, record(1))
    m.r.drain("exit")
    assert m.received == [2, 3, 4, 5, 1, 6]
    assert not m.r.held and not m.r.stats["gap_seqs_skipped"]


def test_direct_records_without_a_ring_are_delivered_at_once(monkeypatch):
    ring = lr.LogRing(None, Mock(), "<")
    got = []
    ring.consumers[lr.REC_SYSCALL] = lambda rs: got.extend(r.seq for r in rs)
    _direct(ring, monkeypatch, 5, 3)
    assert got == [3, 5] and not ring.held


def test_live_exit_expedites_visible_prefix_without_spending_gaps(m):
    r = m.r
    m.publish(0, record(5) + record(2))
    r.drain("timer")
    start = r.gap_since
    m.now += MS
    m.publish(1, record(6))
    r.drain_live()
    r.drain_live()
    assert m.received == [2, 5, 6] and r.next_seq == 1 and r.gap_since == start
    assert r.stats["live_prefix_records"] == 3
    m.publish(0, record(1) + record(4) + record(3))
    r.drain("exit")
    assert m.received == [2, 5, 6, 1, 3, 4] and r.next_seq == 7
    assert not r.held and r.stats["gap_seqs_skipped"] == r.stats["late"] == 0


def test_guest_mode_drains_before_a_plain_hypercall(clock):
    m = clock(Machine(mode="guest"))
    m.publish(0, record(1))
    m.r.drain_live()  # pre-dispatch of a hypercall that is not a portal call
    assert m.received == [1]
    snapshots = m.snapshots
    m.r.drain_live()  # unchanged rings: one control read, nothing else
    assert m.snapshots == snapshots + 1 and m.r.stats["empty_exit_fast"] == 1


def test_guest_protocol_rejects_legacy_tail_owner():
    assert lr.MODES["guest"] == 3
    ring = lr.LogRing(None, Mock(), "<")
    with pytest.raises(ValueError, match="unsupported log ring mode"):
        ring.configured(1, 2, 64, 128, 256)
    assert not ring.ctl_pa


@pytest.mark.parametrize("endian", ["<", ">"])
def test_guest_doorbell_and_direct_share_host_tail(endian, monkeypatch):
    m = Machine(endian, mode="guest")
    m.r.start_timer(50)
    assert m.r._timer is not None  # gap expiry only
    m.publish(0, record(2))
    m.publish(1, record(1))
    assert m.r.drain("guest_timer") == 2
    assert m.received == [1, 2]
    m.publish(0, record(4))
    m.publish(1, record(3))
    _direct(m.r, monkeypatch, 5)
    assert m.received == [1, 2, 3, 4, 5]
    assert all(c["head"] == c["tail"] for c in m.r.read_ctl())
    assert m.r.drain("flush") == 0
    m.r.final_drain()
    assert m.received == [1, 2, 3, 4, 5]


def test_guest_doorbell_failed_second_read_leaves_both_tails(monkeypatch):
    m = Machine(mode="guest")
    m.publish(0, record(2))
    m.publish(1, record(1))
    read = m.r.phys_read
    with monkeypatch.context() as patch:
        patch.setattr(m.r, "phys_read", lambda addr, n: b"" if addr == m.data(1) else read(addr, n))
        with pytest.raises(ValueError, match="short physical ring read"):
            m.r.drain("flush")
    assert not m.received and all(c["tail"] == 0 for c in m.r.read_ctl())
    m.r.final_drain()
    assert m.received == [1, 2]


# ---- reading guest memory: fences, torn and stale bytes ----

def test_head_read_fenced_before_record_bytes(m):
    order = []
    read = m.cpu_physical_memory_read

    def logged(addr, buf, n):
        order.append("ctl" if buf is m.r._cbuf else f"data{(addr - 512) // 256}")
        read(addr, buf, n)

    m.cpu_physical_memory_read = logged
    m.r._rmb = lambda: order.append("fence")
    m.r.drain("doorbell")
    m.publish(0, record(1))
    m.publish(1, record(2))
    m.r.drain("doorbell")
    # Nothing to read: no fence. Otherwise one, after head, before any data.
    assert order == ["ctl", "ctl", "fence", "data0", "data1"]
    assert m.received == [1, 2]


@pytest.mark.parametrize("machine,libatomic", [("x86_64", True), ("aarch64", True), ("aarch64", False)])
def test_acquire_fence_on_each_host(monkeypatch, machine, libatomic):
    monkeypatch.setattr(lr.platform, "machine", lambda: machine)
    if not libatomic:
        def missing(name):
            raise OSError(name)
        monkeypatch.setattr(lr.ctypes, "CDLL", missing)
    lr._acquire_fence()()


@pytest.mark.parametrize("heals", [True, False])
def test_torn_record_never_consumed_unparsed(m, heals):
    """A reader that sees head before the bytes it covers keeps tail at the
    last whole record and retries; bytes that still fail are skipped and
    counted, never silently."""
    r = m.r
    m.publish(0, record(1) + record(2) + record(3))
    torn = m.data(0) + 32
    saved = bytes(m.ram[torn:torn + 2])
    m.ram[torn:torn + 2] = b"\0\0"
    r.drain("doorbell")
    assert m.received == [1]
    assert r.read_ctl()[0]["tail"] == 32
    assert r.stats["unparsed_retries"] == 1 and not r.stats["skipped_bytes"]
    assert r.stats["framing_errors"] == 1
    if heals:
        m.ram[torn:torn + 2] = saved
    r.drain("doorbell")
    ctl = r.read_ctl()[0]
    assert ctl["tail"] == ctl["head"] == 96
    if heals:
        assert m.received == [1, 2, 3] and not r.stats["skipped_bytes"]
        r.logger.error.assert_not_called()
    else:
        assert m.received == [1]
        assert r.stats["skipped_bytes"] == 64 and r.stats["skipped_regions"] == 1
        r.logger.error.assert_called_once()
        # The lost seqs are a gap like any other: the timer releases later ones.
        m.publish(0, record(4))
        r.drain("doorbell")
        r.logger.error.reset_mock()
        m.fire()
        m.fire()
        assert m.received == [1, 4] and r.stats["gap_seqs_skipped"] == 2


def test_exit_fast_path_still_retries_unparsed_bytes(m):
    m.publish(0, record(1) + record(2))
    m.ram[m.data(0) + 32:m.data(0) + 34] = b"\0\0"
    m.r.drain("exit")
    assert m.received == [1]
    m.ram[m.data(0) + 32:m.data(0) + 34] = record(2)[:2]
    m.r.drain("exit")  # control unchanged, but bytes are waiting
    assert m.received == [1, 2] and not m.r.stats["empty_exit_fast"]


def test_partial_drain_keeps_other_cpus_progress(m):
    m.publish(0, record(1) + b"\xff" * 32)
    m.publish(1, record(2))
    m.r.drain("doorbell")
    assert m.received == [1, 2]
    assert [c["tail"] for c in m.r.read_ctl()] == [32, 32]


def test_skipped_bytes_and_failed_reads_reach_on_loss(m, monkeypatch):
    m.r.on_loss = Mock()
    m.r.logger.error = Mock()
    m.publish(0, b"\xff" * 32)
    m.r.drain("doorbell")
    m.r.drain("doorbell")
    m.r.on_loss.assert_called_once_with("unparsable_bytes", 0, 32)
    m.r.on_loss.reset_mock()
    m.r.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: 64))

    def unreadable(cpu, addr, n):
        raise ValueError("unmapped")
    mem = SimpleNamespace(read_bytes_panda=unreadable)
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    m.r.on_records_hypercall(0)
    m.r.on_loss.assert_called_once_with("read_failed", -1, 1)


# ---- commit words (F_COMMIT) ----

def _committed(clock, **kw):
    return clock(Machine(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT, **kw))


def test_commit_word_matches_the_driver():
    # igloo_ring.c ring_commit_word(): CRC-32 (zlib) of le32(pos) and the
    # record, then ~seq. Known value computed from the driver's table.
    rec = b"hello ring record"
    assert lr.zlib.crc32(rec, lr.zlib.crc32(struct.pack("<I", 0x2010))) == 0x76D8D94F
    word = lr.commit_word(0x2010, record(5))
    crc, nseq = lr.COMMIT.unpack(word)
    assert nseq == ~5 & MASK
    assert crc == lr.zlib.crc32(record(5), lr.zlib.crc32(struct.pack("<I", 0x2010)))
    # The position is mod 2^32, like head and tail.
    assert lr.commit_word(2**32 + 8, record(5)) == lr.commit_word(8, record(5))


@pytest.mark.parametrize("endian", ["<", ">"])
def test_committed_records_wrap_and_merge(clock, endian):
    m = _committed(clock, endian=endian)
    struct.pack_into(endian + "II", m.ram, m.ctl(0), 2**32 - 16, 2**32 - 16)
    m.append(0, record(1), record(3))
    m.append(1, record(2, body=b"\1" * 8))
    assert m.r.drain("doorbell") == 3
    assert m.received == [1, 2, 3]
    assert [c["tail"] for c in m.r.read_ctl()] == [64, 48]
    assert not m.r.stats["commit_failed"]


def test_torn_record_fails_its_commit_word_then_heals(clock):
    """Head and the header visible, the body still the previous lap's: the
    header parses, the commit word does not match, nothing is delivered."""
    m = _committed(clock)
    body = b"\x11" * 16
    m.append(0, record(1), record(2, body=body))
    torn = m.data(0) + 40 + 32
    m.ram[torn:torn + 16] = b"\x22" * 16          # the old lap's body bytes
    m.r.drain("doorbell")
    assert m.received == [1] and m.r.read_ctl()[0]["tail"] == 40
    assert m.r.stats["commit_failed"] == 1 and m.r.stats["unparsed_retries"] == 1
    assert m.r.bad and m.r.bad[0].startswith("commit word mismatch")
    m.ram[torn:torn + 16] = body                   # the stores arrive
    m.r.drain("doorbell")
    assert m.received == [1, 2] and not m.r.stats["skipped_bytes"]


def test_commit_word_not_yet_visible_is_retried(clock):
    m = _committed(clock)
    m.append(0, record(1))
    m.ram[m.data(0) + 32:m.data(0) + 40] = bytes(8)  # stale word at that offset
    m.r.drain("doorbell")
    assert not m.received and m.r.stats["commit_failed"] == 1
    m.ram[m.data(0) + 32:m.data(0) + 40] = lr.commit_word(0, record(1))
    m.r.drain("doorbell")
    assert m.received == [1]


def test_previous_lap_record_fails_its_commit_word(clock):
    """A whole, well-formed record from the previous lap (its own seq and
    commit word) at the offset head now covers: the word was made for
    another position, so it fails even without the seq guard."""
    m = clock(Machine(flags=lr.F_COMMIT))
    old = record(1)
    m.append(0, old)
    m.r.drain("doorbell")
    assert m.received == [1]
    # The guest wraps once more: 256 bytes later the same offset is reused.
    struct.pack_into("<II", m.ram, m.ctl(0), 256, 256)
    m.write(0, 256, old + lr.commit_word(0, old))   # the old lap, unchanged
    struct.pack_into("<I", m.ram, m.ctl(0), 256 + 40)
    m.r.drain("doorbell")
    assert m.received == [1] and m.r.stats["commit_failed"] == 1
    m.r.on_loss = Mock()
    m.r.drain("doorbell")   # still the old bytes: skipped and reported
    m.r.on_loss.assert_called_once_with("unparsable_bytes", 0, 40)
    assert m.received == [1]


def test_without_commit_flag_records_are_not_framed_with_words(clock):
    m = clock(Machine(flags=lr.F_SEQ_AT_RESERVE))
    m.publish(0, record(1) + record(2))
    assert m.r.drain("doorbell") == 2 and not m.r.stats["commit_failed"]


# ---- stale laps (F_SEQ_AT_RESERVE) ----

def test_stale_lap_bytes_are_retried_not_delivered(clock):
    m = _ordered(clock(Machine()))
    for s in range(1, 9):
        m.publish(0, record(s))
    m.r.drain("doorbell")
    assert m.received == list(range(1, 9))
    pos = m.ctl(0)
    head, tail = struct.unpack_from("<II", m.ram, pos)
    struct.pack_into("<I", m.ram, pos, head + 32)  # record 9 not yet visible
    m.r.drain("doorbell")
    assert m.received == list(range(1, 9)) and m.r.stats["stale_retries"] == 1
    assert struct.unpack_from("<I", m.ram, pos + 4)[0] == tail  # tail kept
    m.ram[m.data(0):m.data(0) + 32] = record(9)
    m.r.drain("doorbell")
    assert m.received == list(range(1, 10)) and not m.r.stats["stale_records"]


def test_stale_lap_that_never_heals_is_skipped_and_reported(clock):
    m = _ordered(clock(Machine()))
    m.r.on_loss = Mock()
    for s in range(1, 9):
        m.publish(0, record(s))
    m.r.drain("doorbell")
    struct.pack_into("<I", m.ram, m.ctl(0), struct.unpack_from("<I", m.ram, m.ctl(0))[0] + 64)
    m.r.drain("doorbell")
    m.r.drain("doorbell")
    assert m.received == list(range(1, 9))
    assert m.r.stats["stale_records"] == 2
    m.r.on_loss.assert_called_once_with("stale", 0, 2)
    head, tail = struct.unpack_from("<II", m.ram, m.ctl(0))
    assert head == tail


def test_stale_cut_mid_buffer_keeps_newer_prefix(clock):
    m = _ordered(clock(Machine()))
    m.publish(0, record(1) + record(2))
    m.r.drain("doorbell")
    m.publish(0, record(3) + record(1))  # second slot: last lap's bytes
    m.r.drain("doorbell")
    assert m.received == [1, 2, 3] and m.r.stats["stale_retries"] == 1


def test_stale_cut_counts_commit_words(clock):
    m = _committed(clock)
    m.append(0, record(1), record(2))
    m.r.drain("doorbell")
    m.append(0, record(3), record(1))
    m.r.drain("doorbell")
    assert m.received == [1, 2, 3]
    assert m.r.read_ctl()[0]["tail"] == 3 * 40  # past record 3 and its word


def test_late_after_gap_expiry_is_not_stale(clock):
    m = _ordered(clock(Machine()))
    m.r.start_timer(10)
    m.publish(0, record(1) + record(3))
    m.r.drain("exit")
    m.fire()
    m.now = m.due
    m.cb(None)
    assert m.received == [1, 3]
    m.publish(1, record(2))
    m.r.drain("exit")
    assert m.received == [1, 3, 2]
    assert m.r.stats["late"] == 1 and not m.r.stats["stale_retries"]


def test_without_driver_flag_the_guard_is_off(clock):
    m = clock(Machine())  # an older driver: seqs taken before reserve
    m.publish(0, record(3) + record(1))
    m.r.drain("doorbell")
    assert m.received == [1, 3] and not m.r.stats["stale_retries"]


# ---- trusting guest memory: only the configured layout ----

def test_inplace_reset_without_doorbell_is_corruption_not_a_write(clock):
    """Garbage where the old ctl was. The host uses only the configured size
    and the first data address; a changed control entry stops that ring
    (counted, persisted) and nothing is written."""
    m = clock(Machine())
    m.r.on_loss = Mock()
    m.r.start_timer(10)
    m.publish(0, record(1))
    m.fire()
    assert m.received == [1]
    garbage = struct.pack("<IIII", 0x40, 0x0, 0, 0x100) + struct.pack("<QQ", 900, 0)
    m.ram[m.ctl(0):m.ctl(0) + len(garbage)] = garbage
    before = bytes(m.ram)
    m.r.logger.error.reset_mock()
    for _ in range(3):
        m.now = m.due
        m.cb(None)
    assert bytes(m.ram) == before
    assert m.r.stats["ring_corrupt"] == 1
    m.r.on_loss.assert_called_once_with("ring_corrupt", 0, 1)
    m.publish(1, record(2))  # CPU 1's ring keeps working
    m.r.drain("exit")
    assert m.received == [1, 2]


def test_first_read_rejects_a_size_other_than_configured(clock):
    m = clock(Machine())
    struct.pack_into("<I", m.ram, m.ctl(1) + 12, 0x10000)
    m.publish(0, record(1))
    m.r.drain("exit")
    assert m.received == [1] and m.r.stats["ring_corrupt"] == 1
    assert m.r._layout[1] is False


def test_cpu_without_ring_is_skipped(clock):
    m = clock(Machine())
    m.r._ctl.pack_into(m.ram, m.ctl(1), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    m.publish(0, record(1))
    assert m.r.drain("exit") == 1 and not m.r.stats["ring_corrupt"]


def test_configured_rejects_a_bad_size_or_stride():
    ring = lr.LogRing(None, Mock(), "<")
    with pytest.raises(ValueError, match="power of two"):
        ring.configured(2, 2, 64, 128, 0)
    with pytest.raises(ValueError, match="stride"):
        ring.configured(2, 2, 72, 128, 256)
    assert not ring.ctl_pa


# ---- reboot ----

def test_reboot_doorbell_flushes_then_never_touches_old_rings(clock):
    m = clock(Machine())
    m.r.start_timer(10)
    m.publish(0, record(1))
    m.fire()
    m.publish(1, record(3))          # held behind missing seq 2
    m.r.drain("exit")
    assert m.received == [1]
    assert m.r.reset_after_reboot() == 1
    assert m.received == [1, 3]      # holds released, nothing dropped
    assert m.due is None and m.r._timer is None
    assert not m.r.ctl_pa and m.r.mode == 0 and m.r.next_seq == 1 and not m.r.held
    garbage = struct.pack("<IIII", 0x40, 0, 0, 0x100) + struct.pack("<QQ", 900, 0)
    m.ram[m.ctl(0):m.ctl(0) + len(garbage)] = garbage
    before = bytes(m.ram)
    assert m.r.drain("timer") == 0 and m.r.drain("exit") == 0
    m.r.drain_live()
    m.r.final_drain()
    assert bytes(m.ram) == before and m.received == [1, 3]


def test_reboot_then_new_configuration_starts_a_new_seq_space(clock):
    m = clock(Machine())
    m.publish(0, record(7))
    m.r.drain("exit")
    m.r.reset_after_reboot()
    for cpu in range(2):  # the next kernel's rings
        m.r._ctl.pack_into(m.ram, m.ctl(cpu), 0, 0, 0, 256, m.data(cpu), 0, 0, 0, 0, 0)
    m.r.configured(lr.MODES["host"], 2, 64, 128, 256)
    m.publish(0, record(1))
    assert m.r.drain("exit") == 1 and m.received == [7, 1]
    assert m.r.stats["late"] == 0 and m.r.stats["reboots"] == 1
