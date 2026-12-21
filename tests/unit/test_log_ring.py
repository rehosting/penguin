"""Deterministic log ring transport tests: no QEMU, guest, wall-clock sleeps
or native libraries. A fake machine holds the control array and the rings in
a bytearray and fires the host timer by hand."""

import glob
import importlib.util
import os
import re
import shutil
import struct
import subprocess
import threading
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
SIZE = lr.RING_MIN        # the smallest ring the driver makes
OTHER = 3                 # a second record type
LAP = SIZE // 32          # 32-byte records that fill a ring once


# The symbols, of those log_ring could bind, that each real QEMU library
# exports (`nm -D --defined-only libqemu-*.so`; every arch and the KVM library
# agree within a build). PINNED: the penguin-qemu that penguin's flake pins
# (the image's /usr/local/lib). NEWER: the 11.1 builds that renamed the
# physical memory accessors. The fake library below exposes no other name,
# so binding a name a real build lacks fails here too.
_COMMON = """
    address_space_is_io address_space_memory
    qemu_clock_get_ns timer_init_full timer_mod timer_del bql_locked bql_lock_impl bql_unlock
    qemu_in_vcpu_thread runstate_is_running pause_all_vcpus qemu_system_vmstop_request_prepare
    qemu_system_vmstop_request qemu_add_vm_change_state_handler qemu_register_reset
""".split()
QEMU_PINNED = frozenset(_COMMON + ["cpu_physical_memory_read", "cpu_physical_memory_write"])
QEMU_NEWER = frozenset(_COMMON + ["physical_memory_read", "physical_memory_write"])
QEMU_BUILDS = {"pinned": QEMU_PINNED, "newer": QEMU_NEWER}
QEMU_EXPORTS = QEMU_PINNED


def record(seq, typ=lr.REC_SYSCALL, body=b""):
    return lr.HDR.pack(lr.REC_MAGIC_VER, typ, 32 + len(body), seq, seq * 100, 3, 7) + body


def parse(buf):
    """The records in a buffer of whole records without commit words."""
    return lr.parse_prefix(buf)[0]


def ctls(r):
    """Every CPU's control entry, read from guest memory."""
    raw = r.phys_read(r.ctl_pa, r.ncpus * r.stride)
    return [dict(zip(lr.CTL_FIELDS, r._ctl.unpack_from(raw, i * r.stride))) for i in range(r.ncpus)]


def deliver(r, recs, how="hypercall"):
    """Queue records behind everything merged so far, then deliver them."""
    r._outbox.append((recs, how))
    r.pump()


class Lib:
    """What ffi.dlopen returns for a real QEMU library: only QEMU_EXPORTS,
    and of those only what the fake machine implements (a build without
    it). A name outside QEMU_EXPORTS fails like cffi's missing symbol."""

    def __init__(self, impl, gone=(), exports=None):
        self._impl, self._gone = impl, frozenset(gone)
        self._exports = QEMU_EXPORTS if exports is None else exports

    def __getattr__(self, name):
        if name not in self._exports or name in self._gone:
            raise AttributeError(f"function/symbol {name!r} not found in library")
        return getattr(self._impl, name)


class Machine:
    """Byte-addressed RAM, two CPUs, fake CFFI and a manually fired timer."""

    NULL = None
    new = staticmethod(lambda typ, n: bytearray(n))
    buffer = staticmethod(lambda buf, n: buf)
    from_buffer = staticmethod(memoryview)
    callback = staticmethod(lambda typ, fn: fn)
    address_space_memory = object()   # &address_space_memory, opaque

    def __init__(self, endian="<", mode="host", flags=0, period_ms=10, gone=(), build="pinned"):
        self.now = 123_456
        self.due = None
        self.ram = bytearray(3 * SIZE)
        self.snapshots = 0
        self.io_pages = set()
        self.gone = gone
        self.exports = QEMU_BUILDS[build]
        self.r = r = lr.LogRing(None, Mock(), endian)
        self.attach(r)
        r.configured(lr.MODES[mode], 2, 64, 128, SIZE, flags, period_ms=period_ms)
        self.received = []
        r.consumers[lr.REC_SYSCALL] = lambda rs: self.received.extend(x.seq for x in rs)
        for cpu in range(2):
            self.new_ctl(cpu)

    def attach(self, ring, gone=None):
        """Make this machine ring's QEMU (ffi and library), lacking ``gone``."""
        ring._ffi, ring._mem = self, None
        ring._lib = Lib(self, self.gone if gone is None else gone, self.exports)
        return ring

    def addressof(self, lib, name):
        return getattr(lib, name)   # cffi: the symbol must exist

    def ctls(self):
        return ctls(self.r)

    def new_ctl(self, cpu):
        self.r._ctl.pack_into(self.ram, self.ctl(cpu), 0, 0, 0, SIZE, self.data(cpu), 0, 0, 0, 0, 0)

    def ctl(self, cpu):
        return 128 + cpu * 64

    def data(self, cpu):
        return SIZE + cpu * SIZE

    def head(self, cpu):
        return self.r._ctl.unpack_from(self.ram, self.ctl(cpu))[0]

    def write(self, cpu, pos, buf):
        for i, byte in enumerate(buf):
            self.ram[self.data(cpu) + ((pos + i) & (SIZE - 1))] = byte

    def publish(self, cpu, buf, dropped=0):
        """Append raw bytes and move head past them."""
        pos = self.ctl(cpu)
        head, tail = self.r._ctl.unpack_from(self.ram, pos)[:2]
        assert ((head - tail) & MASK) + len(buf) <= SIZE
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

    def physical_memory_read(self, addr, buf, n):
        assert 0 <= addr and addr + n <= 1 << 64     # a hwaddr (cffi checks the type)
        if addr == self.ctl(0) and buf is self.r._cbuf:
            assert self.r.lock.locked()
            self.snapshots += 1
        buf[:] = self.ram[addr:addr + n].ljust(n, b"\xff")   # unassigned reads as 0xff

    def physical_memory_write(self, addr, buf, n):
        assert 0 <= addr and addr + n <= len(self.ram)
        self.ram[addr:addr + n] = buf

    # the pinned QEMU's names for the same functions
    def cpu_physical_memory_read(self, addr, buf, n):
        return self.physical_memory_read(addr, buf, n)

    def cpu_physical_memory_write(self, addr, buf, n):
        return self.physical_memory_write(addr, buf, n)

    def address_space_is_io(self, space, addr):
        assert space is self.address_space_memory
        if not 0 <= addr < 1 << 64:
            raise OverflowError("int too big to convert")   # cffi, for a uint64_t
        return addr // 4096 in self.io_pages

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


class Qemu(Machine):
    """Machine plus the QEMU run-state, BQL, reset and RAM functions."""

    def __init__(self, *a, **kw):
        self.running = True
        self.paused = False
        self.bql = False
        self.in_vcpu = False
        self.resets, self.vm_handlers, self.stop_requests = [], [], []
        self.main_loop_up = True
        super().__init__(*a, **kw)

    def runstate_is_running(self):
        return self.running

    def qemu_in_vcpu_thread(self):
        return self.in_vcpu

    def bql_locked(self):
        return self.bql

    def bql_lock_impl(self, file, line):
        self.bql = True

    def bql_unlock(self):
        self.bql = False

    def pause_all_vcpus(self):
        assert self.bql
        self.paused = True

    def qemu_system_vmstop_request_prepare(self):
        pass

    def qemu_system_vmstop_request(self, state):
        # The main loop: do_vm_stop pauses, then notifies.
        self.stop_requests.append(state)
        if self.main_loop_up:
            self.paused, self.running = True, False
            for cb in self.vm_handlers:
                cb(None, False, state)

    def qemu_add_vm_change_state_handler(self, cb, opaque):
        self.vm_handlers.append(cb)

    def qemu_register_reset(self, cb, opaque):
        assert self.bql
        self.resets.append(cb)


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
    machine.r.start_timer()
    return machine


def _ordered(m):
    """A ring configured by a driver that stamps seqs at reserve time."""
    m.r.configured(m.r.mode, 2, 64, 128, SIZE, lr.F_SEQ_AT_RESERVE, period_ms=10)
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
    assert [c["tail"] for c in ctls(m.r)] == [56, 32]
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
    assert sorted(m.received) == list(range(1, 9))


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
    assert r.stats["gap_seqs_skipped"] == 1  # seq 3, dropped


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
    assert all(c["tail"] == c["head"] for c in ctls(r))
    assert r.drain("exit") == r.drain("final") == 0


def test_guest_shutdown_does_not_hold_for_missing_prefix():
    m = Machine(mode="guest")
    m.publish(0, record(9))
    m.publish(1, record(7))
    m.r.final_drain()
    assert m.received == [7, 9]


def test_exec_and_syscall_types_keep_sequence_order():
    machine = Machine()
    machine.r.consumers[OTHER] = machine.r.consumers[lr.REC_SYSCALL]
    machine.publish(0, record(1) + record(2, OTHER) + record(3))
    machine.r.final_drain()
    assert machine.received == [1, 2, 3]


def test_a_failing_consumer_is_a_loss_not_a_stall(m):
    m.r.on_loss = Mock()
    m.r.consumers[OTHER] = Mock(side_effect=RuntimeError("boom"))
    m.publish(0, record(1) + record(2, OTHER) + record(3))
    m.r.drain("doorbell")
    assert m.received == [1, 3]
    m.r.on_loss.assert_called_once_with("consumer_failed", -1, 1)
    m.r.logger.exception.assert_called_once()


def test_unclaimed_type_is_a_loss(m):
    m.r.on_loss = Mock()
    m.publish(0, record(1, typ=77))
    m.r.drain("doorbell")
    m.r.on_loss.assert_called_once_with("unclaimed", -1, 1)


def test_truncated_trailing_record_is_retried_then_counted_at_final(m):
    m.publish(0, record(1) + record(2) + b"short")
    m.fire()
    assert m.received == [1, 2]
    assert m.r.bad == ["5 trailing bytes"]
    assert m.r.stats["framing_errors"] == 1
    # Tail stops at the last whole record; the rest is retried, then
    # skipped and counted at the final drain.
    assert ctls(m.r)[0]["tail"] == 64
    assert m.r.stats["unparsed_retries"] == 1
    m.r.final_drain()
    assert m.r.stats["skipped_bytes"] == 5 and m.r.stats["skipped_regions"] == 1
    assert ctls(m.r)[0]["tail"] == ctls(m.r)[0]["head"]


# ---- the timer: the time bound ----

@pytest.mark.parametrize("ms", [10, 50, 100])
def test_timer_idle_burst_busy_skip_and_cadence(clock, ms):
    m = clock(Machine(period_ms=ms))
    r = m.r
    r.start_timer()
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
    assert r.summary()["timer_ms"] == ms


def test_timer_disabled_no_indefinite_hold():
    m = Machine(period_ms=0)
    m.r.start_timer()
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
    r.start_timer()
    m.publish(0, record(2))
    r.drain("guest_timer")
    assert not m.received and r.held
    snapshots = m.snapshots
    m.fire()  # one period after the read: the gap has expired
    assert m.received == [2] and not r.held
    assert r.stats["gaps_skipped"] == 1 and r.stats["gap_seqs_skipped"] == 1
    assert m.snapshots == snapshots  # the host tick never reads the rings


def test_guest_gap_expiry_skips_busy_and_retries(clock):
    m = clock(Machine(mode="guest"))
    r = m.r
    r.start_timer()
    read = m.now
    m.publish(0, record(2))
    r.drain("guest_timer")
    with r.lock:
        m.fire()
    assert not m.received and r.stats["timer_skipped_busy"] == 1
    m.fire()
    assert m.received == [2] and m.now - read <= 2 * 10 * MS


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
    assert r.stats["late"] == 0 and len(set(m.received)) == len(m.received)


def test_direct_batch_interleaves_committed_predecessors(m, monkeypatch):
    m.publish(0, record(2) + record(4) + record(6))
    _direct(m.r, monkeypatch, 5, 3)
    assert m.received == [2, 3, 4, 5]
    m.publish(1, record(1))
    m.r.drain("exit")
    assert m.received == [2, 3, 4, 5, 1, 6]
    assert not m.r.held and not m.r.stats["gap_seqs_skipped"]


def test_direct_records_without_a_ring_are_delivered_at_once(monkeypatch):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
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
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    with pytest.raises(ValueError, match="unsupported log ring mode"):
        ring.configured(1, 2, 64, 128, SIZE)
    assert not ring.ctl_pa


@pytest.mark.parametrize("endian", ["<", ">"])
def test_guest_doorbell_and_direct_share_host_tail(endian, monkeypatch):
    m = Machine(endian, mode="guest", period_ms=50)
    m.r.start_timer()
    assert m.r._timer is not None  # gap expiry only
    m.publish(0, record(2))
    m.publish(1, record(1))
    assert m.r.drain("guest_timer") == 2
    assert m.received == [1, 2]
    m.publish(0, record(4))
    m.publish(1, record(3))
    _direct(m.r, monkeypatch, 5)
    assert m.received == [1, 2, 3, 4, 5]
    assert all(c["head"] == c["tail"] for c in ctls(m.r))
    assert m.r.drain("flush") == 0
    m.r.final_drain()
    assert m.received == [1, 2, 3, 4, 5]


def test_a_failed_ring_read_stops_that_ring_only(monkeypatch):
    """A read that raises would raise at every drain: stop that ring
    (counted) instead of stalling every CPU."""
    m = Machine(mode="guest")
    m.r.on_loss = Mock()
    m.publish(0, record(2))
    m.publish(1, record(1))
    read = m.r.phys_read
    with monkeypatch.context() as patch:
        patch.setattr(m.r, "phys_read", lambda addr, n: b"" if addr == m.data(1) else read(addr, n))
        assert m.r.drain("flush") == 1  # never raised into the hypercall dispatcher
    assert "short physical ring read" in repr(m.r.logger.error.call_args)
    assert not m.r.stats["drain_failed"] and 1 in m.r._corrupt
    assert m.received == [2] and [c["tail"] for c in ctls(m.r)] == [32, 0]
    m.r.on_loss.assert_called_once_with("ring_corrupt", 1, 1)
    m.r.final_drain()
    assert m.received == [2]


def test_a_failed_control_read_leaves_every_tail(monkeypatch):
    m = Machine(mode="guest")
    m.publish(0, record(2))
    m.publish(1, record(1))

    def unreadable():
        raise ValueError("no control array")
    with monkeypatch.context() as patch:
        patch.setattr(m.r, "read_ctl_raw", unreadable)
        assert m.r.drain("flush") == 0  # never raised into the hypercall dispatcher
    assert m.r.stats["drain_failed"] == 1
    assert not m.received and all(c["tail"] == 0 for c in ctls(m.r))
    m.r.final_drain()
    assert m.received == [1, 2]


# ---- reading guest memory: fences, torn and stale bytes ----

@pytest.mark.parametrize("machine,libatomic", [("x86_64", True), ("aarch64", True), ("aarch64", False)])
def test_acquire_fence_choice_on_each_host(monkeypatch, machine, libatomic):
    """x86 needs no load-load fence; a weakly ordered host gets libatomic's
    acquire fence, or a lock round trip without libatomic. (What the
    hardware does with it cannot be observed in a unit test.)"""
    monkeypatch.setattr(lr.platform, "machine", lambda: machine)
    loaded, calls = [], []

    def cdll(name):
        loaded.append(name)
        if not libatomic:
            raise OSError(name)
        return SimpleNamespace(atomic_thread_fence=lambda order: calls.append(order))
    monkeypatch.setattr(lr.ctypes, "CDLL", cdll)
    fence = lr._acquire_fence()
    fence()
    if machine == "x86_64":
        assert loaded == [] and calls == []
    elif libatomic:
        assert loaded == ["libatomic.so.1"] and calls == [2]  # __ATOMIC_ACQUIRE
    else:
        assert loaded == ["libatomic.so.1"] and calls == []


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
    assert ctls(r)[0]["tail"] == 32
    assert r.stats["unparsed_retries"] == 1 and not r.stats["skipped_bytes"]
    assert r.stats["framing_errors"] == 1
    if heals:
        m.ram[torn:torn + 2] = saved
    m.now += r.retry_ns  # still failing a timer period later: skipped
    r.drain("doorbell")
    ctl = ctls(r)[0]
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
    assert [c["tail"] for c in ctls(m.r)] == [32, 32]


def test_skipped_bytes_and_failed_reads_reach_on_loss(m, monkeypatch):
    m.r.on_loss = Mock()
    m.r.logger.error = Mock()
    m.publish(0, b"\xff" * 32)
    m.r.drain("doorbell")
    m.now += m.r.retry_ns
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
    assert [c["tail"] for c in ctls(m.r)] == [64, 48]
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
    assert m.received == [1] and ctls(m.r)[0]["tail"] == 40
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
    # The guest wraps once more: SIZE bytes later the same offset is reused.
    struct.pack_into("<II", m.ram, m.ctl(0), SIZE, SIZE)
    m.write(0, SIZE, old + lr.commit_word(0, old))   # the old lap, unchanged
    struct.pack_into("<I", m.ram, m.ctl(0), SIZE + 40)
    m.r.drain("doorbell")
    assert m.received == [1] and m.r.stats["commit_failed"] == 1
    m.r.on_loss = Mock()
    m.now += m.r.retry_ns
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
    for s in range(1, LAP + 1):
        m.publish(0, record(s))
    m.r.drain("doorbell")
    assert m.received == list(range(1, LAP + 1))
    pos = m.ctl(0)
    head, tail = struct.unpack_from("<II", m.ram, pos)
    struct.pack_into("<I", m.ram, pos, head + 32)  # record 9 not yet visible
    m.r.drain("doorbell")
    assert m.received == list(range(1, LAP + 1)) and m.r.stats["stale_retries"] == 1
    assert struct.unpack_from("<I", m.ram, pos + 4)[0] == tail  # tail kept
    m.ram[m.data(0):m.data(0) + 32] = record(LAP + 1)
    m.r.drain("doorbell")
    assert m.received == list(range(1, LAP + 2)) and not m.r.stats["stale_records"]


def test_stale_lap_that_never_heals_is_skipped_and_reported(clock):
    m = _ordered(clock(Machine()))
    m.r.on_loss = Mock()
    for s in range(1, LAP + 1):
        m.publish(0, record(s))
    m.r.drain("doorbell")
    struct.pack_into("<I", m.ram, m.ctl(0), struct.unpack_from("<I", m.ram, m.ctl(0))[0] + 64)
    m.r.drain("doorbell")
    m.now += m.r.retry_ns
    m.r.drain("doorbell")
    assert m.received == list(range(1, LAP + 1))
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
    assert ctls(m.r)[0]["tail"] == 3 * 40  # past record 3 and its word


def test_late_after_gap_expiry_is_not_stale(clock):
    m = _ordered(clock(Machine()))
    m.r.start_timer()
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
    m = clock(Machine(period_ms=0))  # an older driver: seqs taken before reserve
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
    m.r.start_timer()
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
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    with pytest.raises(ValueError, match="power of two"):
        ring.configured(2, 2, 64, 128, 0)
    with pytest.raises(ValueError, match="stride"):
        ring.configured(2, 2, 72, 128, SIZE)
    assert not ring.ctl_pa


# ---- reboot ----

def test_reboot_doorbell_flushes_then_never_touches_old_rings(clock):
    m = clock(Machine())
    m.r.start_timer()
    m.publish(0, record(1))
    m.fire()
    m.publish(1, record(3))          # held behind missing seq 2
    m.r.drain("exit")
    assert m.received == [1]
    assert m.r.reset(drain=True) == 1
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
    m.r.reset(drain=True)
    for cpu in range(2):  # the next kernel's rings
        m.new_ctl(cpu)
    m.r.configured(lr.MODES["host"], 2, 64, 128, SIZE)
    m.publish(0, record(1))
    assert m.r.drain("exit") == 1 and m.received == [7, 1]
    assert m.r.stats["late"] == 0 and m.r.stats["reboots"] == 1


# ---- review regressions: shutdown with live vCPUs ----

def test_final_drain_pauses_the_vcpus_first_from_another_thread(clock):
    """The timeout thread (no BQL) asks the main loop to stop the VM and
    waits for the vm state handler: nothing is appended after the read."""
    m = clock(Qemu(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    m.r.install_qemu_hooks(Mock())
    m.append(0, record(1))
    m.r.final_drain()
    assert m.stop_requests == [lr.RUN_STATE_PAUSED] and m.paused
    assert m.received == [1] and m.r.stats["final_vcpus_paused"] == 1
    assert not m.bql  # never taken by this thread
    m.r.logger.warning.assert_not_called()


def test_final_drain_with_the_bql_pauses_directly(clock):
    """PANDA pre-shutdown: the main thread holds the BQL, the main loop is
    not running, so it pauses the vCPUs itself."""
    m = clock(Qemu())
    m.main_loop_up = False
    m.bql = True
    m.publish(0, record(1))
    m.r.final_drain()
    assert m.paused and not m.stop_requests and m.received == [1]


def test_final_drain_waits_bounded_when_the_main_loop_is_gone(clock, monkeypatch):
    monkeypatch.setattr(lr, "PAUSE_WAIT_S", 0.01)
    m = clock(Qemu())
    m.r.install_qemu_hooks(Mock())
    m.main_loop_up = False
    m.publish(0, record(1))
    m.r.final_drain()
    assert m.received == [1] and m.r.stats["final_vcpus_paused"] == 0
    m.r.logger.warning.assert_called_once()


def test_already_stopped_vm_and_vcpu_thread(clock):
    m = clock(Qemu())
    m.running = False
    assert m.r.pause_vcpus() and not m.stop_requests
    m.running, m.in_vcpu = True, True
    assert not m.r.pause_vcpus() and not m.paused


def test_records_after_an_unpaused_final_drain_are_counted_not_delivered(clock, monkeypatch):
    """Without a pause (no QEMU support), anything the guest writes after
    the final read is read and counted as after_final, never delivered and
    never silently dropped. Direct records after the consumers unload too."""
    m = clock(Machine(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    m.r.start_timer()
    r = m.r
    r.on_loss = Mock()
    m.append(0, record(1))
    r.final_drain()
    assert m.received == [1]
    m.append(0, record(2), record(3))     # guest still running
    m.append(1, record(4))
    assert r.drain("watermark") == 0      # doorbell: read and counted
    r.drain_live()
    _direct(r, monkeypatch, 5, 6)
    assert m.received == [1]
    assert [c.args for c in r.on_loss.call_args_list] == [
        ("after_final", 0, 2), ("after_final", 1, 1), ("after_final", -1, 2)]
    assert all(c["head"] == c["tail"] for c in ctls(r))  # space given back
    m.publish(0, b"\xff" * 16)
    r.drain("watermark")
    r.on_loss.assert_called_with("unparsable_bytes", 0, 16)


# ---- review regressions: unclean reset ----

def test_system_reset_hook_forgets_the_rings_without_reading_or_writing(clock):
    m = clock(Qemu(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    on_reset = Mock()
    m.r.install_qemu_hooks(on_reset)
    assert len(m.resets) == 1 and len(m.vm_handlers) == 1 and not m.bql
    m.r.install_qemu_hooks(on_reset)      # once
    assert len(m.resets) == 1
    m.resets[0](None)
    on_reset.assert_called_once_with()


def test_reset_without_drain_never_touches_the_old_rings(clock):
    """A panic or watchdog reset: the new kernel reuses CPU 0's ctl bytes
    (head/tail only). The host must neither read them as records nor write
    a tail there."""
    m = clock(Machine(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    m.r.start_timer()
    r = m.r
    r.on_loss = Mock()
    m.append(0, record(1))
    m.append(1, record(3))
    r.drain("timer")
    assert m.received == [1]              # 3 held behind 2
    assert r.reset(drain=False) == 1      # held records still delivered
    assert m.received == [1, 3]
    r.on_loss.assert_called_once_with("reset", -1, 0)
    struct.pack_into("<II", m.ram, m.ctl(0), 0xC8, 0x08)
    before = bytes(m.ram)
    for why in ("timer", "exit", "watermark"):
        assert r.drain(why) == 0
    r.drain_live()
    r.final_drain()
    assert bytes(m.ram) == before and m.due is None
    assert r.stats["resets"] == 1 and not r.stats["skipped_bytes"]
    assert r.reset(drain=False) == 0 and r.stats["resets"] == 1   # idempotent


# ---- review regressions: guest-supplied sizes ----

@pytest.mark.parametrize("ncpus,size,requested,match", [
    (2**32 - 1, SIZE, 0, "CPUs"),
    (lr.MAX_CPUS + 1, SIZE, 0, "CPUs"),
    (0, SIZE, 0, "CPUs"),
    (2, 1 << 31, 0, "power of two"),
    (2, 2048, 0, "power of two"),
    (2, 3 * SIZE, 0, "power of two"),
    (2, 128 << 10, 0, "power of two"),     # above the default asked for
    (2, 16 << 10, 8 << 10, "power of two"),  # above the size asked for
    (2, 2 << 20, 4 << 20, "power of two"),   # above the driver's maximum
])
def test_config_reply_sizes_are_bounded(ncpus, size, requested, match):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    with pytest.raises(ValueError, match=match):
        ring.configured(lr.MODES["host"], ncpus, 64, 0x1000, size, requested=requested)
    assert not ring.ctl_pa and ring._layout == []


def test_config_reply_accepts_the_drivers_range():
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    ring.configured(lr.MODES["host"], lr.MAX_CPUS, 64, 0x1000, lr.RING_MAX, requested=lr.RING_MAX)
    assert ring.size == lr.RING_MAX and len(ring._layout) == lr.MAX_CPUS


def test_ring_addresses_must_be_ram(clock):
    m = clock(Qemu())
    m.io_pages = {0}                       # the control array's page
    with pytest.raises(ValueError, match="not RAM"):
        m.r.configured(lr.MODES["host"], 2, 64, 128, SIZE)
    m.io_pages = {m.data(1) // 4096}       # CPU 1's data
    m.r.configured(lr.MODES["host"], 2, 64, 128, SIZE)
    m.publish(0, record(1))
    m.publish(1, record(2))
    m.r.drain("exit")
    assert m.received == [1] and m.r._layout[1] is False


@pytest.mark.parametrize("n1,n2", [(1 << 62, 0), (lr.DIRECT_MAX + 1, 0), (lr.DIRECT_MAX, 8), (8, -1)])
def test_direct_lengths_are_bounded(monkeypatch, n1, n2):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    ring.on_loss = Mock()
    args = (None, 512, n1, 0, n2)
    ring.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    read = Mock()
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(
        plugins=SimpleNamespace(mem=SimpleNamespace(read_bytes_panda=read))))
    ring.on_records_hypercall(None)
    read.assert_not_called()
    ring.on_loss.assert_called_once_with("read_failed", -1, 1)


@pytest.mark.parametrize("exc", [MemoryError, OverflowError, TypeError])
def test_direct_read_errors_are_losses_not_fatal(monkeypatch, exc):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    ring.on_loss = Mock()
    args = (None, 512, 64, 0, 0)
    ring.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))

    def read(cpu, addr, n):
        raise exc(n)
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(
        plugins=SimpleNamespace(mem=SimpleNamespace(read_bytes_panda=read))))
    ring.on_records_hypercall(None)
    ring.on_loss.assert_called_once_with("read_failed", -1, 1)


def test_direct_framing_loss_is_persisted(monkeypatch):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"))
    ring.on_loss = Mock()
    got = []
    ring.consumers[lr.REC_SYSCALL] = lambda rs: got.extend(r.seq for r in rs)
    buf = record(1) + b"\xff" * 32 + record(2)
    args = (None, 512, len(buf), 0, 0)
    ring.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(
        plugins=SimpleNamespace(mem=SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: buf))))
    ring.on_records_hypercall(None)
    assert got == [1] and ring.stats["framing_errors"] == 1
    ring.on_loss.assert_called_once_with("unparsable_bytes", -1, 64)


# ---- review regressions: consumers calling back in ----

def test_consumer_may_release_claim_and_drain_without_deadlock(clock):
    """Consumers run outside the ring's lock. A drain from inside one queues
    behind the current delivery: order is kept."""
    m = clock(Machine(period_ms=0))
    r = m.r
    got = []

    def consumer(recs):
        got.extend(x.seq for x in recs)
        if recs[0].seq == 1:
            m.publish(1, record(3))
            assert r.drain("exit") == 1    # re-entrant drain
            assert got == [1, 2]           # not delivered inside this call
            r.consumers[OTHER] = got.extend  # claim
        if recs[-1].seq == 3:
            del r.consumers[lr.REC_SYSCALL]  # release
    r.consumers[lr.REC_SYSCALL] = consumer
    m.publish(0, record(1))
    m.publish(1, record(2))

    def vcpu():
        r.drain("exit")
    t = threading.Thread(target=vcpu, daemon=True)
    t.start()
    t.join(2)
    assert not t.is_alive()
    assert got == [1, 2, 3]


def test_a_second_thread_waits_for_the_delivery_in_progress(clock):
    """A live handler's predecessors are delivered before drain_live
    returns, even while another thread is delivering."""
    m = clock(Machine(period_ms=0))
    r = m.r
    inside, go, got = threading.Event(), threading.Event(), []

    def slow(recs):
        got.extend(x.seq for x in recs)
        if recs[0].seq == 1:
            inside.set()
            go.wait(2)
    r.consumers[lr.REC_SYSCALL] = slow
    m.publish(0, record(1))
    t = threading.Thread(target=r.drain, args=("exit",), daemon=True)
    t.start()
    assert inside.wait(2)
    m.publish(1, record(2))
    threading.Timer(0.05, go.set).start()
    r.drain_live()
    assert got == [1, 2]
    t.join(2)


def test_timer_never_waits_for_a_delivery(m):
    r = m.r
    r._deliver_lock.acquire()      # a vCPU is delivering
    try:
        m.publish(0, record(1))
        m.fire()
        assert m.received == [] and r._outbox
    finally:
        r._deliver_lock.release()
    r.pump()
    assert m.received == [1]


# ---- review regressions: timing ----

def test_gap_wait_is_set_by_configured_before_the_timer(clock):
    m = clock(Machine())                 # configured, timer not yet started
    m.publish(0, record(2))
    m.r.drain("exit")
    assert m.received == [] and m.r.gap_ns == 9 * MS
    m.publish(1, record(1))
    m.r.drain("exit")
    assert m.received == [1, 2] and not m.r.stats["gaps_skipped"]


@pytest.mark.parametrize("phase", [0.0, 0.05, 0.1, 0.11, 0.5, 0.99])
def test_hold_bound_is_under_1_9_periods(clock, phase):
    """A record held behind a missing seq is only checked when a merge runs:
    at least gap_ns (0.9 P) and under 1.9 P after it was read, with the
    timer on time and no other drains."""
    m = clock(Machine())
    m.r.start_timer()
    period = 10 * MS
    m.now = m.due - period + int(phase * period)    # phase into a timer period
    m.publish(1, record(2))                          # seq 1 missing
    m.r.drain("exit")
    read_at = m.now
    while not m.received:
        m.fire()
    waited = m.now - read_at
    assert 0.9 * period <= waited < 1.9 * period


# ---- review regressions: corrupt rings and skips ----

def test_corrupt_ring_losses_are_counted_and_it_never_delays_others(clock):
    m = clock(Machine())
    m.r.on_loss = Mock()
    m.r.start_timer()
    m.publish(0, record(1))
    m.r.drain("exit")
    struct.pack_into("<I", m.ram, m.ctl(0) + 12, 2 * SIZE)   # size changed
    m.r.drain("timer")
    assert m.r._layout[0] is False
    # The guest keeps appending to the stopped ring, and drops.
    struct.pack_into("<III", m.ram, m.ctl(0), 32 + 96, 32, 4)
    before = bytes(m.ram)
    m.publish(1, record(5))              # seqs 2..4 were on CPU 0: never arrive
    m.r.drain("exit")
    assert m.received == [1, 5]          # no gap wait
    assert bytes(m.ram)[:m.ctl(1)] == before[:m.ctl(1)]   # CPU 0's entry untouched
    assert [c.args for c in m.r.on_loss.call_args_list] == [
        ("ring_corrupt", 0, 1), ("ring_corrupt_bytes", 0, 96), ("ring_full", 0, 4)]


def test_skip_waits_a_timer_period_after_the_first_failure(m):
    r = m.r
    m.publish(0, b"\xff" * 32)
    for _ in range(5):                   # back-to-back drains: retries only
        r.drain("exit")
        m.now += MS
    assert not r.stats["skipped_bytes"] and r.stats["unparsed_retries"] == 5
    m.now += r.retry_ns
    r.drain("exit")
    assert r.stats["skipped_bytes"] == 32


def test_commit_failure_skips_only_its_record(clock):
    """With commit words, a well-formed header whose word keeps failing
    loses only its slot: the records after it are delivered."""
    m = _committed(clock)
    m.r.on_loss = Mock()
    m.append(0, record(1), record(2, body=b"\x11" * 8), record(3), record(4))
    bad = m.data(0) + 40 + 32
    m.ram[bad:bad + 8] = b"\x22" * 8     # record 2's body never arrives
    m.r.drain("doorbell")
    m.now += m.r.retry_ns
    m.r.drain("doorbell")
    m.r.on_loss.assert_called_once_with("unparsable_bytes", 0, 48)
    m.r.drain("doorbell")
    m.now += m.r.gap_ns                  # seq 2 is gone: its gap expires
    m.r.drain("doorbell")
    assert m.received == [1, 3, 4]
    ctl = ctls(m.r)[0]
    assert ctl["tail"] == ctl["head"] and m.r.stats["skipped_bytes"] == 48


def test_without_commit_words_a_failure_skips_to_head(clock):
    m = clock(Machine(flags=lr.F_SEQ_AT_RESERVE))
    m.publish(0, record(1) + b"\xff" * 32 + record(3))
    m.r.drain("doorbell")
    m.now += m.r.retry_ns
    m.r.drain("doorbell")
    assert m.received == [1] and m.r.stats["skipped_bytes"] == 64


# ---- second review regressions ----

def _cdef_names():
    names = []
    for decl in lr.QEMU_CDEF.split(";"):
        if decl.strip():
            names.append(re.match(r"\s*(?:extern\s+)?[\w\s*]*?(\w+)\s*(?:\(|$)", decl).group(1))
    return names


def test_every_bound_qemu_name_is_one_real_builds_export():
    """Binding a name no build exports must fail here, not silently in a
    guest (cpu_physical_memory_is_io is in no build)."""
    names = _cdef_names()
    assert set(names) <= QEMU_PINNED | QEMU_NEWER, set(names) - (QEMU_PINNED | QEMU_NEWER)
    assert set(lr.QEMU_REQUIRED) <= set(names) and set(lr.QEMU_DATA) <= set(names)
    for build, exports in QEMU_BUILDS.items():
        for name in lr.QEMU_REQUIRED:
            assert any(a in exports for a in lr.QEMU_ALIASES.get(name, (name,))), (build, name)


@pytest.mark.parametrize("build", sorted(QEMU_BUILDS))
def test_the_ring_works_on_each_real_build(clock, build):
    m = clock(Machine(build=build, flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    m.append(0, record(1))
    m.append(1, record(2))
    m.r.drain("watermark")
    assert m.received == [1, 2] and [c["tail"] for c in m.ctls()] == [40, 40]


def _built_libraries():
    found = [os.environ.get("PENGUIN_QEMU_LIB"), os.environ.get("PENGUIN_KVM_LIB")]
    found += glob.glob("/usr/local/lib/libqemu-*.so")
    return sorted({f for f in found if f and os.path.exists(f)})


@pytest.mark.skipif(not _built_libraries() or not shutil.which("nm"),
                    reason="no built QEMU library (set PENGUIN_QEMU_LIB) or no nm")
@pytest.mark.parametrize("lib", _built_libraries() or ["none"])
def test_a_built_library_exports_every_bound_name(lib):
    out = subprocess.run(["nm", "-D", "--defined-only", lib], capture_output=True, text=True,
                         check=True).stdout
    exported = {line.split()[-1] for line in out.splitlines() if line.split()}
    for name in lr.QEMU_REQUIRED:
        assert any(a in exported for a in lr.QEMU_ALIASES.get(name, (name,))), name
    assert exported & set(_cdef_names()) in (QEMU_PINNED, QEMU_NEWER)


@pytest.mark.parametrize("gone", [("cpu_physical_memory_read",), ("address_space_is_io",),
                                  ("address_space_memory",), ("timer_mod",)])
def test_a_missing_required_symbol_refuses_the_ring(gone):
    ring = Machine().attach(lr.LogRing(None, Mock(), "<"), gone=gone)
    assert len(ring.qemu_missing()) == 1 and gone[0] in ring.qemu_missing()[0]
    with pytest.raises(ValueError, match=gone[0]):
        ring.configured(lr.MODES["host"], 2, 64, 128, SIZE)
    assert not ring.ctl_pa and ring._mem is None
    with pytest.raises(ValueError):
        ring._is_ram(0, 4096)            # never a silent pass


def test_no_library_at_all_refuses_the_ring():
    ring = lr.LogRing(SimpleNamespace(lib_path="/nonexistent/libqemu.so"), Mock(), "<")
    assert ring.qemu_missing()
    with pytest.raises(ValueError, match="lacks"):
        ring.configured(lr.MODES["host"], 2, 64, 128, SIZE)


def test_the_ram_check_sees_mmio_through_address_space_is_io(clock):
    m = clock(Machine())
    m.io_pages = {m.data(0) // 4096}
    assert m.r._is_ram(m.data(1), SIZE) and not m.r._is_ram(m.data(0), SIZE)
    assert not m.r._is_ram((1 << 64) - 4096, 8192)   # wraps past 2^64


@pytest.mark.parametrize("how", ["final", "reboot"])
def test_a_commit_failure_at_the_last_drain_still_delivers_what_follows(clock, how):
    m = _committed(clock)
    r = m.r
    r.on_loss = Mock()
    m.append(0, record(1), record(2, body=b"\x11" * 8), record(3), record(4))
    bad = m.data(0) + 40 + 32            # record 2's body
    m.ram[bad:bad + 8] = b"\x22" * 8      # its commit word now fails
    ctl = m.ctls()[0]
    if how == "final":
        r.final_drain()
    else:
        r.reset(drain=True)               # the REBOOT doorbell's drain
    assert m.received == [1, 3, 4]
    assert [c.args for c in r.on_loss.call_args_list] == [("unparsable_bytes", 0, 48)]
    if how == "final":
        ctl = m.ctls()[0]
        assert ctl["tail"] == ctl["head"]
    else:
        assert m.head(0) == ctl["head"]   # the old rings are never written after


def test_a_commit_failure_at_the_last_drain_loops_over_several_slots(clock):
    m = _committed(clock)
    m.r.on_loss = Mock()
    m.append(0, record(1, body=b"\x11" * 8), record(2), record(3, body=b"\x11" * 8), record(4))
    for at in (m.data(0) + 32, m.data(0) + 48 + 40 + 32):   # records 1 and 3
        m.ram[at:at + 8] = b"\x22" * 8
    m.r.final_drain()
    assert m.received == [2, 4]
    assert [c.args for c in m.r.on_loss.call_args_list] == [("unparsable_bytes", 0, 48)] * 2
    ctl = m.ctls()[0]
    assert ctl["tail"] == ctl["head"]


def test_a_live_handler_waits_for_a_delivery_already_in_progress(clock):
    """Nothing left queued, but another thread is still handing record 1 to
    its consumer: drain_live must not return before it finished."""
    m = clock(Machine(period_ms=0))
    r = m.r
    inside, go, done = threading.Event(), threading.Event(), []

    def slow(recs):
        inside.set()
        go.wait(2)
        done.extend(x.seq for x in recs)
    r.consumers[lr.REC_SYSCALL] = slow
    m.publish(0, record(1))
    t = threading.Thread(target=r.drain, args=("timer",), daemon=True)
    t.start()
    assert inside.wait(2)
    threading.Timer(0.05, go.set).start()
    r.drain_live()
    assert done == [1]
    t.join(2)


def test_a_data_address_near_2_64_stops_only_that_ring(clock):
    m = _committed(clock, period_ms=0)
    r = m.r
    r.on_loss = Mock()
    # CPU 0's (guest-written) control entry puts its ring across 2^64
    r._ctl.pack_into(m.ram, m.ctl(0), 64, 64, 0, SIZE, (1 << 64) - 16, 0, 0, 0, 0, 0)
    m.append(0, record(1))
    m.append(1, record(2), record(3))
    assert r.drain("watermark") == 2
    assert m.received == [2, 3] and m.ctls()[1]["tail"] == m.head(1)
    assert 0 in r._corrupt and not r.stats["drain_failed"]
    r.on_loss.assert_called_once_with("ring_corrupt", 0, 1)


def test_a_control_array_past_2_64_is_a_valueerror(clock):
    m = clock(Qemu())
    with pytest.raises(ValueError, match="not RAM"):
        m.r.configured(lr.MODES["host"], 2, 64, (1 << 64) - 64, SIZE)


def test_direct_records_before_the_config_do_not_hold_the_first_ring_record(clock, monkeypatch):
    m = _committed(clock)
    r = m.r
    r.reset(drain=False)                 # not configured yet: mode 0
    _direct(r, monkeypatch, 1, 2, 3)     # direct records before the config
    assert m.received == [1, 2, 3]
    r.configured(lr.MODES["host"], 2, 64, 128, SIZE, lr.F_SEQ_AT_RESERVE | lr.F_COMMIT,
                 period_ms=10)
    for cpu in range(2):
        m.new_ctl(cpu)
    m.append(0, record(4))               # the next seq, nothing missing
    r.drain("timer")
    assert m.received == [1, 2, 3, 4]
    assert not r.stats["gap_seqs_skipped"] and not r.held


def test_drops_seen_by_the_read_that_stops_a_ring_are_reported(clock):
    m = _committed(clock)
    r = m.r
    r.on_loss = Mock()
    m.append(0, record(1))
    r.drain("watermark")
    # The guest drops 5 records, and the same read shows a changed data address.
    head = m.head(0)
    r._ctl.pack_into(m.ram, m.ctl(0), head, head, 5, SIZE, m.data(0) + 4096, 0, 0, 0, 0, 0)
    r.drain("watermark")
    assert [c.args for c in r.on_loss.call_args_list] == [("ring_full", 0, 5), ("ring_corrupt", 0, 1)]
    assert r.stats["dropped"] == 5
    r.drain("watermark")                 # nothing moved since: nothing more
    assert r.on_loss.call_count == 2


def test_a_reset_after_a_panic_drain_that_emptied_the_rings_is_no_loss(clock):
    m = _committed(clock)
    r = m.r
    r.on_loss = Mock()
    m.append(0, record(1))
    r.drain("panic")                     # the panic doorbell
    r.reset(drain=False)                 # then a reset without REBOOT
    assert m.received == [1] and r.stats["resets_after_panic_drain"] == 1
    r.on_loss.assert_not_called()


def test_a_reset_after_a_panic_drain_that_left_bytes_is_a_loss(clock):
    m = _committed(clock)
    r = m.r
    r.on_loss = Mock()
    m.publish(0, b"\xff" * 32)            # not yet parsable
    r.drain("panic")
    r.reset(drain=False)
    r.on_loss.assert_called_once_with("reset", -1, 0)
