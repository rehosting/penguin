"""Deterministic ring tests: no PANDA, guest, wall-clock sleeps or native libs."""

import importlib.util
import struct
import sys
import threading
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

    def __init__(self, endian="<", mode="host"):
        self.now = 123_456
        self.ram = bytearray(1024)
        self.snapshots = 0
        self.r = r = lr.LogRing(None, Mock(), endian)
        r._ffi = r._lib = self
        r.configured(lr.MODES[mode], 2, 64, 128, 256)
        r.seqs = []
        self.received = []
        r.consumers[lr.REC_SYSCALL] = lambda rs: self.received.extend(x.seq for x in rs)
        for cpu in range(2):
            r._ctl.pack_into(self.ram, self.ctl(cpu), 0, 0, 0, 256, self.data(cpu), 0, 0, 0, 0, 0)

    def ctl(self, cpu):
        return 128 + cpu * 64

    def data(self, cpu):
        return 512 + cpu * 256

    def publish(self, cpu, buf, dropped=0):
        pos = self.ctl(cpu)
        head, tail = self.r._ctl.unpack_from(self.ram, pos)[:2]
        assert ((head - tail) & MASK) + len(buf) <= 256
        for i, byte in enumerate(buf):
            self.ram[self.data(cpu) + ((head + i) & 255)] = byte
        struct.pack_into(self.r.e + "III", self.ram, pos, (head + len(buf)) & MASK, tail, dropped)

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
def m(monkeypatch):
    machine = Machine()

    def clock():
        return machine.now

    monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=clock, perf_counter_ns=clock))
    machine.r.start_timer(10)
    return machine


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


def test_fast_exit_refreshes_latency_bound_and_held_delivery_trace(m, tmp_path):
    r = m.r
    r.lat = []
    r.drain("exit")
    m.now += MS
    prev = m.now
    r.drain("exit")
    m.now += MS
    read = m.now
    m.publish(0, record(2))
    r.drain("exit")
    assert not m.received and not r.lat
    m.now += MS
    m.publish(1, record(1))
    r.drain("doorbell")
    assert m.received == [1, 2]
    assert r.lat == [(1, 1, 7, 100, read, m.now, m.now, "doorbell"),
                     (2, 1, 7, 200, prev, read, m.now, "exit")]
    assert r.stats["oldest_pending_ns_max"] == 2 * MS
    assert m.snapshots == 4
    path = tmp_path / "lat.tsv"
    r.write_latency(path)
    assert path.read_text().splitlines() == ["\t".join(map(str, row)) for row in r.lat]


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
    m.publish(0, record(8), 1)
    r.drain("exit")
    assert m.received == [3, 6]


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


@pytest.mark.parametrize("ms", [10, 50, 100])
def test_timer_idle_burst_busy_skip_and_2t_warning(m, ms):
    r = m.r
    r.stop_timer()
    r.start_timer(ms)
    t = ms * MS
    assert m.due == m.now + t
    m.fire()
    m.publish(1, record(1))
    with r.lock:
        m.fire()
    assert r.stats["timer_skipped_busy"] == 1
    assert r.summary()["timer"]["empty"] == 1
    m.fire()
    assert m.received == [1]
    assert r.stats["oldest_pending_ns_max"] == 2 * t
    r.logger.warning.assert_not_called()
    for seq in (2, 3):
        m.publish(0, record(seq))
        due = m.due
        m.fire(late=t + seq - 1)
        assert m.due == due + 2 * t
    assert m.received == [1, 2, 3]
    assert r.stats["oldest_pending_ns_max"] == 2 * t + 1
    assert r.stats["pending_over_2t"] == 2
    r.logger.warning.assert_called_once()
    assert "2T" in r.logger.warning.call_args.args[0]
    assert r.summary()["timer"]["late_ms_max"] == (t + 2) / MS


def test_timer_disabled_no_indefinite_hold():
    m = Machine()
    m.r.start_timer(0)
    m.publish(1, record(2))
    m.r.drain("exit")
    assert m.received == [2]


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


def test_piggyback_and_direct_sync_interleave_without_false_loss(m, monkeypatch):
    r = m.r
    r.lat = []
    # CPU 1 publishes before the piggyback handler on CPU 0 runs.
    m.publish(1, record(2))
    r.drain("exit")
    r.note_sync(1)
    assert m.received == [2]
    # Direct LOG_RECORDS is synchronous even if a lower seq hasn't committed.
    args = (None, 512, 32, 0, 0)
    r.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: record(4))
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    r.on_records_hypercall(None)
    assert m.received == [2, 4]
    r.note_sync(6)
    m.publish(0, record(3) + record(5) + record(7))
    r.drain("exit")
    assert m.received == [2, 4, 3, 5, 7]
    assert r.next_seq == 8 and not r.held
    assert r.summary()["seq_missing"] == r.summary()["seq_dupes"] == 0
    assert r.stats["late"] == r.stats["gaps_skipped"] == 0
    assert [(row[0], row[-1]) for row in r.lat] == [
        (2, "exit"), (4, "hypercall"), (3, "exit"), (5, "exit"), (7, "exit")]


def test_timer_releases_only_held_and_measures_age_until_dispatch(m):
    r = m.r
    r.lat = []
    m.fire()
    prev = m.now
    m.publish(0, record(2))
    m.fire()
    read = m.now
    assert not m.received
    m.fire(late=1)
    assert m.received == [2]
    assert r.lat[0][4:] == (prev, read, m.now, "timer")
    assert r.summary()["timer"]["empty"] == 1
    assert r.stats["oldest_pending_ns_max"] == 20 * MS + 1
    r.logger.warning.assert_called_once()


def test_worst_pending_bound_not_observed_delay(m):
    r = m.r
    r.drain("exit")
    prev = m.now
    m.now += 244 * MS  # synchronous work, then a fresh publication
    m.publish(0, record(2))
    m.publish(1, record(1))
    r.drain("exit")
    assert r.lat is None
    assert r.summary()["worst_pending"] == {
        "seq": 2, "seq_min": 1, "seq_max": 2, "records": 2,
        "guest_time_ns": 200, "read_reason": "exit", "reason": "exit",
        "prev_read_ns": prev, "read_ns": m.now, "sample_ns": m.now,
        "dispatch_ns": m.now, "upper_bound_ns": 244 * MS, "observed_hold_ns": 0,
    }
    m.publish(0, record(4))
    r.drain("exit")
    m.now += 9 * MS
    r.drain("exit")
    assert r.summary()["observed_hold_ns_max"] == 9 * MS
    assert r.summary()["worst_pending"]["seq"] == 2


def test_first_snapshot_and_timer_only_release(m):
    r = m.r
    m.publish(0, record(2))
    r.drain("exit")
    read = m.now
    assert r.summary()["worst_pending"]["dispatch_ns"] is None
    due = m.due
    m.fire(late=3 * MS)
    sample = r.summary()["worst_pending"]
    assert sample["prev_read_ns"] is sample["upper_bound_ns"] is None
    assert sample["reason"] == "timer" and sample["read_reason"] == "exit"
    assert sample["dispatch_ns"] == m.now
    assert sample["observed_hold_ns"] == m.now - read
    assert r.summary()["timer"]["worst_late"] == {
        "due_ns": due, "actual_ns": m.now, "late_ns": 3 * MS,
        "records_read": 0, "records_delivered": 1, "skipped_busy": False,
    }


def test_late_callback_empty_vs_busy_and_skipped(m):
    r = m.r
    m.fire(late=MS)
    empty = r.summary()["timer"]["worst_late"]
    assert empty["records_read"] == empty["records_delivered"] == 0
    m.publish(0, record(1) + record(2))
    with r.lock:
        m.fire(late=2 * MS)
    skipped = r.summary()["timer"]["worst_late"]
    assert skipped["skipped_busy"] and skipped["records_read"] is None
    m.fire(late=3 * MS)
    m.fire()
    timer = r.summary()["timer"]
    assert timer["fires"] == 4 and timer["empty"] == 2
    assert timer["worst_late"]["records_read"] == timer["worst_late"]["records_delivered"] == 2
    assert timer["late_ms_max"] == 3


def test_sync_exec_drains_committed_prefix_at_hook(m, monkeypatch):
    # Reproduce mixed single/multi: tid 74 has committed 66..70 when
    # synchronous exec 71 arrives, before any intervening ordinary exit.
    r = m.r
    r.lat = []
    r.next_seq = 60

    def row(seq):
        return lr.HDR.pack(lr.REC_MAGIC_VER, lr.REC_SYSCALL, 32, seq, seq * 100, 1,
                           1 if seq < 66 else 74)

    m.publish(1, b"".join(row(i) for i in range(60, 66)))
    m.publish(0, b"".join(row(i) for i in range(66, 71)))
    args = (None, 512, 32, 0, 0)
    r.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: row(71))
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    r.on_records_hypercall(None)
    # No timer, subsequent exit or shutdown may be needed for the callback.
    assert m.received == list(range(60, 72))
    assert [x[0] for x in r.lat if x[2] == 74] == list(range(66, 72))
    assert r.lat[-1][-1] == "hypercall"
    assert r.next_seq == 72 and not r.held
    m.publish(0, row(72))
    r.drain("exit")
    assert m.received == list(range(60, 73))
    assert r.stats["late"] == r.stats["gaps_skipped"] == 0


def test_exec_and_syscall_consumers_keep_sequence_order():
    machine = Machine()
    machine.r.consumers[lr.REC_EXEC] = machine.r.consumers[lr.REC_SYSCALL]
    machine.publish(0, record(1) + record(2, lr.REC_EXEC) + record(3))
    machine.r.final_drain()
    assert machine.received == [1, 2, 3]
    assert machine.r.stats["exec_records"] == 1


@pytest.mark.parametrize("bad", [
    b"",  # missing fixed body
    lr.SYSCALL_FIXED.pack(77, 0, 1, 1, 0, 0),  # missing argument
    lr.SYSCALL_FIXED.pack(77, 0, 1, 0, 0, 1),  # missing blob header
    lr.SYSCALL_FIXED.pack(77, 0, 1, 1, 0, 1) + struct.pack("<QBBH4s", 42, 0, 4, 5, b"abcd"),
    lr.SYSCALL_FIXED.pack(77, 0, 1, 1, 0, 1) + struct.pack("<QBBH4s", 42, 1, 4, 4, b"abcd"),
    lr.SYSCALL_FIXED.pack(77, 0, 1, 0, 0, 0) + bytes(8),  # undeclared blob
])
def test_bad_syscall_preserves_same_batch_and_next_exec(m, igloo_ko_isf, monkeypatch, bad):
    from penguin.testing import load_module
    path = Path(lr.__file__).with_name("syscalls.py")
    mod, _ = load_module(str(path), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring = r = m.r
    api._row_declined_count = 0
    api._row_declined_names = set()
    api.logger = Mock()
    logger = Mock()
    api._row_loggers = {77: logger}
    api._row_info_by_id = {1: ("sys_read",)}
    r.consumers[lr.REC_EXEC] = r.consumers[lr.REC_SYSCALL]
    r.consumers[lr.REC_SYSCALL] = api._on_syscall_records
    good = lr.SYSCALL_FIXED.pack(77, 0, 1, 1, 0, 1) + struct.pack("<QBBH4s", 42, 0, 4, 4, b"abcd")
    m.publish(0, record(1, body=bad) + record(2, body=good) + record(3, lr.REC_EXEC))
    m.fire()
    assert api._row_declined_count == r.stats["syscall_bad"] == 1
    logger.log_record.assert_called_once()
    assert logger.log_record.call_args.args[1].seq == 2
    assert m.received == [3] and r.next_seq == 4
    assert r.stats["gaps_skipped"] == 0


def test_bad_exec_preserves_next_exec_and_syscall(m, igloo_ko_isf):
    from penguin.testing import load_pyplugin
    src = load_pyplugin(str(Path(lr.__file__).with_name("execs.py")), real_isf=igloo_ko_isf)
    src.manager.syscalls.log_ring = m.r
    ffi = src.manager.kffi.ffi
    src.manager.kffi.sizeof = ffi.sizeof
    src.manager.kffi.from_buffer = lambda typ, data: ffi.from_buffer(typ, bytearray(data))
    m.r.consumers[lr.REC_EXEC] = src.plugin.on_records
    proc = bytearray(ffi.sizeof("osi_proc"))
    ffi.from_buffer("osi_proc", proc).name_offset = len(proc)
    good = lr.EXEC_FIXED.pack(5, 4, 0, 0, len(proc), len(proc)) + b"init" + proc + proc
    good += bytes(-len(good) % 8)
    buf = record(1, lr.REC_EXEC) + record(2, lr.REC_EXEC, good) + record(3)
    m.r.merge(lr.parse_records(buf), m.now)
    assert m.r.stats["exec_bad"] == 1 and m.r.stats["exec_records"] == 2
    [(_, name, (event,), _)] = src.published
    assert name == "exec_event" and event.procname == "init"
    assert m.received == [3] and m.r.next_seq == 4


def _direct(ring, monkeypatch, *seqs):
    buf = b"".join(record(seq) for seq in seqs)
    args = (None, 512, len(buf), 0, 0)
    ring.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: buf)
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    ring.on_records_hypercall(None)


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


def test_verification_marks_seq_after_yielding_callback(m, igloo_ko_isf, monkeypatch):
    from penguin.testing import load_module
    mod, _ = load_module(str(Path(lr.__file__).with_name("syscalls.py")), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    plugins = Mock()
    monkeypatch.setattr(mod, "plugins", plugins)
    monkeypatch.setattr(mod, "get_pt_regs_wrapper", Mock())
    plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        syscall_name=b"sys_read", hook=SimpleNamespace(address=42), log_row_status=0,
        log_row=123, log_row_len=32, regs=SimpleNamespace(address=1), argc=0)
    plugins.kffi.read_type.return_value = iter(())
    plugins.mem.read_bytes_panda.return_value = record(1)
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring = m.r
    api.panda = Mock()
    api._get_proto = Mock()
    api._row_layout = {"ok": 0, "nospec": 1}
    api._row_loggers = {42: Mock()}
    api._hook_info = {42: {"log_row": Mock(), "log_row_fast": False}}

    def verify(*args):
        yield "read guest memory"
        m.received.append(1)

    api._hook_lock = threading.RLock()
    api._hooks = {42: (True, verify, False, True)}
    m.publish(0, record(2))
    m.r.drain("exit")
    callback = api._syscall_event(0)
    assert next(callback) == "read guest memory"
    api._ring_pre_dispatch(0, 123)  # another live exit cannot bypass verification
    m.fire()  # even an expired gap cannot skip a known in-flight verification
    assert not m.received and not m.r.stats["piggyback_records"]
    assert list(callback) == []
    assert m.received == [1, 2] and m.r.stats["piggyback_records"] == 1
    assert not m.r.held and m.r.next_seq == 3


@pytest.mark.parametrize("tracing", [True, False])
def test_live_exit_expedites_visible_prefix_without_spending_gaps(m, tracing):
    r = m.r
    r.lat = [] if tracing else None
    m.publish(0, record(5) + record(2))
    r.drain("timer")
    start = r.gap_since
    m.now += MS
    m.publish(1, record(6))
    r.drain_live()
    r.drain_live()
    assert m.received == [2, 5, 6] and r.next_seq == 1 and r.gap_since == start
    assert r.stats["live_prefix_records"] == 3
    if tracing:
        assert r.summary()["expedited"] == [
            [2, 1, 1], [5, 1, 1], [5, 3, 4], [6, 1, 1], [6, 3, 4]]
    else:
        assert "expedited" not in r.summary() and not r._expedited
    m.publish(0, record(1) + record(4) + record(3))
    r.drain("exit")
    assert m.received == [2, 5, 6, 1, 3, 4] and r.next_seq == 7
    assert not r.held and r.stats["gap_seqs_skipped"] == r.stats["late"] == 0


def test_trace_direct_and_live_overtakes_excludes_markers(m, monkeypatch):
    r = m.r
    r.lat = []
    _direct(r, monkeypatch, 2)
    m.publish(0, record(4) + record(7))
    _direct(r, monkeypatch, 5)
    r.drain_live()
    assert m.received == [2, 4, 5, 7]
    assert r.summary()["expedited"] == [
        [2, 1, 1], [4, 1, 1], [4, 3, 3], [5, 1, 1], [5, 3, 3],
        [7, 1, 1], [7, 3, 3], [7, 6, 6]]
    r.final_drain()
    assert r.stats["gap_seqs_skipped"] == 3 and r.summary()["seq_dupes"] == 0


@pytest.mark.parametrize("legacy", [False, True])
def test_live_syscall_observes_committed_records_before_callback(m, igloo_ko_isf, monkeypatch, legacy):
    from penguin.testing import load_module
    mod, _ = load_module(str(Path(lr.__file__).with_name("syscalls.py")), real_isf=igloo_ko_isf)
    plugins = Mock()
    monkeypatch.setattr(mod, "plugins", plugins)
    monkeypatch.setattr(mod, "get_pt_regs_wrapper", Mock())
    plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        syscall_name=b"sys_read", hook=SimpleNamespace(address=42),
        regs=SimpleNamespace(address=1), argc=0)
    if not legacy:
        plugins.kffi.read_type_panda.return_value.log_row_status = 2
    plugins.kffi.read_type.return_value = iter(())
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring = m.r
    api.panda = Mock()
    api._get_proto = Mock()
    api._row_layout = {"ok": 0, "nospec": 1}
    api._row_loggers = {99: Mock()}
    api._hook_lock = threading.RLock()
    api._hook_info = {42: {}}
    api._hooks = {42: (True, lambda *args: m.received.append("live"), False, True)}
    m.publish(0, record(2))
    assert list(api._syscall_event(0)) == []
    assert m.received == [2, "live"]
    m.publish(1, record(4))
    api._ring_pre_dispatch(0, 123)
    assert m.received == [2, "live", 4]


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
    assert m.r._timer is not None  # gap expiry only, see test_guest_gap_expires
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


def test_guest_flush_racing_earlier_direct_record(monkeypatch):
    m = Machine(mode="guest")
    monkeypatch.setattr(lr.time, "monotonic_ns", lambda: m.now)
    m.r.start_timer(50)
    assert m.r._timer is not None  # gap expiry only, see test_guest_gap_expires
    m.publish(1, b"".join(record(i) for i in range(2, 6)))
    m.r.drain("flush")
    assert not m.received
    m.now += 400_000
    _direct(m.r, monkeypatch, 1)
    assert m.received == [1, 2, 3, 4, 5]
    assert not m.r.stats["late"] and not m.r.stats["gap_seqs_skipped"]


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


def test_head_read_fenced_before_record_bytes(m):
    order = []
    read = m.cpu_physical_memory_read

    def logged(addr, buf, n):
        order.append("ctl" if buf is m.r._cbuf else f"data{(addr - 512) // 256}")
        read(addr, buf, n)

    m.cpu_physical_memory_read = logged
    m.r._rmb = lambda: order.append("fence")
    m.r.drain("exit")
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
    """A reader that sees head before the bytes it covers (a stale lap or
    garbage) keeps tail at the last whole record and retries; bytes that
    still fail are skipped and counted, never silently."""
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


def test_partial_drain_keeps_other_cpus_progress(m):
    m.publish(0, record(1) + b"\xff" * 32)
    m.publish(1, record(2))
    m.r.drain("doorbell")
    assert m.received == [1, 2]
    assert [c["tail"] for c in m.r.read_ctl()] == [32, 32]


def test_guest_gap_expires_after_one_period_without_reading_rings(monkeypatch):
    """The guest's timer rings only while its rings hold data, so an idle
    guest cannot release a record held behind a gap; the host tick does."""
    m = Machine(mode="guest")
    monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=lambda: m.now,
                                                    perf_counter_ns=lambda: m.now))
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


def test_guest_gap_expiry_skips_busy_and_retries(monkeypatch):
    m = Machine(mode="guest")
    monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=lambda: m.now,
                                                    perf_counter_ns=lambda: m.now))
    r = m.r
    r.start_timer(10)
    m.publish(0, record(2))
    r.drain("guest_timer")
    with r.lock:
        m.fire()
    assert not m.received and r.stats["timer_skipped_busy"] == 1
    m.fire()
    assert m.received == [2]
    assert r.stats["oldest_pending_ns_max"] <= 2 * 10 * MS


def _syscalls_api(igloo_ko_isf, monkeypatch, ring):
    from penguin.testing import load_module
    path = Path(lr.__file__).with_name("syscalls.py")
    mod, _ = load_module(str(path), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring = ring
    api._exec_routes = {}
    api._exec_recent = mod.OrderedDict()
    api._last_subscription_id = 5
    return api


def exec_record(seq, sub, tid=7, time_ns=None):
    body = lr.EXEC_FIXED.pack(sub, 0, 0, 0, 0, 0) + bytes(6)
    rec = lr.HDR.pack(lr.REC_MAGIC_VER, lr.REC_EXEC, 32 + len(body), seq,
                      seq * 100 if time_ns is None else time_ns, 3, tid)
    return rec + body


def test_exec_records_routed_by_subscription_id(m, igloo_ko_isf, monkeypatch):
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    got = {4: [], 5: []}
    api._exec_routes = {4: lambda rs: got[4].append([r.seq for r in rs]),
                        5: lambda rs: got[5].append([r.seq for r in rs])}
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    m.publish(0, exec_record(1, 4) + exec_record(2, 4) + exec_record(3, 5) + exec_record(4, 3))
    m.publish(1, exec_record(5, 99) + exec_record(6, 4) + record(7))
    m.fire()
    # Order kept across consumers; a retired (3) or unknown (99) ID is counted.
    assert got == {4: [[1, 2], [6]], 5: [[3]]}
    assert m.r.stats["exec_cancelled"] == 1 and m.r.stats["exec_unknown"] == 1
    assert m.received == [7] and m.r.stats["exec_records"] == 6


def test_one_exec_seen_by_two_hooks_of_one_consumer_published_once(m, igloo_ko_isf, monkeypatch):
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    calls = []

    class Source:
        def on_records(self, rs):
            calls.append([r.seq for r in rs])

    source = Source()
    # Each registration stores its own bound method object.
    api._exec_routes = {4: source.on_records, 5: source.on_records}
    assert api._exec_routes[4] is not api._exec_routes[5]
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    # One execve matched both hooks (same task and capture time), then another.
    m.publish(0, exec_record(1, 4, time_ns=50) + exec_record(2, 5, time_ns=50)
              + exec_record(3, 5, time_ns=60))
    m.fire()
    assert calls == [[1, 3]] and m.r.stats["exec_dupes"] == 1


def test_exec_full_ring_fallback_is_direct_and_ordered(m, igloo_ko_isf, monkeypatch):
    """A full ring sends the exec snapshot directly with its own seq: the
    committed predecessors go first, it is published once, and no gap is
    left behind for later records."""
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    order = []
    api._exec_routes = {4: lambda rs: order.extend(("exec", r.seq) for r in rs)}
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    m.r.consumers[lr.REC_SYSCALL] = lambda rs: order.extend(("sys", r.seq) for r in rs)
    m.publish(1, record(1) + record(2))
    buf = exec_record(3, 4)
    args = (None, 512, len(buf), 0, 0)
    m.r.panda = SimpleNamespace(arch=SimpleNamespace(get_arg=lambda cpu, i, convention: args[i]))
    mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, n: buf)
    monkeypatch.setitem(sys.modules, "penguin", SimpleNamespace(plugins=SimpleNamespace(mem=mem)))
    m.r.on_records_hypercall(None)
    assert order == [("sys", 1), ("sys", 2), ("exec", 3)]
    m.publish(0, record(4))
    m.r.drain("exit")
    assert order[-1] == ("sys", 4) and not m.r.held
    assert m.r.stats["gaps_skipped"] == 0 and m.r.stats["records_hypercall"] == 1
