"""Regression tests for the second ring review: reboot, stale laps, the
registration window, the time bound, host-side losses, ordering before plain
hypercalls, off-vCPU interrupts, ring fallback and drain-before-unregister."""

import struct
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from test_log_ring import Machine, _syscalls_api, exec_record, lr, record

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def clock(monkeypatch):
    def install(m):
        monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=lambda: m.now,
                                                        perf_counter_ns=lambda: m.now))
        return m
    return install


def _ordered(m):
    """A ring configured by a driver that stamps seqs at reserve time."""
    m.r.configured(m.r.mode, 2, 64, 128, 256, lr.F_SEQ_AT_RESERVE)
    return m


# ---- 1. reboot ----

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
    # The new kernel reuses the memory: the host neither reads nor writes it.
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


def test_inplace_reset_without_doorbell_is_corruption_not_a_write(clock):
    """The scratch proof: garbage where the old ctl was. The host uses only
    the configured size and the first data address; a changed control entry
    stops that ring (counted, persisted) and nothing is written."""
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
    # CPU 1's ring keeps working.
    m.publish(1, record(2))
    m.r.drain("exit")
    assert m.received == [1, 2]


def test_first_read_rejects_a_size_other_than_configured(clock):
    m = clock(Machine())
    struct.pack_into("<I", m.ram, m.ctl(1) + 12, 0x10000)  # size: not what we configured
    m.publish(0, record(1))
    m.r.drain("exit")
    assert m.received == [1] and m.r.stats["ring_corrupt"] == 1
    assert m.r._layout[1] is False


def test_cpu_without_ring_is_skipped(clock):
    m = clock(Machine())
    m.r._ctl.pack_into(m.ram, m.ctl(1), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    m.publish(0, record(1))
    assert m.r.drain("exit") == 1 and not m.r.stats["ring_corrupt"]


def test_reboot_doorbell_resets_ring_setup(igloo_ko_isf, monkeypatch):
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring = Mock()
    api.panda = Mock()
    api.panda.arch.get_arg.return_value = 3  # IGLOO_RING_DB_REBOOT
    api._ring_sent = True
    api._row_name_id = {b"sys_read": 1}
    api._row_spec_tries = {b"sys_read": 1}
    api._on_ring_doorbell(0)
    api._ring.reset_after_reboot.assert_called_once_with()
    api._ring.drain.assert_not_called()
    assert not api._ring_sent and not api._row_name_id and not api._row_spec_tries


# ---- 2 and 9. stale laps; per-ring seq order ----

def test_stale_lap_bytes_are_retried_not_delivered(clock):
    """The scratch proof: head visible before the bytes it covers."""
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
    # The bytes arrive: delivered once, in order.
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


def test_late_after_gap_expiry_is_not_stale(clock):
    """Seq 2 on CPU 1 is skipped as a gap, then arrives: in-ring order is
    seq order, so it is newer than everything consumed from its own ring and
    is delivered late, not dropped as stale."""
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


# ---- 3. registration window ----

def test_record_before_publish_reaches_the_observer(igloo_ko_isf, monkeypatch):
    from collections import defaultdict
    from test_syscalls_observe import _raw_record
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._row_layout = {"delivery": True, "subscription_id": True, "nospec": 1, "ok": 0}
    obj._ring_cfg = {}
    obj._hook_info = {}
    obj._pending_hooks = []
    obj._registering = {}
    obj._exec_routes = {}
    obj._row_loggers = {}
    obj._unregister_subs = {}
    obj._hook_lock = threading.RLock()
    obj._ring = Mock(lock=threading.RLock(), mode=2, held=[], next_seq=1, stats={})
    obj.panda = Mock(bits=32)
    obj.logger = Mock()
    obj._hooks = {}
    obj._hook_proto_cache = {}
    obj._row_declined_count = 0
    obj._row_declined_names = set()
    obj._handle_to_hook_ptr = {}
    obj._func_to_hook_ptrs = defaultdict(list)
    obj._name_to_hook_ptrs = defaultdict(list)
    obj._get_proto = Mock(return_value=mod.SyscallPrototype("sys_read", [
        ("int", "fd"), ("char *", "buf"), ("size_t", "count")]))
    obj._row_info_by_id = {1: obj._get_proto.return_value}
    plugins = Mock()
    plugins.kffi.new.return_value = b"hook"
    monkeypatch.setattr(mod, "plugins", plugins)
    seen = []
    obj.observe("read")(seen.append)
    gen = obj._syscall_interrupt_handler()
    next(gen)  # REGISTER sent: the guest hook is live on every CPU
    sub = plugins.kffi.new.call_args.args[1]["subscription_id"]
    raw = bytearray(_raw_record(lr))
    raw[lr.HDR_LEN + 19] = 1
    struct.pack_into("<Q", raw, lr.HDR_LEN, sub)
    # Another vCPU's record is drained before the reply resumes the generator.
    obj._on_syscall_records(lr.parse_records(raw))
    with pytest.raises(StopIteration):
        gen.send(0x77)
    assert len(seen) == 1 and seen[0].name == "sys_read"
    assert obj._row_cancelled_count == 0
    assert obj._row_loggers[sub].entry == obj._hooks[0x77]


def test_failed_registration_forgets_the_prepublished_consumer(igloo_ko_isf, monkeypatch):
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._row_layout = {"delivery": True, "subscription_id": True}
    obj._ring_cfg = {}
    obj._pending_hooks = []
    obj._registering = {}
    obj._exec_routes = {}
    obj._row_loggers = {}
    obj._hook_lock = threading.RLock()
    obj._get_proto = Mock()
    obj._ring = Mock(lock=threading.RLock(), mode=2, held=[], next_seq=1)
    plugins = Mock()
    plugins.kffi.new.return_value = b"hook"
    monkeypatch.setattr(mod, "plugins", plugins)
    obj.observe("read")(list().append)
    gen = obj._syscall_interrupt_handler()
    next(gen)
    assert obj._row_loggers
    with pytest.raises(RuntimeError):
        gen.throw(RuntimeError("portal failed"))
    assert not obj._row_loggers and not obj._registering


# ---- 4. the time bound cannot be turned off ----

@pytest.mark.parametrize("ms", [0, -5])
def test_ring_timer_must_be_positive(igloo_ko_isf, ms):
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._ring_cfg = {"mode": "host"}
    with pytest.raises(ValueError, match="timer_ms must be positive"):
        obj.configure_log_ring(timer_ms=ms)
    assert "timer_ms" not in obj._ring_cfg
    obj.configure_log_ring(timer_ms=1)
    assert obj._ring_cfg["timer_ms"] == 1


@pytest.mark.parametrize("ms", [0, -1])
def test_syscalls_logger_config_rejects_zero_timer(ms):
    import ast
    import pydantic
    src = (REPO_ROOT / "pyplugins/loggers/syscalls_logger.py").read_text()
    tree = ast.parse(src)
    cls = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "PyPandaSysLog")
    args = next(n for n in cls.body if isinstance(n, ast.ClassDef) and n.name == "Args")
    ns = {"Field": pydantic.Field, "Optional": __import__("typing").Optional,
          "List": list, "PluginArgs": pydantic.BaseModel}
    exec(compile(ast.Module(body=[args], type_ignores=[]), "args", "exec"), ns)
    Args = ns["Args"]
    assert Args().ring_timer_ms == 50
    with pytest.raises(pydantic.ValidationError):
        Args(ring_timer_ms=ms)
    assert "0: none" not in Args.model_fields["ring_timer_ms"].description


def test_guest_mode_defaults_to_a_timer(igloo_ko_isf, monkeypatch):
    """Guest mode without timer_ms used to send 0 (no guest timer)."""
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._ring_cfg = {"mode": "guest"}
    obj._ring_sent = False
    obj._row_layout = {"ring_op": 99, "e": "<"}
    ring = Mock()
    obj._ring = ring
    obj._snapshot_enabled = False
    obj.logger = Mock()
    gen = obj._send_ring_config()
    cmd = next(gen)
    fmt = struct.Struct("<" + lr.CFG_FMT)
    assert fmt.unpack(cmd.data)[3] == 50


# ---- 5. host-side losses are persisted ----

def test_skipped_bytes_and_failed_reads_reach_on_loss(clock, monkeypatch):
    m = clock(Machine())
    m.r.on_loss = Mock()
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


def test_unclaimed_type_is_a_loss(clock):
    m = clock(Machine())
    m.r.on_loss = Mock()
    m.publish(0, record(1, typ=77))
    m.r.drain("doorbell")
    m.r.on_loss.assert_called_once_with("unclaimed", -1, 1)


def test_bad_cancelled_and_unknown_records_are_persisted(clock, igloo_ko_isf, monkeypatch):
    m = clock(Machine())
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    m.r.on_loss = Mock()
    api._row_loggers = {}
    api._row_info_by_id = {}
    api._row_declined_count = 0
    api._row_declined_names = set()
    api.logger = Mock()
    m.r.consumers[lr.REC_SYSCALL] = api._on_syscall_records
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    retired = lr.SYSCALL_FIXED.pack(3, 0, 1, 0, 0, 0)
    unknown = lr.SYSCALL_FIXED.pack(99, 0, 1, 0, 0, 0)
    m.publish(0, record(1, body=b"") + record(2, body=retired) + record(3, body=unknown))
    m.publish(1, exec_record(4, 3) + exec_record(5, 99) + record(6, lr.REC_EXEC))
    m.r.drain("doorbell")
    calls = sorted(c.args for c in m.r.on_loss.call_args_list)
    assert calls == sorted([("malformed", -1, 1), ("cancelled", -1, 1), ("unknown", -1, 1),
                            ("cancelled", -1, 1), ("unknown", -1, 1), ("malformed", -1, 1)])


# ---- 7. ordering before plain hypercalls in guest mode ----

def test_guest_mode_drains_before_a_plain_hypercall(clock):
    m = clock(Machine(mode="guest"))
    m.publish(0, record(1))
    m.r.drain_live()  # pre-dispatch of a hypercall that is not a portal call
    assert m.received == [1]
    snapshots = m.snapshots
    m.r.drain_live()  # unchanged rings: one control read, nothing else
    assert m.snapshots == snapshots + 1 and m.r.stats["empty_exit_fast"] == 1


# ---- 8. interrupts queued off a vCPU ----

def test_interrupt_off_vcpu_written_through_cpu0(tmp_path, igloo_ko_isf):
    from test_portal_bounce import REGION, _load
    p, mem, _ = _load(tmp_path, igloo_ko_isf)
    p.portal_interrupt = REGION
    p._interrupt_lock = threading.Lock()
    p._pending_interrupts = set()
    p._interrupt_handlers = {"syscalls": lambda: iter(())}
    cpu0 = object()
    writes = []
    mem.write_bytes_panda = lambda cpu, addr, data: writes.append((cpu, addr, bytes(data)))
    p.panda.get_cpu = lambda: None  # QEMU main loop (timer / observer)
    p.panda.lib = SimpleNamespace(qemu_get_cpu=lambda i: cpu0 if i == 0 else None)
    assert p.queue_interrupt("syscalls")
    assert writes == [(cpu0, REGION, struct.pack("<Q", 1))]
    # The ring timer re-asserts the flag while work is queued.
    p.retry_pending_interrupts()
    assert len(writes) == 2
    p._pending_interrupts.clear()
    p.retry_pending_interrupts()
    assert len(writes) == 2


def test_ring_timer_calls_on_tick(clock):
    m = clock(Machine())
    m.r.on_tick = Mock()
    m.r.start_timer(10)
    m.fire()
    m.r.on_tick.assert_called_once_with()


# ---- 10. unregister drains before cancelling ----

def test_unregister_keeps_consumer_until_held_records_are_delivered(clock, igloo_ko_isf, monkeypatch):
    m = clock(Machine())
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    api._hook_lock = threading.RLock()
    got = []
    api._exec_routes = {4: lambda rs: got.extend(r.seq for r in rs)}
    api._row_loggers = {}
    api._retiring = ()
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    m.r.start_timer(10)
    m.publish(1, exec_record(2, 4))  # held behind seq 1 (another CPU, not yet committed)
    api._retire_subscription(4)      # the guest acknowledged the unregister
    assert got == [] and 4 in api._exec_routes and api._retiring
    m.publish(0, exec_record(1, 4))  # committed after all: captured before the unregister
    m.r.drain("exit")
    assert got == [1, 2] and 4 not in api._exec_routes and not api._retiring
    m.publish(0, exec_record(5, 4))
    m.r.drain("exit")
    m.fire()
    assert got == [1, 2] and m.r.stats["exec_cancelled"] == 1


def test_unregister_with_nothing_held_drops_at_once(clock, igloo_ko_isf, monkeypatch):
    m = clock(Machine())
    api = _syscalls_api(igloo_ko_isf, monkeypatch, m.r)
    api._hook_lock = threading.RLock()
    got = []
    api._exec_routes = {4: lambda rs: got.extend(r.seq for r in rs)}
    api._row_loggers = {}
    m.r.consumers[lr.REC_EXEC] = api._on_exec_records
    m.publish(0, exec_record(1, 4))  # captured, not yet drained
    api._retire_subscription(4)
    assert got == [1] and 4 not in api._exec_routes


# ---- 11. the guest could not allocate rings ----

def test_ring_allocation_failure_is_visible(igloo_ko_isf, monkeypatch):
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._ring_cfg = {"mode": "host"}
    obj._ring_sent = False
    obj._row_layout = {"ring_op": 99, "e": "<"}
    ring = lr.LogRing(None, Mock(), "<")
    ring.on_loss = Mock()
    obj._ring = ring
    obj._snapshot_enabled = False
    obj.logger = Mock()
    fmt = struct.Struct("<" + lr.CFG_FMT)
    gen = obj._send_ring_config()
    next(gen)
    reply = fmt.pack(0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, lr.F_ALLOC_FAILED)
    with pytest.raises(StopIteration):
        gen.send(reply)
    assert not ring.ctl_pa and ring.stats["ring_unavailable"] == 1
    ring.on_loss.assert_called_once_with("ring_unavailable", -1, 0)
    obj.logger.error.assert_called_once()


def test_reduced_ring_size_and_seq_flag_are_recorded(igloo_ko_isf, monkeypatch):
    from penguin.testing import load_module
    mod, _ = load_module(str(REPO_ROOT / "pyplugins/apis/syscalls.py"), real_isf=igloo_ko_isf)
    monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
    plugins = Mock()
    monkeypatch.setattr(mod, "plugins", plugins)
    monkeypatch.setattr(mod, "hop", SimpleNamespace(), raising=False)
    monkeypatch.setattr(mod, "iconsts", Mock())
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._ring_cfg = {"mode": "host", "timer_ms": 20}
    obj._ring_sent = False
    obj._ring_pre_dispatch_on = False
    obj._row_layout = {"ring_op": 99, "e": "<"}
    ring = Mock(stats={})
    obj._ring = ring
    obj._snapshot_enabled = False
    obj.logger = Mock()
    fmt = struct.Struct("<" + lr.CFG_FMT)
    gen = obj._send_ring_config()
    next(gen)
    flags = lr.F_SEQ_AT_RESERVE | lr.F_SIZE_REDUCED
    with pytest.raises(StopIteration):
        gen.send(fmt.pack(2, 0, 0, 0, 0, 0, 2, 64, 0x1000, 0, 4096, flags))
    ring.configured.assert_called_once_with(2, 2, 64, 0x1000, 4096, flags)
    ring.start_timer.assert_called_once_with(20)
    assert ring.stats["ring_size_reduced"] == 4096
    plugins.hypercall.add_pre_dispatch.assert_called_once()


def test_configured_rejects_a_bad_size():
    ring = lr.LogRing(None, Mock(), "<")
    with pytest.raises(ValueError, match="power of two"):
        ring.configured(2, 2, 64, 128, 0)
