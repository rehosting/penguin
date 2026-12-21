"""The log_records plugin: configuration, the driver handshake, doorbells,
reboot, consumer registration and shutdown. No QEMU or guest: the ring is a
Mock or test_log_ring's fake machine."""

import importlib.util
import json
import struct
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pydantic
import pytest

from test_log_ring import OTHER, SIZE, Machine, Qemu, deliver, lr, parse, record

PLUGIN = Path(__file__).resolve().parents[2] / "pyplugins/apis/log_records.py"
RECORDS, DOORBELL, PORTAL_UP, MEM_REGION, RING_OP = 0x133D, 0x133E, 0x1001, 0x1002, 77
CFG = struct.Struct("<" + lr.CFG_FMT)


class PortalCmd:
    def __init__(self, op, addr=0, size=0, pid=None, data=None):
        self.op, self.size, self.data = op, size, data


def _consts(records=True, ring=True):
    ic = SimpleNamespace(IGLOO_HYPER_ENABLE_PORTAL_INTERRUPT=PORTAL_UP,
                         IGLOO_HYPER_REGISTER_MEM_REGION=MEM_REGION)
    if records:
        ic.IGLOO_HYP_LOG_RECORDS = RECORDS
    if ring:
        ic.IGLOO_HYP_RING_DOORBELL = DOORBELL
    hop = SimpleNamespace(HYPER_OP_LOG_RING_CONFIG=RING_OP) if ring else SimpleNamespace()
    return ic, hop


@pytest.fixture
def clock(monkeypatch):
    def install(m):
        monkeypatch.setattr(lr, "time", SimpleNamespace(monotonic_ns=lambda: m.now,
                                                        perf_counter_ns=lambda: m.now))
        return m
    return install


@pytest.fixture
def load(monkeypatch, tmp_path):
    def load(args=None, records=True, ring=True, portal_up=False, conf=None):
        ic, hop = _consts(records, ring)
        consts = ModuleType("hyper.consts")
        consts.igloo_hypercall_constants, consts.HYPER_OP = ic, hop
        portal = ModuleType("hyper.portal")
        portal.PortalCmd = PortalCmd
        monkeypatch.setitem(sys.modules, "hyper.consts", consts)
        monkeypatch.setitem(sys.modules, "hyper.portal", portal)
        monkeypatch.setitem(sys.modules, "apis.log_ring", lr)
        spec = importlib.util.spec_from_file_location("log_records_under_test", PLUGIN)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        plugins = Mock()
        plugins.mem.endian_format = "<"
        plugins.portal.portal_interrupt = 0x1000 if portal_up else None
        handlers = {}
        plugins.hypercall.hypercall = lambda nr: lambda fn: handlers.setdefault(nr, []).append(fn)
        mod.plugins = plugins
        p = mod.LogRecords.__new__(mod.LogRecords)
        p.args = {"outdir": str(tmp_path), "conf": conf or {"core": {}},
                  **mod.LogRecords.Args.model_construct().model_dump(), **(args or {})}
        p.panda = Mock()
        p.logger = Mock()
        p.__init__()
        p.handlers, p.mod, p.pl = handlers, mod, plugins
        return p
    return load


def _configure(p, reply_flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT, mode=None, size=4096,
               ctl_pa=0x2000, ncpus=2):
    gen = p._send_config()
    cmd = next(gen)
    sent = CFG.unpack(cmd.data)
    reply = CFG.pack(sent[0] if mode is None else mode, *sent[1:6], ncpus, 64, ctl_pa, 0, size, reply_flags)
    with pytest.raises(StopIteration):
        gen.send(reply)
    return cmd, sent


# ---- arguments ----

def test_args_defaults_and_validation(load):
    Args = load().mod.LogRecords.Args
    a = Args()
    assert a.ring == "off" and a.ring_timer_ms == 50
    for bad in ({"ring_timer_ms": 0}, {"ring_timer_ms": -5}, {"ring": "on"}, {"ring_size": -1},
                {"ring_size": 2048}, {"ring_size": 3 * 4096}, {"ring_size": 2 << 20},
                {"ring_timer_ms": 2**32}, {"ring_doorbell_pct": 2**32}, {"ring_guest_timer_ms": 2**32}):
        with pytest.raises(pydantic.ValidationError):
            Args(**bad)


@pytest.mark.parametrize("bad,match", [({"ring_timer_ms": 0}, "must be positive"),
                                       ({"ring_timer_ms": 2**32}, "u32"),
                                       ({"ring_size": 3000}, "power of two"),
                                       ({"ring_size": 2048}, "power of two"),
                                       ({"ring_size": 2 << 20}, "power of two"),
                                       ({"ring_guest_timer_ms": 2**32}, "u32")])
def test_init_rejects_what_the_schema_cannot(load, bad, match):
    with pytest.raises((ValueError, pydantic.ValidationError), match=match):
        load(bad)


# ---- default: no behavior change ----

def test_default_is_off_and_only_accepts_direct_records(load):
    p = load()
    assert p.mode == 0 and list(p.handlers) == [RECORDS]
    p.pl.portal.register_interrupt_handler.assert_not_called()
    p.pl.portal.queue_interrupt.assert_not_called()
    p.pl.hypercall.add_pre_dispatch.assert_not_called()
    assert p.ring._timer is None


def test_driver_without_records_registers_nothing(load):
    p = load({"ring": "host"}, records=False, ring=False)
    assert p.handlers == {}
    p.pl.portal.register_interrupt_handler.assert_not_called()


def test_driver_without_ring_keeps_records_direct(load):
    p = load({"ring": "host"}, ring=False)
    assert p.mode == 0 and list(p.handlers) == [RECORDS]
    p.logger.warning.assert_called_once()


def test_snapshot_run_keeps_the_ring_off(load):
    p = load({"ring": "host"}, conf={"core": {"snapshot": {"save_at": "manual"}}})
    assert p.mode == 0 and list(p.handlers) == [RECORDS]
    p.logger.warning.assert_called_once()


# ---- the handshake ----

def test_host_mode_configures_once_per_kernel(load):
    p = load({"ring": "host", "ring_timer_ms": 20, "ring_size": 8192}, portal_up=True)
    assert sorted(p.handlers) == sorted([RECORDS, DOORBELL, PORTAL_UP])
    p.pl.portal.register_interrupt_handler.assert_called_once_with("log_records", p._send_config)
    p.pl.portal.queue_interrupt.assert_called_once_with("log_records")  # portal already up
    p.ring = Mock(stats={}, lock=Mock(__enter__=Mock(), __exit__=Mock(return_value=False)),
                  **{"qemu_missing.return_value": []})
    cmd, sent = _configure(p)
    assert cmd.op == RING_OP and cmd.size == CFG.size
    assert sent[:6] == (2, 8192, 0, 0, 0, 0)  # no guest timer in host mode by default
    p.ring.configured.assert_called_once_with(2, 2, 64, 0x2000, 4096, lr.F_SEQ_AT_RESERVE | lr.F_COMMIT,
                                              period_ms=20, requested=8192)
    p.ring.start_timer.assert_called_once_with()
    p.ring.install_qemu_hooks.assert_called_once_with(p._on_system_reset)
    p.pl.hypercall.add_pre_dispatch.assert_called_once()
    # A new kernel's portal setup never reads the old rings.
    assert p.pl.hypercall.add_pre_dispatch.call_args.kwargs["skip"] == (DOORBELL, RECORDS, PORTAL_UP,
                                                                        MEM_REGION)
    # A second portal window does nothing more.
    assert list(p._send_config()) == []
    assert p.pl.portal.queue_interrupt.call_count == 1


def test_guest_mode_sends_its_timer_to_the_guest(load):
    p = load({"ring": "guest"})
    p.ring = Mock(stats={}, lock=Mock(__enter__=Mock(), __exit__=Mock(return_value=False)),
                  **{"qemu_missing.return_value": []})
    _, sent = _configure(p)
    assert sent[0] == 3 and sent[3] == 50
    assert p.ring.configured.call_args.kwargs["period_ms"] == 50
    p.ring.start_timer.assert_called_once_with()


def test_allocation_failure_is_visible(load):
    p = load({"ring": "host"})
    Machine().attach(p.ring)
    p.ring.on_loss = Mock()
    _configure(p, reply_flags=lr.F_ALLOC_FAILED, mode=0, size=0)
    assert not p.ring.ctl_pa and p.ring.stats["ring_unavailable"] == 1
    p.ring.on_loss.assert_called_once_with("ring_unavailable", -1, 0)
    p.pl.hypercall.add_pre_dispatch.assert_not_called()


def test_refused_config_stays_direct(load):
    p = load({"ring": "host"})
    Machine().attach(p.ring)
    gen = p._send_config()
    next(gen)
    with pytest.raises(StopIteration):
        gen.send(None)
    assert not p.ring.ctl_pa
    p.logger.error.assert_called_once()


def test_reduced_size_and_missing_commit_words_are_reported(load):
    p = load({"ring": "host"})
    Machine().attach(p.ring)
    _configure(p, reply_flags=lr.F_SIZE_REDUCED)
    assert p.ring.stats["ring_size_reduced"] == 4096 and p.ring.ctl_pa == 0x2000
    warnings = " ".join(str(c) for c in p.logger.warning.call_args_list)
    assert "reduced the ring" in warnings and "no commit words" in warnings


# ---- doorbells and reboot ----

def test_doorbells_drain_and_reboot_resets_for_the_next_kernel(load):
    p = load({"ring": "host"})
    p.ring = Mock()
    p._configured = True
    p.panda.arch.get_arg.return_value = 6
    p._on_doorbell(0)
    p.ring.drain.assert_called_once_with("flush")
    p.panda.arch.get_arg.return_value = lr.DB_REBOOT
    p._on_doorbell(0)
    p.ring.reset.assert_called_once_with(drain=True)
    assert not p._configured
    # The next kernel enables portal interrupts: configure its rings.
    p._on_portal_up(0)
    p.pl.portal.queue_interrupt.assert_called_with("log_records")


def test_reboot_end_to_end_reconfigures_without_a_second_pre_dispatch(load, clock):
    p = load({"ring": "host"})
    machine = clock(Machine())
    p.ring = machine.r
    p.ring.on_loss = None
    p.panda.arch.get_arg.return_value = lr.DB_REBOOT
    machine.publish(0, record(1))
    p._on_doorbell(0)
    assert machine.received == [1] and not p.ring.ctl_pa
    machine.attach(p.ring)
    _configure(p)
    assert p.ring.ctl_pa == 0x2000 and p.pl.hypercall.add_pre_dispatch.call_count == 1


# ---- consumers ----

def test_claim_is_one_consumer_per_type(load):
    p = load()
    got = []
    p.claim(OTHER, got.extend, name="netbinds")
    with pytest.raises(ValueError, match="already claimed by netbinds"):
        p.claim(OTHER, print)
    rec = parse(record(1, OTHER))
    deliver(p.ring, rec)
    assert got == rec
    p.release(OTHER)
    p.ring.on_loss = Mock()
    deliver(p.ring, rec)
    p.ring.on_loss.assert_called_once_with("unclaimed", -1, 1)


def test_losses_become_log_drop_rows(load, monkeypatch):
    p = load()
    events = ModuleType("pengutils.events")
    events.LogDrop = object()
    monkeypatch.setitem(sys.modules, "pengutils.events", events)
    p.ring.loss("stale", 1, 2)
    p.pl.DB.add_event.assert_called_once_with(events.LogDrop, {
        "procname": "[log ring]", "proc_id": 0, "source": "log_ring",
        "cpu": 1, "count": 2, "reason": "stale"})


# ---- shutdown ----

def test_final_drain_before_unload_and_stats(load, tmp_path, clock):
    p = load({"ring": "host", "ring_stats": True})
    machine = clock(Machine())
    p.ring = machine.r
    machine.publish(1, record(2))
    p.drain_before_unload()
    assert machine.received == [2]
    p.uninit()
    stats = json.loads((tmp_path / "log_ring.json").read_text())
    assert stats["final_records"] == 1 and stats["mode"] == 2


def test_testing_knobs_are_gone(load):
    fields = load().mod.LogRecords.Args.model_fields
    assert "ring_test_flags" not in fields and "ring_tick_us" not in fields


# ---- review regressions ----

@pytest.mark.parametrize("ncpus,size", [(2**32 - 1, 4096), (2, 1 << 31), (2, 8192)])
def test_out_of_bounds_config_reply_is_rejected_and_visible(load, ncpus, size):
    p = load({"ring": "host"})   # asked for the default size (64 KiB)
    Machine().attach(p.ring)
    p.ring.on_loss = Mock()
    if size == 8192:
        p.cfg["size"] = 4096     # more than asked for
    _configure(p, ncpus=ncpus, size=size)
    assert not p.ring.ctl_pa and p.ring._layout == []
    p.ring.on_loss.assert_called_once_with("ring_rejected", -1, 0)
    p.pl.hypercall.add_pre_dispatch.assert_not_called()


def _live(load, clock):
    """The plugin over the fake machine, configured from a real reply."""
    p = load({"ring": "host", "ring_timer_ms": 10})
    machine = clock(Qemu(flags=lr.F_SEQ_AT_RESERVE | lr.F_COMMIT))
    machine.r.consumers.clear()
    p.ring = machine.r
    p.ring.on_loss = Mock()
    p.claim(lr.REC_SYSCALL, lambda rs: machine.received.extend(x.seq for x in rs))
    _configure(p, ctl_pa=machine.ctl(0), size=SIZE)
    assert p._configured and p.ring.ctl_pa and machine.due is not None
    return p, machine


def test_unclean_reset_tears_down_like_reboot_and_the_next_kernel_reconfigures(load, clock):
    p, m = _live(load, clock)
    assert len(m.resets) == 1
    m.append(0, record(1))
    p.ring.drain("timer")
    assert m.received == [1]
    # Panic + watchdog reset: no REBOOT doorbell. QEMU runs the reset hook.
    m.resets[0](None)
    assert not p._configured and not p.ring.ctl_pa and m.due is None
    # The new kernel reuses CPU 0's ctl page (head/tail bytes only).
    struct.pack_into("<II", m.ram, m.ctl(0), 0xC8, 0x08)
    before = bytes(m.ram)
    p.ring.drain("timer")
    p.ring.drain_live()
    assert bytes(m.ram) == before and m.received == [1]
    p.ring.on_loss.assert_called_once_with("reset", -1, 0)
    # The next kernel enables portal interrupts: configure its rings.
    p.pl.portal.queue_interrupt.reset_mock()
    p._on_portal_up(0)
    p.pl.portal.queue_interrupt.assert_called_once_with("log_records")
    for cpu in range(2):
        m.new_ctl(cpu)
    _configure(p, ctl_pa=m.ctl(0), size=SIZE)
    m.append(0, record(1))
    p.ring.drain("exit")
    assert m.received == [1, 1] and p.ring.stats["late"] == 0


def test_portal_up_after_configuration_is_a_new_kernel(load, clock):
    """No reset hook (or one that never fired): the next kernel enabling
    portal interrupts is the generation check."""
    p, m = _live(load, clock)
    m.append(0, record(1))
    m.append(1, record(3))
    p.ring.drain("exit")
    struct.pack_into("<II", m.ram, m.ctl(0), 0xC8, 0x08)
    before = bytes(m.ram)
    p.pl.portal.queue_interrupt.reset_mock()
    p._on_portal_up(0)
    assert m.received == [1, 3]           # held records delivered, rings not read
    assert bytes(m.ram) == before and not p.ring.ctl_pa and not p._configured
    p.pl.portal.queue_interrupt.assert_called_once_with("log_records")
    assert p.ring.stats["new_kernel_unannounced"] == 1


def test_reboot_doorbell_then_reset_counts_one_reboot(load, clock):
    p, m = _live(load, clock)
    p.panda.arch.get_arg.return_value = lr.DB_REBOOT
    m.append(0, record(1))
    p._on_doorbell(0)
    m.resets[0](None)                      # the reboot's own reset
    assert m.received == [1]
    assert p.ring.stats["reboots"] == 1 and not p.ring.stats["resets"]
    p.ring.on_loss.assert_not_called()


def test_release_inside_a_consumer_does_not_deadlock(load):
    p = load({"ring": "host"})
    done = threading.Event()

    def consumer(recs):
        p.release(OTHER)                 # e.g. stop after an error
        p.claim(OTHER + 1, print)
        done.set()
    p.claim(OTHER, consumer)

    def vcpu():
        deliver(p.ring, parse(record(1, OTHER)))
    t = threading.Thread(target=vcpu, daemon=True)
    t.start()
    assert done.wait(2)
    t.join(2)
    assert OTHER not in p.ring.consumers and OTHER + 1 in p.ring.consumers


# ---- second review regressions ----

def test_a_qemu_without_the_rings_functions_never_offers_the_ring(load):
    """A QEMU build lacking any
    required symbol must keep records direct, visibly, and never ask the
    guest for rings."""
    p = load({"ring": "host"})
    Machine().attach(p.ring, gone=("cpu_physical_memory_read",))
    p.ring.on_loss = Mock()
    assert list(p._send_config()) == []          # no config sent to the guest
    assert p.mode == 0 and not p.ring.ctl_pa and p.ring.stats["ring_unavailable"] == 1
    p.ring.on_loss.assert_called_once_with("ring_unavailable", -1, 0)
    assert "cpu_physical_memory_read" in str(p.logger.error.call_args)
    p.pl.hypercall.add_pre_dispatch.assert_not_called()
    assert list(p._send_config()) == []          # and never again


def test_a_control_array_past_2_64_is_rejected_not_raised(load):
    p = load({"ring": "host"})
    Machine().attach(p.ring)
    p.ring.on_loss = Mock()
    _configure(p, ctl_pa=(1 << 64) - 64)
    assert not p.ring.ctl_pa
    p.ring.on_loss.assert_called_once_with("ring_rejected", -1, 0)
