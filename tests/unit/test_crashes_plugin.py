"""Host-side test of the crashes plugin (pyplugins/analysis/crashes.py) driven
through the `penguin.testing` harness — no PANDA, no guest, no per-arch boot.

The crashes plugin is signal-based: igloo_driver kretprobes `dequeue_signal`,
SignalMonitor publishes a "signal_deliver" event, and this plugin aggregates
fatal deliveries into crashes.yaml (dedup on (proc, signal, pc) with a count).
That aggregation is pure host logic, so we drive the subscribed handler with
synthetic events and assert on the file. The guest round-trip (kretprobe ->
hypercall -> SignalMonitor) stays the tests/integration/ fixture (crashes.yaml).
"""
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
CRASHES = REPO_ROOT / "pyplugins" / "analysis" / "crashes.py"


class FakeSignals:
    """Double for the `signals` sibling: crashes.__init__ resolves each watched
    signal name to its guest number via plugins.signals.signal_name_to_num."""

    TABLE = {"SIGSEGV": 11, "SIGABRT": 6, "SIGBUS": 7, "SIGILL": 4,
             "SIGFPE": 8, "SIGSYS": 31, "SIGHUP": 1}

    def signal_name_to_num(self, name):
        return self.TABLE.get(name)


class FakeEvent:
    """The `struct signal_event` shape the SignalMonitor publishes."""

    def __init__(self, sig, comm, pid, pc, drop=False, regs=None):
        self.sig = sig
        self.comm = comm
        self.pid = pid
        self.pc = pc
        self.drop = drop
        self.regs = regs


def _load(tmp_path, signals=("SIGSEGV", "SIGABRT")):
    return load_pyplugin(
        str(CRASHES),
        outdir=str(tmp_path),
        args={"signals": list(signals)},
        doubles={"signals": FakeSignals()},
    )


def _records(tmp_path):
    with open(tmp_path / "crashes.yaml") as f:
        return yaml.safe_load(f)["crashes"]


def test_subscription_and_hooks_wired(tmp_path):
    lp = _load(tmp_path)
    # Subscribed to the delivery event, and resolved names -> guest numbers.
    assert "signal_deliver" in {ev for (_p, ev, _c) in lp.subscriptions}
    assert lp.plugin.signames == {11: "SIGSEGV", 6: "SIGABRT"}
    # Registered one guest hook per watched signal (recorded on the stub).
    hooked = [c for c in lp.calls if "register_hook" in c[0]]
    assert len(hooked) == 2


def test_empty_report_written_at_init(tmp_path):
    _load(tmp_path)
    assert _records(tmp_path) == []


def test_records_watched_delivery(tmp_path):
    lp = _load(tmp_path)
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8))
    (rec,) = _records(tmp_path)
    assert rec["proc"] == "httpd"
    assert rec["pid"] == 412
    assert rec["signal"] == 11
    assert rec["signame"] == "SIGSEGV"
    assert rec["pc"] == "0x004013a8"
    assert rec["count"] == 1


def test_dedupes_identical_proc_signal_pc(tmp_path):
    lp = _load(tmp_path)
    for _ in range(3):
        lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8))
    (rec,) = _records(tmp_path)
    assert rec["count"] == 3


def test_pid_and_time_are_first_occurrence(tmp_path):
    lp = _load(tmp_path)
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8))
    # Same (proc, signal, pc) from a respawned pid folds into the record.
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 500, 0x4013A8))
    (rec,) = _records(tmp_path)
    assert rec["count"] == 2
    assert rec["pid"] == 412


def test_distinct_pc_or_signal_are_separate_records(tmp_path):
    lp = _load(tmp_path)
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8))
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013AC))
    lp.dispatch("signal_deliver", None, FakeEvent(6, "httpd", 412, 0x4013A8))
    recs = _records(tmp_path)
    assert len(recs) == 3
    assert all(r["count"] == 1 for r in recs)


def test_unwatched_signal_ignored(tmp_path):
    lp = _load(tmp_path)
    # SIGHUP is a real signal but not in the watched set for this run.
    lp.dispatch("signal_deliver", None, FakeEvent(1, "httpd", 412, 0x4013A8))
    assert _records(tmp_path) == []


def test_dropped_delivery_ignored(tmp_path):
    lp = _load(tmp_path)
    # A prior subscriber bypassed this delivery (event.drop) -> not a crash.
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8, drop=True))
    assert _records(tmp_path) == []


def test_finalize_rewrites_report(tmp_path):
    lp = _load(tmp_path)
    lp.dispatch("signal_deliver", None, FakeEvent(11, "httpd", 412, 0x4013A8))
    lp.finalize()  # uninit() rewrites crashes.yaml
    (rec,) = _records(tmp_path)
    assert rec["signame"] == "SIGSEGV"


# --- outcome and code bytes, against a small fake kernel layout ------------- #

TASK, SIGHAND, SIGNAL = 0x1000, 0x2000, 0x3000
PC = 0x4013A8
SIZEOF_K_SIGACTION = 32
OFFSETS = {
    "task_struct": {"sighand": 0x40, "signal": 0x48},
    "sighand_struct": {"action": 0x10},
    # A non-zero sa_handler offset, as on MIPS.
    "k_sigaction": {"sa": 0},
    "sigaction": {"sa_handler": 8},
    "signal_struct": {"flags": 0x20},
}


class FakeFFI:
    def get_type(self, name):
        return SimpleNamespace(fields={
            f: SimpleNamespace(offset=o) for f, o in OFFSETS[name].items()})

    def sizeof(self, name):
        assert name == "k_sigaction"
        return SIZEOF_K_SIGACTION


class FakeMem:
    def __init__(self, bits, endianness):
        self.ptr, self.endianness = bits // 8, endianness
        self.data = {}

    def put(self, addr, value, size):
        self.data[addr] = value.to_bytes(size, self.endianness)

    def read_bytes_panda(self, cpu, addr, size):
        if addr not in self.data or len(self.data[addr]) < size:
            raise ValueError(f"Memory read failed at {addr:x}")
        return self.data[addr][:size]


def _load_with_memory(tmp_path, handlers, unkillable=False, bits=32,
                      endianness="big", signals=("SIGSEGV", "SIGABRT")):
    mem = FakeMem(bits, endianness)
    mem.put(TASK + 0x40, SIGHAND, mem.ptr)
    mem.put(TASK + 0x48, SIGNAL, mem.ptr)
    mem.put(SIGNAL + 0x20, 0x40 if unkillable else 0, 4)
    for sig, handler in handlers.items():
        mem.put(SIGHAND + 0x10 + (sig - 1) * SIZEOF_K_SIGACTION + 8,
                handler, mem.ptr)
    lp = load_pyplugin(
        str(CRASHES), outdir=str(tmp_path), args={"signals": list(signals)},
        doubles={"signals": FakeSignals(), "mem": mem,
                 "kffi": SimpleNamespace(ffi=FakeFFI())})
    lp.plugin.panda.bits = bits
    lp.plugin.panda.endianness = endianness
    return lp, mem


def _deliver(lp, sig=11, pc=PC):
    ev = FakeEvent(sig, "httpd", 412, pc)
    ev.task = SimpleNamespace(address=TASK)
    lp.dispatch("signal_deliver", None, ev)


@pytest.mark.parametrize("bits,endianness", [(32, "big"), (64, "little")])
@pytest.mark.parametrize("handler,unkillable,outcome", [
    (0, False, "terminated"),
    (0, True, "ignored"),       # init without a handler
    (1, False, "ignored"),      # SIG_IGN
    (0x400800, False, "handled"),
    (0x400800, True, "handled"),
])
def test_outcome_follows_disposition(tmp_path, bits, endianness, handler,
                                     unkillable, outcome):
    lp, _ = _load_with_memory(tmp_path, {11: handler}, unkillable, bits, endianness)
    _deliver(lp)
    (rec,) = _records(tmp_path)
    assert rec["outcomes"] == {outcome: 1}


def test_outcomes_are_counted_within_one_record(tmp_path):
    # Caught twice, then the handler resets to the default and faults again.
    lp, mem = _load_with_memory(tmp_path, {11: 0x400800})
    _deliver(lp)
    _deliver(lp)
    mem.put(SIGHAND + 0x10 + 10 * SIZEOF_K_SIGACTION + 8, 0, mem.ptr)
    _deliver(lp)
    (rec,) = _records(tmp_path)
    assert rec["count"] == 3
    assert rec["outcomes"] == {"handled": 2, "terminated": 1}


def test_unreadable_disposition_is_unknown(tmp_path):
    lp, _ = _load_with_memory(tmp_path, {})
    _deliver(lp)
    (rec,) = _records(tmp_path)
    assert rec["outcomes"] == {"unknown": 1}


def test_code_bytes_recorded(tmp_path):
    lp, mem = _load_with_memory(tmp_path, {11: 0})
    mem.data[PC] = bytes(range(16))
    _deliver(lp)
    (rec,) = _records(tmp_path)
    assert rec["code"] == bytes(range(16)).hex()


def test_code_bytes_stop_at_the_page_end(tmp_path):
    lp, mem = _load_with_memory(tmp_path, {11: 0})
    mem.data[0x401FF8] = b"\xaa" * 8
    _deliver(lp, pc=0x401FF8)
    (rec,) = _records(tmp_path)
    assert rec["code"] == "aa" * 8


def test_unmapped_pc_has_null_code(tmp_path):
    lp, _ = _load_with_memory(tmp_path, {11: 0})
    _deliver(lp, pc=0)
    (rec,) = _records(tmp_path)
    assert rec["code"] is None
