"""
Crashes Plugin (crashes.py) for Penguin
=======================================

This module provides the Crashes plugin, which records fatal signal
deliveries to guest processes -- userland crashes -- to ``crashes.yaml`` in
the output directory. Before this, the only crash signal Penguin recorded
was a kernel panic; a guest service dying from SIGSEGV left no artifact.

The plugin registers guest signal-delivery hooks (via the SignalMonitor
plugin / igloo_driver) for a configurable set of fatal-by-default signals
and aggregates deliveries, de-duplicating identical (process, signal, pc)
triples with a count -- mirroring how NetBinds de-duplicates binds.

The recorded ``pc`` comes from the target task's saved userspace register
frame (``task_pt_regs``) at signal-delivery time. For synchronous faults
(SIGSEGV/SIGBUS/SIGILL/SIGFPE) that frame is the exception trap frame, so
the pc is the faulting instruction address. For asynchronous signals (e.g.
a ``kill``) it is wherever the task last entered the kernel.

Output ``crashes.yaml``::

    crashes:
    - proc: httpd
      pid: 412
      signal: 11
      signame: SIGSEGV
      pc: '0x004013a8'
      time: 12.481      # host wall-clock seconds since emulation start
      count: 3          # de-duplicated identical (proc, signal, pc)
      outcomes:         # what the kernel does with those deliveries
        terminated: 3
      code: 0000a0e10010a0e1...   # bytes at pc, null if unreadable

The file is rewritten on every recorded delivery (crashes are rare), so it
is always current; an empty ``crashes: []`` is written at startup so
downstream consumers can rely on the file existing.

Caveats
-------

- **A record is a delivery; ``outcomes`` says what came of it.** The driver
  hook fires when a signal is *dequeued for delivery*, just before the kernel
  applies its disposition. At that point the plugin reads the disposition the
  kernel is about to use:

  - ``terminated``: default action, so the process dies.
  - ``handled``: the process has a handler, which runs next. The process may
    survive (e.g. a runtime using SIGSEGV for GC barriers). A handler that
    re-raises the signal shows up as a further ``terminated`` delivery.
  - ``ignored``: the signal is ignored, or it is sent to an init process that
    has no handler for it, which the kernel protects.
  - ``unknown``: the disposition could not be read.

  A debugger attached to the process can still change or discard the signal
  after this point.
- ``code`` is the first 16 bytes at ``pc`` (fewer at the end of a page), in
  memory order, for the first delivery of each record. Use it to tell an
  instruction the CPU model does not implement from a real fault. It is null
  when ``pc`` is not mapped or the host cannot read it. On MIPS the host only
  sees pages that are in the TLB at that moment, so null is common there.
- Deliveries another subscriber has already marked dropped (``event.drop``)
  are skipped, but publish order between subscribers is not deterministic,
  so a drop made *after* this plugin runs is still recorded.
- ``time`` is host wall-clock seconds since this plugin initialized (i.e.
  emulation start), not guest uptime.

Arguments
---------

- signals (list of str, optional): Signal names to record. Defaults to the
  signals whose default action is to terminate with a core dump and that
  indicate a program fault: SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE,
  SIGSYS. Names are resolved per guest architecture (MIPS numbering
  differs), so always configure by name, not number.

Overall Purpose
---------------

A crashing service is one of the most common reasons a rehost "runs" but
produces no bound port. This plugin makes those crashes visible in the
output directory and in the run score (see ``manager.calculate_score``).
"""

import time
from os.path import join

import yaml
from pydantic import Field
from penguin import plugins, Plugin, PluginArgs

CRASHES_FILE = "crashes.yaml"

# Fatal-by-default signals that indicate a program fault (man signal(7):
# default action terminates the process with a core dump), minus the
# debugger/profiling ones (SIGTRAP, SIGXCPU, SIGXFSZ, SIGQUIT) that are not
# crash indicators in practice.
DEFAULT_FATAL_SIGNALS = [
    "SIGSEGV",
    "SIGBUS",
    "SIGILL",
    "SIGABRT",
    "SIGFPE",
    "SIGSYS",
]

# Signals whose default action does not terminate the process, in case the
# `signals` argument names one.
NONFATAL_SIGNALS = {
    "SIGCHLD", "SIGCONT", "SIGURG", "SIGWINCH",
    "SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU",
}

SIG_DFL = 0
SIG_IGN = 1
SIGNAL_UNKILLABLE = 0x40  # include/linux/sched/signal.h; set for init

CODE_BYTES = 16
PAGE_SIZE = 0x1000


class Crashes(Plugin):
    class Args(PluginArgs):
        signals: list[str] = Field(
            default=DEFAULT_FATAL_SIGNALS,
            description="Signal names to record as crashes. Resolved per "
            "guest architecture, so use names (e.g. SIGSEGV), not numbers.",
        )

    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.start_time = time.time()

        # (proc, signal, pc) -> record dict; insertion-ordered
        self.records = {}

        # Guest signal number -> canonical name, resolved for the guest arch
        # (MIPS numbers several signals differently).
        self.signames = {}
        for name in self.get_arg("signals"):
            num = plugins.signals.signal_name_to_num(name)
            if num is None:
                raise ValueError(f"crashes plugin: unknown signal name {name!r}")
            self.signames.setdefault(num, name)

        # Write an empty report up front so consumers can rely on the file.
        self.write_report()

        plugins.subscribe(plugins.signal_monitor, "signal_deliver", self.on_signal_deliver)
        # One guest hook per watched signal, so only these deliveries trap
        # out to the host.
        for num in self.signames:
            plugins.signal_monitor.register_hook(sig=num)

    def _read_uint(self, cpu, base, type_, field, size, offset=0):
        """Read an unsigned value at ``base + offset`` + the field's offset."""
        addr = base + offset + plugins.kffi.ffi.get_type(type_).fields[field].offset
        raw = plugins.mem.read_bytes_panda(cpu, addr, size)
        return int.from_bytes(raw, self.panda.endianness)

    def _outcome(self, cpu, event, sig, signame):
        """
        What the kernel is about to do with this delivery. The hook runs in
        dequeue_signal() with the target's siglock held, and the kernel looks
        up the handler right after it, so this reads the same disposition.
        """
        try:
            task = getattr(event.task, "address", event.task)
            ptr = self.panda.bits // 8
            sighand = self._read_uint(cpu, task, "task_struct", "sighand", ptr)
            action = (sighand
                      + plugins.kffi.ffi.get_type("sighand_struct").fields["action"].offset
                      + (sig - 1) * plugins.kffi.ffi.sizeof("k_sigaction"))
            handler = self._read_uint(
                cpu, action, "sigaction", "sa_handler", ptr,
                offset=plugins.kffi.ffi.get_type("k_sigaction").fields["sa"].offset)
            if handler == SIG_IGN:
                return "ignored"
            if handler != SIG_DFL:
                return "handled"
            if signame in NONFATAL_SIGNALS:
                return "ignored"
            signal = self._read_uint(cpu, task, "task_struct", "signal", ptr)
            flags = self._read_uint(cpu, signal, "signal_struct", "flags", 4)
            return "ignored" if flags & SIGNAL_UNKILLABLE else "terminated"
        except Exception as e:
            self.logger.debug(f"Could not read the disposition of {signame}: {e}")
            return "unknown"

    def _code_at(self, cpu, pc):
        """Hex of the bytes at ``pc``, not crossing a page; None if unreadable."""
        size = min(CODE_BYTES, PAGE_SIZE - pc % PAGE_SIZE)
        try:
            return bytes(plugins.mem.read_bytes_panda(cpu, pc, size)).hex()
        except Exception as e:
            self.logger.debug(f"Could not read the code at {pc:#x}: {e}")
            return None

    def on_signal_deliver(self, cpu, event):
        """
        Record a fatal signal delivery. SignalMonitor publishes every hooked
        delivery (including ones registered by other plugins), so filter to
        our watched set here.
        """
        sig = int(event.sig)
        signame = self.signames.get(sig)
        if signame is None:
            return

        # Another subscriber may have dropped this delivery to bypass it
        # (e.g. a SIGILL-emulation consumer that advances the PC). Publish
        # order between subscribers is not deterministic, so this only
        # filters drops made before we run; a drop made afterwards is still
        # recorded.
        if event.drop:
            return

        pc = int(event.pc)
        if pc == 0 and event.regs:
            pc = event.regs.get_pc()

        outcome = self._outcome(cpu, event, sig, signame)
        key = (event.comm, sig, pc)
        rec = self.records.get(key)
        if rec is None:
            rec = {
                "proc": event.comm,
                "pid": int(event.pid),
                "signal": sig,
                "signame": signame,
                "pc": f"0x{pc:08x}",
                "time": round(time.time() - self.start_time, 3),
                "count": 1,
                "outcomes": {outcome: 1},
                "code": self._code_at(cpu, pc),
            }
            self.records[key] = rec
            self.logger.info(
                f"{signame} delivered to {event.comm} (pid {rec['pid']}) at {rec['pc']}: {outcome}"
            )
        else:
            rec["count"] += 1
            rec["outcomes"][outcome] = rec["outcomes"].get(outcome, 0) + 1
        self.write_report()

    def write_report(self):
        with open(join(self.outdir, CRASHES_FILE), "w") as f:
            yaml.safe_dump({"crashes": list(self.records.values())}, f, sort_keys=False)

    def uninit(self):
        self.write_report()
