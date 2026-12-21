"""
Log Records (log_records.py)
============================

The host end of the driver's log record transport: records the guest
captures without waiting for the host, delivered by type to the plugin that
claimed that type. This plugin only moves records. Which events travel as
records is up to their consumers, which opt in with the driver one kind at a
time. Until a consumer does, the guest sends no records and every event
keeps its existing path.

Transport
---------

- Direct records (``IGLOO_HYP_LOG_RECORDS``) are always accepted when the
  driver defines them.
- The log ring (``ring: host`` or ``guest``) lets the guest append records
  to per-CPU buffers that the host reads in batches, on a host timer, on
  doorbells, before every other hypercall (so a live handler never runs
  ahead of the records before it) and at shutdown. See ``log_ring.py`` for
  ordering, the time bound and the checks on guest memory.

The ring is off by default: it costs guest memory and a host timer, and
nothing uses it until a consumer moves onto it.

Arguments
---------

- ring: ``off`` (default), ``host`` (the host drains on its timer and on
  exits) or ``guest`` (the guest rings doorbells, the host timer only bounds
  how long a record can wait behind a missing one).
- ring_size: bytes per CPU (0: the driver's 64 KiB), a power of two.
- ring_doorbell_pct: ring fill that rings the doorbell (0: 75; >100: never).
- ring_timer_ms: the host timer period (must be positive). In guest mode
  also the guest's drain period.
- ring_guest_timer_ms: host mode: also a guest timer that rings the doorbell.
- ring_test_flags, ring_tick_us: testing (``enum igloo_ring_test``).
- ring_stats: write the counters to ``log_ring.json`` at shutdown.

Consumers
---------

.. code-block:: python

    from apis.log_ring import REC_SYSCALL

    def on_records(records):        # a list of log_ring.Record, in seq order
        ...

    plugins.log_records.claim(REC_SYSCALL, on_records)

Claim before asking the driver for records of that type. Consumers are
called with the transport's lock held, from a vCPU or the QEMU main loop:
they must not wait on the guest.
"""

import json
import struct
from os.path import join
from typing import Callable, Dict, List

from pydantic import Field

from penguin import Plugin, PluginArgs, plugins
from hyper.consts import HYPER_OP as hop
from hyper.consts import igloo_hypercall_constants as iconsts
from hyper.portal import PortalCmd

from apis.log_ring import (CFG_FMT, DB_REBOOT, DOORBELLS, F_ALLOC_FAILED, F_COMMIT,
                           F_SIZE_REDUCED, MODES, REC_TEST, LogRing, Record)


class LogRecords(Plugin):
    """Host end of the guest log record transport (see the module docs)."""

    class Args(PluginArgs):
        ring: str = Field(default="off", pattern="^(off|host|guest)$",
                          description="off, host or guest (see the module docs)")
        ring_size: int = Field(default=0, ge=0, description="log ring bytes per CPU (0: the driver's 64 KiB)")
        ring_doorbell_pct: int = Field(default=0, ge=0,
                                       description="ring fill that rings the doorbell (0: 75; >100: never)")
        ring_timer_ms: int = Field(
            default=50, gt=0,
            description="host timer period in ms, the bound on how long a committed record can wait")
        ring_guest_timer_ms: int = Field(default=0, ge=0,
                                         description="host mode: also a guest timer that rings the doorbell")
        ring_test_flags: int = Field(default=0, ge=0, description="testing: igloo_ring_test flags")
        ring_tick_us: int = Field(default=0, ge=0, description="testing: TICK period")
        ring_stats: bool = Field(default=False, description="ring counters in log_ring.json at shutdown")

    def __init__(self):
        self.outdir = self.get_arg("outdir")
        mode = self.get_arg("ring") or "off"
        if mode not in MODES:
            raise ValueError(f"log_records: ring must be off, host or guest, not {mode!r}")
        timer_ms = self.get_arg("ring_timer_ms")
        timer_ms = 50 if timer_ms is None else int(timer_ms)
        if timer_ms <= 0:
            # The timer is the only time bound on a committed record in an
            # idle guest (and the gap expiry derives from it).
            raise ValueError(f"log_records: ring_timer_ms must be positive, got {timer_ms}")
        size = int(self.get_arg("ring_size") or 0)
        if size and size & (size - 1):
            raise ValueError(f"log_records: ring_size {size} is not a power of two")
        conf = self.get_arg("conf") or {}
        snap = (conf.get("core") or {}).get("snapshot") or {}
        if mode != "off" and (snap.get("save_at") is not None or snap.get("boot_from") is not None):
            # A VM snapshot restores the guest's rings but not the host's
            # merge state, timer or consumers.
            self.logger.warning("log_records: VM snapshot run, keeping the log ring off")
            mode = "off"
        self.mode = MODES[mode]
        self.cfg = {
            "size": size, "doorbell_pct": int(self.get_arg("ring_doorbell_pct") or 0),
            "timer_ms": timer_ms, "guest_timer_ms": int(self.get_arg("ring_guest_timer_ms") or 0),
            "test_flags": int(self.get_arg("ring_test_flags") or 0),
            "tick_us": int(self.get_arg("ring_tick_us") or 0),
        }
        self.write_stats = self.get_arg_bool("ring_stats")
        self.claimed: Dict[int, str] = {}
        self.ring = LogRing(self.panda, self.logger, plugins.mem.endian_format)
        self._db = None
        self.ring.on_loss = self._on_loss
        self._configured = False
        self._pre_dispatch_on = False

        records_nr = getattr(iconsts, "IGLOO_HYP_LOG_RECORDS", None)
        self._doorbell_nr = getattr(iconsts, "IGLOO_HYP_RING_DOORBELL", None)
        if records_nr is None:
            self.logger.debug("log_records: the driver has no log records")
            return
        plugins.hypercall.hypercall(records_nr)(self.ring.on_records_hypercall)
        if self.mode == 0:
            return
        if self._doorbell_nr is None or getattr(hop, "HYPER_OP_LOG_RING_CONFIG", None) is None:
            self.logger.warning("log_records: the driver has no log ring; records stay direct")
            self.mode = 0
            return
        plugins.hypercall.hypercall(self._doorbell_nr)(self._on_doorbell)
        # Configure from the first portal window of each kernel: the guest
        # enables portal interrupts once per boot, after the portal is up.
        plugins.portal.register_interrupt_handler("log_records", self._send_config)
        plugins.hypercall.hypercall(iconsts.IGLOO_HYPER_ENABLE_PORTAL_INTERRUPT)(self._on_portal_up)
        if getattr(plugins.portal, "portal_interrupt", None):
            plugins.portal.queue_interrupt("log_records")

    # ---- consumers ----

    def claim(self, rec_type: int, consumer: Callable[[List[Record]], None], name: str = "") -> None:
        """Deliver every record of ``rec_type`` to ``consumer(records)``
        (in seq order, under the transport's lock). One consumer per type."""
        rec_type = int(rec_type)
        if rec_type == REC_TEST:
            raise ValueError("log_records: TEST records are checked by the transport itself")
        with self.ring.lock:
            if rec_type in self.ring.consumers:
                raise ValueError(f"log_records: record type {rec_type} is already claimed by "
                                 f"{self.claimed.get(rec_type) or 'another consumer'}")
            self.ring.consumers[rec_type] = consumer
            self.claimed[rec_type] = name or getattr(consumer, "__qualname__", repr(consumer))

    def release(self, rec_type: int) -> None:
        """Stop delivering ``rec_type`` (later records count as unclaimed)."""
        with self.ring.lock:
            self.ring.consumers.pop(int(rec_type), None)
            self.claimed.pop(int(rec_type), None)

    def _on_loss(self, reason: str, cpu: int, count: int) -> None:
        if self._db is None:
            from pengutils.events import LogDrop
            self._db = (plugins.DB, LogDrop)
        db, LogDrop = self._db
        db.add_event(LogDrop, {"procname": "[log ring]", "proc_id": 0, "source": "log_ring",
                               "cpu": cpu, "count": count, "reason": reason})

    # ---- the ring ----

    def _on_portal_up(self, cpu) -> None:
        if self.mode and not self._configured:
            plugins.portal.queue_interrupt("log_records")

    def _send_config(self):
        """Portal interrupt: ask the driver for its rings (once per kernel)."""
        if self._configured or not self.mode:
            return False
        self._configured = True
        cfg = self.cfg
        mode = self.mode
        fmt = struct.Struct(plugins.mem.endian_format + CFG_FMT)
        guest_timer = cfg["timer_ms"] if mode == MODES["guest"] else cfg["guest_timer_ms"]
        data = fmt.pack(mode, cfg["size"], cfg["doorbell_pct"], guest_timer,
                        cfg["test_flags"], cfg["tick_us"], 0, 0, 0, 0, 0, 0)
        reply = yield PortalCmd(hop.HYPER_OP_LOG_RING_CONFIG, size=len(data), data=data)
        if not reply or len(reply) < fmt.size:
            self.logger.error("log ring: the guest refused the config; records stay direct")
            return False
        (got_mode, _s, _d, _t, _f, _u, ncpus, stride, ctl_pa, _va, size, flags) = fmt.unpack_from(reply)
        ring = self.ring
        if got_mode == 0 and flags & F_ALLOC_FAILED:
            # Visible, not only a log line: every record is an exit.
            ring.stats["ring_unavailable"] += 1
            ring.loss("ring_unavailable", -1, 0)
            self.logger.error("log ring: the guest could not allocate its rings; records stay direct")
            return False
        if got_mode != mode:
            raise ValueError(f"log ring protocol mismatch: requested mode {mode}, received {got_mode}")
        with ring.lock:
            ring.configured(mode, ncpus, stride, ctl_pa, size, flags)
        self.logger.info(f"log ring: mode {mode}, {ncpus} CPUs x {size} bytes at {ctl_pa:#x}, "
                         f"flags {flags:#x}")
        if flags & F_SIZE_REDUCED:
            ring.stats["ring_size_reduced"] = size
            self.logger.warning(f"log ring: the guest reduced the ring to {size} bytes per CPU (memory cap)")
        if not flags & F_COMMIT:
            self.logger.warning("log ring: this driver writes no commit words; a record torn by "
                                "unordered stores cannot be detected")
        if not self._pre_dispatch_on:
            # Once: a reconfiguration after a reboot reuses it. Doorbells
            # and direct records drain (and order) by themselves.
            self._pre_dispatch_on = True
            plugins.hypercall.add_pre_dispatch(
                lambda cpu, nr: ring.drain_live(),
                skip=(self._doorbell_nr, iconsts.IGLOO_HYP_LOG_RECORDS))
        ring.start_timer(cfg["timer_ms"])
        return False

    def _on_doorbell(self, cpu) -> None:
        reason = self.panda.arch.get_arg(cpu, 2, convention="syscall")
        if reason == DB_REBOOT:
            # The kernel is going away; with core.allow_reboot QEMU resets in
            # place and the next kernel reuses this memory. Never read or
            # write the old rings again: the next kernel's driver configures
            # new ones when it enables portal interrupts.
            self.ring.reset_after_reboot()
            self._configured = False
            return
        self.ring.drain(DOORBELLS.get(reason, f"r{reason}"))

    # ---- shutdown ----

    def drain_before_unload(self) -> None:
        """Before any consumer unloads: everything still in the rings."""
        self.ring.final_drain()

    def uninit(self) -> None:
        self.ring.final_drain()  # no-op after drain_before_unload
        if self.write_stats and self.outdir:
            with open(join(self.outdir, "log_ring.json"), "w") as f:
                json.dump(self.ring.summary(), f, indent=1, default=str)
