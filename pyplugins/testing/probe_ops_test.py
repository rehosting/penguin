"""
Portal ops issued from a kprobe handler (a probe-context, "atomic" call).

The guest can't sleep in a kprobe handler, so the driver runs only the portal
ops that never sleep there and refuses the rest, answering
HYPER_RESP_WOULDBLOCK to a host that asks for it. This test issues, from one
entry kprobe on do_filp_open scoped to the actor's comm:

* each op that runs in probe context, and checks it returned real data:
  OSI_PROC (current and pid 1), READ_PROCARGS/ARGV and READ_PROCENV for
  current, LOOKUP_NETDEV and GET_NETDEV_STATE for lo,
  SET_PORTALCALL_FASTPATH and SET_SCOPE_ENABLED (each set to the value it
  already has), COPY_BUF_GUEST and TRAMP_GENERATE;
* OSI_PROC_EXE and READ_FDS (fds and cwd), for current and pid 1, which run
  there with a driver whose path lookups are atomic-safe;
* two ops that must be refused there, and checks that they were refused with
  WOULDBLOCK (counted by the portal plugin), not run: READ_PROCARGS for
  another task (pid 1), and OSI_MAPPINGS.

Some of those ops take task_lock (OSI_PROC and OSI_PROC_EXE for pid 1, every
READ_FDS), which the driver only tries in probe context, and not at all from
interrupt context. Whether a kprobe handler runs in interrupt context depends
on the arch and on how the probe fires: a kprobe that traps on a breakpoint
runs under irqentry_nmi_enter() on riscv (do_trap_break) and on x86 before the
probe is optimized (exc_int3), so in_interrupt() is true there; an optimized
x86 kprobe, or arm64's debug exception (ct_nmi_enter() only), is not. So the
test asks the guest: from the handler it calls tracing_gen_ctx_irq_test(),
whose NMI, HARDIRQ, SOFTIRQ and BH_OFF flags are in_interrupt(). In interrupt
context it expects those ops refused with WOULDBLOCK; otherwise it expects
real data. A kernel without that function (before 5.13) expects real data.

It needs a driver with HYPER_RESP_WOULDBLOCK (igloo_driver v0.0.123 or
later); with an older one it reports that and fails. It runs in the default
suite (base_config.yaml); by name: ``test.py -t probe_context_ops.yaml``.
"""

from os.path import join

from penguin import Plugin, plugins
from hyper.consts import HYPER_OP as hop
from hyper.portal import PortalCmd

ACTOR = "po_actor"
TRIGGER_PATH = "/probe_ops_trigger"

# enum trace_flag_type (include/linux/trace_events.h): the bits of
# tracing_gen_ctx_irq_test()'s result >> 16 that together make in_interrupt().
TRACE_FLAG_HARDIRQ = 0x08
TRACE_FLAG_SOFTIRQ = 0x10
TRACE_FLAG_NMI = 0x40
TRACE_FLAG_BH_OFF = 0x80
IN_INTERRUPT_FLAGS = TRACE_FLAG_HARDIRQ | TRACE_FLAG_SOFTIRQ | TRACE_FLAG_NMI | TRACE_FLAG_BH_OFF


class ProbeOpsTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.results = {}   # name -> (ok, detail)
        self.done = False
        self.context = "unknown"
        self.in_irq = False
        self.supported = getattr(hop, "HYPER_RESP_WOULDBLOCK", None) is not None
        plugins.kprobes.kprobe(
            symbol="do_filp_open", on_enter=True, process_filter=ACTOR,
        )(self.on_open)

    def _check(self, name, ok, detail=""):
        self.results[name] = (bool(ok), detail)
        self.logger.info(f"probe_ops: {name}: {'ok' if ok else 'FAILED'} {detail}")

    def _refused(self):
        return getattr(plugins.portal, "wouldblock_refusals", 0)

    def _expect_ran(self, name, before, ok, detail=""):
        # The op must have run: real data, and no refusal counted.
        refused = self._refused() - before
        self._check(name, ok and refused == 0, f"{detail} refused={refused}")

    def _expect_ran_unless_irq(self, name, before, ok, detail=""):
        # An op that takes task_lock: the driver refuses it from interrupt
        # context (in_interrupt()), so there it must be refused, not run.
        if not self.in_irq:
            self._expect_ran(name, before, ok, detail)
            return
        refused = self._refused() - before
        self._check(name, refused >= 1,
                    f"{detail} refused={refused} (expected: probe runs in interrupt context)")

    def _probe_in_interrupt(self):
        """Whether this probe handler runs in interrupt context, as the guest
        sees it: in_interrupt() from tracing_gen_ctx_irq_test(), called from
        the handler. False when the kernel has no such function (< 5.13)."""
        if plugins.kffi.get_function_address("tracing_gen_ctx_irq_test") is None:
            self.context = "unknown (no tracing_gen_ctx_irq_test); expecting task-context results"
            return False
        ctx = yield from plugins.kffi.call("tracing_gen_ctx_irq_test", 0)
        if ctx is None:
            self.context = "unknown (tracing_gen_ctx_irq_test call failed); expecting task-context results"
            return False
        flags = (int(ctx) >> 16) & 0xff
        in_irq = bool(flags & IN_INTERRUPT_FLAGS)
        self.context = f"in_interrupt={int(in_irq)} trace_flags={flags:#x}"
        return in_irq

    def on_open(self, pt_regs):
        if self.done:
            return
        name = yield from self._read_filp_path(pt_regs)
        if not name or TRIGGER_PATH not in name:
            return
        self.done = True

        self.in_irq = yield from self._probe_in_interrupt()
        self.logger.info(f"probe_ops: probe context: {self.context}")

        b = self._refused()
        proc = yield from plugins.osi.get_proc()
        self._expect_ran("osi_proc_current", b, proc is not None and proc.pid > 0
                         and ACTOR in (proc.name or ""),
                         f"name={getattr(proc, 'name', None)!r}")

        b = self._refused()
        proc1 = yield from plugins.osi.get_proc(1)
        self._expect_ran_unless_irq("osi_proc_pid1", b, proc1 is not None and proc1.pid == 1)

        b = self._refused()
        raw = yield PortalCmd(hop.HYPER_OP_READ_PROCARGS)
        self._expect_ran("read_procargs_current", b, raw and b"busybox" in raw,
                         f"raw={raw[:60] if raw else raw!r}")

        if getattr(hop, "HYPER_OP_READ_PROCARGV", None) is not None:
            b = self._refused()
            raw = yield PortalCmd(hop.HYPER_OP_READ_PROCARGV, addr=0)
            self._expect_ran("read_procargv_current", b, raw and b"busybox\0" in raw,
                             f"raw={raw[:60] if raw else raw!r}")

        b = self._refused()
        raw = yield PortalCmd(hop.HYPER_OP_READ_PROCENV)
        self._expect_ran("read_procenv_current", b, raw and b"PROBE_OPS_ENV=1" in raw,
                         f"len={len(raw) if raw else raw}")

        b = self._refused()
        ptr = yield from plugins.netdevs.lookup_netdev("lo")
        self._expect_ran("lookup_netdev", b, bool(ptr), f"ptr={ptr}")

        b = self._refused()
        buf = b"lo\0"
        state = yield PortalCmd(hop.HYPER_OP_GET_NETDEV_STATE, 0, len(buf), None, buf)
        self._expect_ran("get_netdev_state", b, state is not None, f"state={state}")

        # Global switches: set each to the value it already has.
        b = self._refused()
        fast = yield from plugins.kffi.call("portalcall_fastpath_is_enabled")
        ok = yield PortalCmd(hop.HYPER_OP_SET_PORTALCALL_FASTPATH, addr=1 if fast else 0)
        self._expect_ran("set_portalcall_fastpath", b, fast is not None, f"value={fast} reply={ok}")

        b = self._refused()
        scope_on = bool(getattr(getattr(plugins, "scope", None), "_enable_sent", False))
        yield PortalCmd(hop.HYPER_OP_SET_SCOPE_ENABLED, addr=1 if scope_on else 0)
        self._expect_ran("set_scope_enabled", b, True, f"value={scope_on}")

        b = self._refused()
        addr = yield from plugins.mem.copy_buf_guest(b"probe-ops-copy\0")
        back = None
        if addr:
            back = yield from plugins.mem.read_bytes(addr, 15)
        self._expect_ran("copy_buf_guest", b, back == b"probe-ops-copy\0", f"addr={addr:#x}" if addr else "addr=0")

        b = self._refused()
        tramp = yield from plugins.kffi.generate_trampoline()
        self._expect_ran("tramp_generate", b, tramp and tramp["status"] == 0 and tramp["tramp_addr"],
                         f"{tramp}")

        # Must be refused here, with WOULDBLOCK.
        b = self._refused()
        raw = yield PortalCmd(hop.HYPER_OP_READ_PROCARGS, pid=1)
        self._check("refused_read_procargs_pid1", raw is None and self._refused() - b == 1,
                    f"raw={raw!r} refused={self._refused() - b}")

        # OSI_PROC_EXE and READ_FDS: run in probe context with a driver that
        # has the atomic-safe d_path paths, refused with an older one.
        b = self._refused()
        exe = yield from plugins.osi.get_proc_exe()
        self._expect_ran("osi_proc_exe_current", b, exe and exe.endswith("/busybox"), f"exe={exe!r}")

        b = self._refused()
        exe1 = yield from plugins.osi.get_proc_exe(1)
        self._expect_ran_unless_irq("osi_proc_exe_pid1", b, exe1 and exe1.startswith("/") and exe1 != "[???]",
                                    f"exe={exe1!r}")

        b = self._refused()
        fds = yield from plugins.osi.get_fds()
        names = [getattr(f, "name", None) for f in fds or []]
        self._expect_ran_unless_irq("read_fds_current", b, len(names) >= 3 and all(names),
                                    f"fds={[(getattr(f, 'fd', None), n) for f, n in zip(fds or [], names)][:6]}")

        b = self._refused()
        fds1 = yield from plugins.osi.get_fds(1)
        self._expect_ran_unless_irq("read_fds_pid1", b, len(fds1 or []) >= 1 and all(getattr(f, "name", None) for f in fds1),
                                    f"n={len(fds1 or [])}")

        b = self._refused()
        cwd = yield from plugins.osi.get_cwd()
        self._expect_ran_unless_irq("read_fds_cwd_current", b, cwd is not None and cwd.startswith("/"), f"cwd={cwd!r}")

        b = self._refused()
        cwd1 = yield from plugins.osi.get_cwd(1)
        self._expect_ran_unless_irq("read_fds_cwd_pid1", b, cwd1 is not None and cwd1.startswith("/"), f"cwd={cwd1!r}")

        # Still refused here: OSI_MAPPINGS takes the mmap lock.
        b = self._refused()
        maps = yield from plugins.osi.get_mappings()
        self._check("refused_osi_mappings", self._refused() - b >= 1,
                    f"refused={self._refused() - b} maps={len(getattr(maps, 'mappings', []) or [])}")

    def _read_filp_path(self, pt_regs):
        # do_filp_open(int dfd, struct filename *pathname, ...) -> arg index 1.
        ptr = pt_regs.get_args(5)[1]
        if not ptr:
            return None
        sf = yield from plugins.kffi.read_type(ptr, "struct filename")
        if sf is None:
            return None
        return (yield from plugins.mem.read_str(sf.name.address))

    def uninit(self):
        with open(join(self.outdir, "probe_ops_test.txt"), "w") as f:
            if not self.supported:
                f.write("driver has no HYPER_RESP_WOULDBLOCK: not supported\n")
            if not self.done:
                f.write("trigger never seen\n")
            else:
                f.write(f"probe context: {self.context}\n")
            for name, (ok, detail) in self.results.items():
                f.write(f"{name}: {'PASSED' if ok else 'FAILED'} {detail}\n")
            all_ok = (self.supported and self.done and len(self.results) >= 18
                      and all(ok for ok, _ in self.results.values()))
            f.write("probe ops test passed\n" if all_ok else "probe ops test FAILED\n")
