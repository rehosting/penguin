"""
Checks that every probe-context portal event the guest causes either reaches
the host or is counted as dropped by the driver, while the guest is under
memory pressure and while the driver is forced onto its fallback paths.

Every portal call needs a region page. Calls made from probe handlers
(kprobes, kretprobes, the dequeue_signal() kretprobe, the do_exit kprobe,
trampolines) cannot sleep: they use a per-CPU reserved page, else
GFP_ATOMIC. When neither is available the driver drops the call and counts
it in /sys/module/igloo/parameters/portal_dropped. This test makes the guest
cause a known number of each kind of event and compares what arrived here
with what the guest caused and what the driver says it dropped.

Guest side: /tests/portal_mem_pressure.sh (patches/tests/portal_mem_pressure.sh,
shared by portal_mem_pressure.yaml and the heavier portal_stress.yaml). The
guest runs the same set of events in phases, each with its own tag:

  p  a tmpfs hog holds MemFree a margin above the zone watermarks
     (MP_DEEP=1: at the low watermark)
  a  driver knob portal_atomic_slots=0: every atomic call takes the
     GFP_ATOMIC fallback. Everything must arrive.
  n  also portal_fail_atomic_alloc=1: every atomic call is dropped. What
     doesn't arrive must be counted as dropped; the driver may count a
     few more, up to the other tasks' exits phase a saw.

The knobs exist only in drivers built with IGLOO_TEST_KNOBS=1; with any other
driver, phases a and n are skipped.

Each phase's events are scoped to the script's own tasks by comm or path:

  * kprobe + kretprobe on the kill syscall, process_filter "mp_kp_<tag>":
    "kill -0 $$" N times, one kill() each, which sends nothing and never
    sleeps.
  * signal_monitor hook, comm "mp_sig_<tag>": N self-sent, trapped SIGUSR1.
  * exit_monitor, comm "mp_exit_<tag>": N subshells rename themselves and
    exit. The actors' own exits (comms mp_{kp,sig,xw,sys,net}_<tag>) are
    counted as "actor_exit".
  * syscall hook with a string filter on opens of "/mp_syscall_<tag>" (this
    path may sleep, so it is the control).
  * with MP_NET (and the plugin argument net: true): a kprobe on ip_rcv() with no process filter, which runs in
    softirq context; the guest sends that many loopback datagrams and
    reports the IPv4 InReceives delta. Counted between the phase's begin and
    sent markers.
  * with the plugin argument nest=K: in phase p, each kill() kprobe entry
    calls a kffi callback trampoline that calls itself until K deep, so
    portal calls nest K+1 deep on one CPU ("callback").

The guest opens "/mp_begin.<tag>" before a phase and
"/mp_sent.<tag>.<n>.<groups>.<kprobe>.<signal>.<exit>.<syscall>.<net>.<actors>.<dropped>.<overflow>"
after it: what it caused (-1 if an actor was killed before it could say,
which under pressure means the OOM killer; net -2 when off) and the change in
the driver's portal_dropped and portal_slot_overflow (-1 when the driver has
none). At the end it opens
"/mp_done.<N>.<dropped>.<overflow>.<max_depth>.<forced>". The host then
writes portal_mem_pressure.txt.
"""

import re
from collections import defaultdict
from os.path import join

from penguin import Plugin, plugins
from apis.syscalls import ValueFilter

kprobes = plugins.kprobes
syscalls = plugins.syscalls

TAGS = ("p", "a", "n")
KINDS = ("kprobe_enter", "kretprobe_return", "signal", "exit", "actor_exit",
         "net", "callback", "syscall_strfilter")
# Portal calls made from probe context (the others are sleepable).
ATOMIC_KINDS = ("kprobe_enter", "kretprobe_return", "signal", "exit", "actor_exit",
                "net", "callback")
ACTOR_PREFIXES = ("mp_kp_", "mp_sig_", "mp_xw_", "mp_sys_", "mp_net_")
SYSCALL_PREFIX = "/mp_syscall_"
START_PATH = "/mp_start"
BEGIN_PREFIX = "/mp_begin."
SENT_PREFIX = "/mp_sent."
DONE_PREFIX = "/mp_done."


class PortalMemPressureTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.nest = int(self.get_arg("nest") or 0)
        self.net = bool(self.get_arg("net"))
        self.counts = defaultdict(int)     # (tag, kind) -> events received
        self.nested_attempts = defaultdict(int)  # tag -> nested trampoline calls made
        self.sent = {}                     # tag -> phase record from the guest
        self.window = None                 # tag of the phase in progress
        self.tramp = None
        self.done = False

        sym = self._kill_symbol()
        if sym is None:
            self.logger.error("portal_mem_pressure: no kill syscall symbol found")
        for tag in TAGS:
            if sym is not None:
                kprobes.kprobe(
                    symbol=sym, on_enter=True, on_return=True,
                    process_filter=f"mp_kp_{tag}",
                )(self._kill_counter(tag))
            plugins.signal_monitor.register_hook(sig=0, procname=f"mp_sig_{tag}")
        if self.net:
            kprobes.kprobe(symbol="ip_rcv", on_enter=True, on_return=False)(self.on_ip_rcv)

        plugins.subscribe(plugins.signal_monitor, "signal_deliver", self.on_signal)
        # The do_exit hook is enabled only while the test runs (see on_start),
        # so nothing else in the suite pays for an exit event per process.
        plugins.subscribe(plugins.exit_monitor, "proc_exit", self.on_exit)

        for prefix, cb in ((START_PATH, self.on_start_path),
                           (BEGIN_PREFIX, self.on_begin_path),
                           (SYSCALL_PREFIX, self.on_syscall_path),
                           (SENT_PREFIX, self.on_sent_path),
                           (DONE_PREFIX, self.on_done_path)):
            syscalls.syscall("on_sys_openat_enter",
                             arg_filters=[None, ValueFilter.string_startswith(prefix)])(self._openat(cb))
            syscalls.syscall("on_sys_open_enter",
                             arg_filters=[ValueFilter.string_startswith(prefix)])(self._open(cb))

    @staticmethod
    def _kill_symbol():
        # The syscall table entry: __<arch>_sys_kill with syscall wrappers
        # (newer kernels), sys_kill without them.
        names = set(plugins.kffi.ffi.search_symbols("*sys_kill"))
        for name in sorted(names):
            if re.fullmatch(r"__(x64|arm64|riscv|powerpc|loongarch)_sys_kill", name):
                return name
        for name in ("sys_kill", "SyS_kill", "__se_sys_kill"):
            if name in names:
                return name
        return None

    def _kill_counter(self, tag):
        # One probe per phase, so the count needs no portal op.
        def on_kill(pt_regs, is_enter):
            self.counts[(tag, "kprobe_enter" if is_enter else "kretprobe_return")] += 1
            if is_enter and tag == "p" and self.nest > 0 and self.tramp is not None:
                self.nested_attempts[tag] += 1
                yield from plugins.kffi.call(self.tramp, self.nest)
        return on_kill

    def _nested(self, pt_regs, depth):
        # A trampoline hit inside the kprobe's portal call (or inside the
        # previous level's): one portal call deeper on this CPU.
        self.counts[("p", "callback")] += 1
        depth = int(depth)
        if depth > 1:
            self.nested_attempts["p"] += 1
            yield from plugins.kffi.call(self.tramp, depth - 1)
        return depth

    def on_ip_rcv(self, pt_regs):
        if self.window is not None:
            self.counts[(self.window, "net")] += 1

    @staticmethod
    def _tag_of(comm, prefix):
        if comm.startswith(prefix) and comm[len(prefix):] in TAGS:
            return comm[len(prefix):]
        return None

    def on_signal(self, cpu, event):
        tag = self._tag_of(event.comm, "mp_sig_")
        if tag:
            self.counts[(tag, "signal")] += 1

    def on_exit(self, cpu, event):
        tag = self._tag_of(event.comm, "mp_exit_")
        if tag:
            self.counts[(tag, "exit")] += 1
            return
        for prefix in ACTOR_PREFIXES:
            tag = self._tag_of(event.comm, prefix)
            if tag:
                self.counts[(tag, "actor_exit")] += 1
                return
        if self.window is not None:
            self.counts[(self.window, "other_exit")] += 1

    @staticmethod
    def _openat(cb):
        def on_openat(regs, proto, syscall, dfd, path_ptr, *args):
            path = yield from plugins.mem.read_str(path_ptr)
            yield from cb(path) or ()
        return on_openat

    @staticmethod
    def _open(cb):
        def on_open(regs, proto, syscall, path_ptr, *args):
            path = yield from plugins.mem.read_str(path_ptr)
            yield from cb(path) or ()
        return on_open

    def on_start_path(self, path):
        if path != START_PATH:
            return
        plugins.exit_monitor.enable()
        if self.nest > 0 and self.tramp is None:
            # Made here, from a sleepable syscall hook, not from the probe.
            self.tramp = yield from plugins.kffi.callback(self._nested)

    def on_begin_path(self, path):
        tag = path[len(BEGIN_PREFIX):]
        if tag in TAGS:
            self.window = tag

    def on_syscall_path(self, path):
        tag = path[len(SYSCALL_PREFIX):]
        if tag in TAGS:
            self.counts[(tag, "syscall_strfilter")] += 1

    def on_sent_path(self, path):
        try:
            f = [int(x) for x in path[len(SENT_PREFIX) + 2:].split(".")]
            tag = path[len(SENT_PREFIX)]
            n, groups, kp, sig, ex, sys_, net, actors, dropped, overflow = f
        except (ValueError, IndexError):
            self.logger.error(f"portal_mem_pressure: bad sent path {path!r}")
            return
        self.window = None
        self.sent[tag] = {
            "want": n * groups, "dropped": dropped, "overflow": overflow,
            "kinds": {"kprobe_enter": kp, "kretprobe_return": kp, "signal": sig,
                      "exit": ex, "actor_exit": actors, "net": net,
                      "callback": self.nested_attempts[tag] if tag == "p" and self.nest > 0 else -2,
                      "syscall_strfilter": sys_},
        }

    def on_done_path(self, path):
        if self.done:
            return
        try:
            n, dropped, overflow, depth, forced = (int(x) for x in path[len(DONE_PREFIX):].split("."))
        except ValueError:
            self.logger.error(f"portal_mem_pressure: bad done path {path!r}")
            return
        self.done = True
        plugins.exit_monitor.disable()
        lines, problems, incomplete = [], [], []
        for tag in TAGS:
            if tag not in self.sent:
                continue
            rec = self.sent[tag]
            missing = extra = atomic_sent = 0
            for kind in KINDS:
                s = rec["kinds"][kind]
                got = self.counts[(tag, kind)]
                if s == -2:     # not run in this configuration
                    continue
                if s < 0:
                    incomplete.append(f"{tag}:{kind}")
                    lines.append(f"{tag} {kind} sent=unknown got={got}")
                    continue
                if kind in ("kprobe_enter", "kretprobe_return", "signal", "exit",
                            "syscall_strfilter") and s < rec["want"]:
                    incomplete.append(f"{tag}:{kind}")
                missing += max(s - got, 0)
                extra += max(got - s, 0)
                if kind in ATOMIC_KINDS:
                    atomic_sent += s
                lines.append(f"{tag} {kind} sent={s} got={got}")
            d, o = rec["dropped"], rec["overflow"]
            other = self.counts[(tag, "other_exit")]
            lines.append(f"{tag} total: not_delivered={missing} driver_dropped={d} "
                         f"slot_overflow={o} atomic_events={atomic_sent} other_exits_seen={other} "
                         f"over_delivered={extra}")
            if extra:
                problems.append(f"phase {tag}: {extra} events arrived that the guest did not send")
            if tag == "p":
                # Background exits (the hog's helpers) can be dropped too, so
                # drops may exceed what this phase's events lost.
                if d < 0 and missing:
                    problems.append(f"phase p: {missing} events lost and the driver has no portal_dropped")
                elif d >= 0 and missing > d:
                    problems.append(f"phase p: {missing} events lost, only {d} counted as dropped")
            elif tag == "a":
                if missing or d:
                    problems.append(f"phase a: GFP_ATOMIC fallback lost {missing} events, dropped {d}")
                if o < atomic_sent:
                    problems.append(f"phase a: slot_overflow {o} < {atomic_sent} atomic events: fallback not forced")
            elif tag == "n":
                # Exits of other tasks in the window (not this test's actors)
                # are dropped too and can't be told apart here. Phase a runs
                # the same workload with nothing dropped, so the exits it saw
                # bound how many such drops to expect.
                bg = self.counts[("a", "other_exit")] if "a" in self.sent else 0
                if not missing <= d <= missing + bg:
                    problems.append(f"phase n: {missing} events not delivered but {d} counted as dropped"
                                    f" (other exits in phase a: {bg})")
                if d <= 0:
                    problems.append("phase n: nothing dropped: forced failure did not take effect")
        lines.append(f"phases={''.join(t for t in TAGS if t in self.sent)}")
        lines.append(f"driver_portal_dropped={dropped}")
        lines.append(f"driver_portal_slot_overflow={overflow}")
        lines.append(f"driver_portal_max_depth={depth}")
        lines.append("forced_fallbacks=" + {1: "ran", -1: "skipped"}.get(forced, str(forced)))
        if incomplete:
            lines.append("incomplete=" + ",".join(incomplete))
        for p in problems:
            lines.append("problem: " + p)
        ok = not problems and not incomplete and "p" in self.sent
        lines.append("portal_mem_pressure: " + ("PASS" if ok else "FAIL"))
        for line in lines:
            self.logger.info(line)
        with open(join(self.outdir, "portal_mem_pressure.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
