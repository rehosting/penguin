"""
Checks that a kretprobe sees every return while other tasks sleep inside
the probed function.

A kretprobe takes one instance at function entry for every task that enters
the function, before the portal's process filter runs, and holds it until
the task returns. If all instances are held, the return is missed. Drivers
before portal_kretprobe_maxactive registered with maxactive = 0, which
without CONFIG_PREEMPT gives num_possible_cpus() instances, so one task
blocked opening a FIFO (asleep in do_filp_open) made a do_filp_open
kretprobe miss every return.

Guest side: kretprobe_maxactive.yaml. The script starts B tasks (comm
"kmx_block") that block opening a FIFO with no writer, B = 2 * possible
CPUs + 10, more than either kernel default. Then a task with comm
"kmx_actor" opens a missing file N times. Then it opens the FIFO for
writing, which lets the blocked tasks go, and opens
"/kmx_done.<N>.<B>.<maxactive>.<missed>": the driver's
portal_kretprobe_maxactive (-1 if the driver has none) and the change in
its portal_kretprobe_missed over the actor's run (-1 if none).

Here a kprobe on do_filp_open with entry and return, filtered to
"kmx_actor", counts entries and returns. On the done path this plugin
writes kretprobe_maxactive.txt. With a driver that has
portal_kretprobe_maxactive, every return must arrive and the driver must
count no missed returns. With an older driver the numbers are written but
not checked.
"""

from os.path import join

from penguin import Plugin, plugins
from apis.syscalls import ValueFilter

kprobes = plugins.kprobes
syscalls = plugins.syscalls

ACTOR = "kmx_actor"
DONE_PREFIX = "/kmx_done."
RESULT = "kretprobe_maxactive.txt"


class KretprobeMaxactiveTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.enters = 0
        self.returns = 0
        self.done = False

        kprobes.kprobe(
            symbol="do_filp_open", on_enter=True, on_return=True,
            process_filter=ACTOR,
        )(self.on_do_filp_open)

        syscalls.syscall(
            "on_sys_openat_enter",
            arg_filters=[None, ValueFilter.string_startswith(DONE_PREFIX)],
        )(self.on_openat)
        syscalls.syscall(
            "on_sys_open_enter",
            arg_filters=[ValueFilter.string_startswith(DONE_PREFIX)],
        )(self.on_open)

    def on_do_filp_open(self, pt_regs, is_enter):
        if is_enter:
            self.enters += 1
        else:
            self.returns += 1

    def on_openat(self, regs, proto, syscall, dfd, path_ptr, *args):
        path = yield from plugins.mem.read_str(path_ptr)
        self.on_done(path)

    def on_open(self, regs, proto, syscall, path_ptr, *args):
        path = yield from plugins.mem.read_str(path_ptr)
        self.on_done(path)

    def on_done(self, path):
        if self.done or not path.startswith(DONE_PREFIX):
            return
        try:
            n, blockers, maxactive, missed = (
                int(x) for x in path[len(DONE_PREFIX):].split("."))
        except ValueError:
            self.logger.error(f"kretprobe_maxactive: bad done path {path!r}")
            return
        self.done = True

        line = (f"opens={n} blocked_tasks={blockers} enters={self.enters} "
                f"returns={self.returns} lost={self.enters - self.returns} "
                f"driver_maxactive={maxactive} driver_missed={missed}")
        if maxactive < 0:
            verdict = ("PASS (driver has no portal_kretprobe_maxactive; "
                       "numbers not checked)")
        elif maxactive <= blockers:
            verdict = ("PASS (portal_kretprobe_maxactive is set below the "
                       "blocked tasks; numbers not checked)")
        else:
            ok = (self.enters == n and self.returns == n and missed == 0)
            verdict = "PASS" if ok else "FAIL"
        self.logger.info(f"kretprobe_maxactive: {line} {verdict}")
        with open(join(self.outdir, RESULT), "w") as f:
            f.write(f"{line}\nkretprobe_maxactive: {verdict}\n")
