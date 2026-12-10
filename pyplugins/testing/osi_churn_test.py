"""OSI queries against tasks that are exiting, exec'ing and being reparented.

Drives igloo_driver's per-task OSI handlers (OSI_PROC, OSI_PROC_EXE,
OSI_MAPPINGS, READ_FDS including AT_FDCWD, READ_PROCARGS, READ_PROCENV) while
the guest (osi_churn.yaml) keeps creating short-lived processes on a second
vCPU. Two triggers:

* ``kill(POKE_PID, 0)`` from the guest's poker loop: list every user process
  (OSI_PROC_HANDLES) and run each per-task op on each pid. By the time a pid
  is queried, many of them have exec'd, exited, become zombies or been reaped,
  which exercises the handlers' "task found but going away" and "no task"
  paths and their reference counting.
* ``exit_group`` of any process: query the exiting task itself (current), and
  its parent by pid.

``kill(DONE_PID, 0)`` writes ``osi_churn.txt`` with the per-op call counts.
Kernel splats (KASAN, refcount, RCU, oops) are caught by test.py's console
scan; leaked task references are caught by the guest script, which compares
the task_struct slab before and after the churn.
"""
from os.path import join

from penguin import Plugin, plugins

POKE_PID = 31249
DONE_PID = 31250
AT_FDCWD = -100
MAX_PIDS_PER_POKE = 48
OPS = ("proc", "exe", "mappings", "fds", "cwd", "args", "env")


class OsiChurnTest(Plugin):
    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        self.calls = {op: 0 for op in OPS}
        self.errors = {op: 0 for op in OPS}
        self.pokes = 0
        self.exits = 0
        self.done = False

        @plugins.syscalls.syscall("on_sys_kill_enter", arg_filters=[POKE_PID, 0])
        def _poke(regs, proto, syscall, *args):
            if self.done:
                return
            self.pokes += 1
            handles = yield from plugins.OSI.get_proc_handles()
            pids = [int(h.pid) for h in (handles or [])][-MAX_PIDS_PER_POKE:]
            for pid in pids:
                yield from self._query(pid)

        @plugins.syscalls.syscall("on_sys_exit_group_enter")
        def _exit(regs, proto, syscall, *args):
            if self.done:
                return
            self.exits += 1
            proc = yield from self._query(None)
            if proc is not None and int(proc.ppid) > 0:
                yield from self._query(int(proc.ppid))

        @plugins.syscalls.syscall("on_sys_kill_enter", arg_filters=[DONE_PID, 0])
        def _done(regs, proto, syscall, *args):
            if self.done:
                return
            self.done = True
            self._write()
            if False:
                yield

    def _one(self, op, gen):
        self.calls[op] += 1
        try:
            return (yield from gen)
        except Exception as e:  # report, don't stop the churn
            self.errors[op] += 1
            self.logger.debug(f"osi_churn: {op} raised {e!r}")
            return None

    def _query(self, pid):
        osi = plugins.OSI
        proc = yield from self._one("proc", osi.get_proc(pid))
        yield from self._one("exe", osi.get_proc_exe(pid))
        yield from self._one("mappings", osi.get_mappings(pid))
        yield from self._one("fds", osi.get_fds(pid=pid))
        yield from self._one("cwd", osi.get_fd_name(AT_FDCWD, pid))
        yield from self._one("args", osi.get_args(pid))
        yield from self._one("env", osi.get_env(pid))
        return proc

    def _write(self):
        total = sum(self.calls.values())
        # Every op must have run often enough to have met exiting tasks.
        ok = self.pokes >= 10 and self.exits >= 50 and min(self.calls.values()) >= 200
        per_op = " ".join(f"{op}={self.calls[op]}/{self.errors[op]}" for op in OPS)
        line = (f"OSI_CHURN={'PASS' if ok else 'FAIL'} pokes={self.pokes} "
                f"exits={self.exits} calls={total} errors={sum(self.errors.values())} "
                f"per_op(calls/errors): {per_op}")
        self.logger.info(line)
        with open(join(self.outdir, "osi_churn.txt"), "w") as f:
            f.write(line + "\n")
