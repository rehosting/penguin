"""Checks task_report against processes with a known state (test_target
task_report.yaml).

The guest starts four processes and sends ``task_report_check`` with their pids. The
report runs on its own thread, because it pauses the vCPU that is in this
handler. The guest polls ``task_report_done`` before it stops them.
"""
import threading
from os.path import join

from penguin import Plugin, plugins, yaml


class TaskReportTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.done = False

    @plugins.SendHypercall.subscribe("task_report_check")
    def check(self, *pids):
        threading.Thread(target=self._check, args=([int(p) for p in pids],), daemon=True).start()
        return 0, ""

    @plugins.SendHypercall.subscribe("task_report_done")
    def is_done(self):
        return int(self.done), ""

    def _check(self, pids):
        try:
            result = "\n".join(self._problems(*pids)) or "TASK_REPORT=PASS"
        except Exception as e:
            result = repr(e)
        with open(join(self.outdir, "task_report_test.txt"), "w") as f:
            f.write(result + "\n")
        self.done = True

    def _problems(self, parent, reader, listener, sleeper, spinner):
        plugins.task_report.write("tasks_test.yaml")
        with open(join(self.outdir, "tasks_test.yaml")) as f:
            report = yaml.safe_load(f)
        by_pid = {t["pid"]: t for t in report["tasks"]}
        waits = {reader: (("read",), "/tmp/task_report.fifo"),
                 listener: (("accept", "accept4"), "socket:["),
                 sleeper: (("nanosleep", "nanosleep_time32", "clock_nanosleep",
                            "clock_nanosleep_time32"), "")}
        if report["incomplete"]:
            yield f"incomplete: {report['incomplete']}"
        # On MIPS the scheduler clock can stand still (see task_report.yaml).
        # The report must then give no times, and its own numbers must show it.
        counted = "cpu_ms" not in report["missing"]
        if not counted and not report["arch"].startswith("mips"):
            yield f"no CPU times: {report['missing']['cpu_ms']}"
        ticks, clock = report["timer_ticks"], report["scheduler_clock_seconds"]
        # All of these kernels have at least 100 ticks a second, at most 250.
        if not counted and clock >= ticks * 0.005 or counted and clock < (ticks - 1) * 0.002:
            yield f"the clock advanced {clock} s in {ticks} ticks, missing: {report['missing']}"
        for pid in (reader, listener, sleeper, spinner):
            task = by_pid.get(pid)
            if task is None:
                yield f"pid {pid} is not in the report"
                continue
            state = "running" if pid == spinner else "sleeping"
            if (task["state"], task["parent"], task["tgid"]) != (state, parent, pid):
                yield f"expected {state}, parent {parent}: {task}"
            if not counted:
                if task["cpu_ms"] is not None:
                    yield f"a CPU time although none was counted: {task}"
            elif (task["cpu_ms"] > 100) != (pid == spinner):
                yield f"unexpected CPU time: {task}"
            if pid == spinner and "syscall" in task:
                yield f"a task interrupted in user mode has a call: {task}"
            if pid in waits and "syscall, file" not in report["missing"]:
                calls, file = waits[pid]
                if task.get("syscall") not in calls or not task.get("file", "").startswith(file):
                    yield f"expected {calls} on {file!r}: {task}"
