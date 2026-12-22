"""
What the tracing plugins write down, against calls whose values are known:
HookLogger lines, backtraces, and the exec rows in plugins.db.
"""

import re
from os.path import join

from penguin import plugins, Plugin
from pengutils.events import Exec
from apis.syscalls import ValueFilter

PROG = "/trace_records/prog"
DONE = "/tmp/trace_records_done"
# dd reads the 13-byte file; the buffer after it is not cleared
READ = re.compile(r'syscall:sys_read\(0\(/trace_records/text\), "trace records.*?", 64\) = 13$', re.S | re.M)


class TraceRecordsTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.frames = []
        hl = plugins.hooklogger
        hl.register_uprobe(PROG, "test_add", "test_add(%d, %d) = %d", logfile="trace_uprobe.log")
        hl.register_syscall("sys_read", "sys_read(%fd, %s:out, %d) = %d",
                            process_filter="busybox", logfile="trace_syscall.log")
        plugins.uprobes.uprobe(PROG, "test_add")(self.on_add)
        syscalls = plugins.syscalls
        syscalls.syscall("on_sys_openat_enter", arg_filters=[None, ValueFilter.string_exact(DONE)])(self.done)
        syscalls.syscall("on_sys_open_enter", arg_filters=[ValueFilter.string_exact(DONE)])(self.done)

    def on_add(self, regs):
        self.frames = yield from plugins.unwind.unwind(regs)

    def lines(self, name):
        try:
            with open(join(self.outdir, name), errors="replace") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def done(self, *args):
        plugins.DB.flush()
        execs = [e for e in plugins.DB.query(Exec) if e.procname == PROG]
        syscall_log = "\n".join(self.lines("trace_syscall.log"))
        results = {
            "uprobe": (self.lines("trace_uprobe.log"), lambda v: v == ["prog:test_add(3, -5) = -2"]),
            "syscall": (syscall_log, lambda v: READ.search(v)),
            "backtrace": ([f["symbol"] for f in self.frames], lambda v: v[:2] == ["test_add", "main"]),
            "exec row": ([(e.procname, e.proc_id) for e in execs], lambda v: len(v) == 1 and v[0][1] > 0),
        }
        with open(join(self.outdir, "trace_records.txt"), "w") as f:
            for name, (value, ok) in results.items():
                f.write(f"{name}: {'passed' if ok(value) else 'FAILED'} {value!r}\n")
