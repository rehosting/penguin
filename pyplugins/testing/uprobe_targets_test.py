"""
Which file a uprobe is placed in, and probes that must not be placed.

/uprobe_targets/a/prog and /uprobe_targets/b/prog are different programs with
the same file name; /uprobe_targets/link is a symlink to a/prog. The guest
runs a/prog 3 times and b/prog twice.
"""

from collections import Counter
from os.path import join

from penguin import plugins, Plugin
from apis.syscalls import ValueFilter

uprobes = plugins.uprobes
syscalls = plugins.syscalls

A = "/uprobe_targets/a/prog"
B = "/uprobe_targets/b/prog"
DONE = "/tmp/uprobe_targets_done"
WANT = {
    "main of a/prog": 3,
    "main of b/prog": 2,
    "test_add in every file": 3,
    "removed at once": 0,
    "missing symbol": 0,
}


class UprobeTargetsTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.count = Counter()

        uprobes.uprobe(A, "main")(self._counter("main of a/prog"))
        uprobes.uprobe(B, "main")(self._counter("main of b/prog"))

        # Known under both names, like libc.so and ld-musl-*.so.1 in a firmware
        plugins.symbols.lookup("/uprobe_targets/link", "test_add")
        uprobes.uprobe(None, "test_add", process_filter="prog")(
            self._counter("test_add in every file"))

        handle = uprobes.uprobe(A, "test_add")(self._counter("removed at once"))
        uprobes.unregister(handle)

        uprobes.uprobe(A, "no_such_function")(self._counter("missing symbol"))

        syscalls.syscall("on_sys_openat_enter", arg_filters=[None, ValueFilter.string_exact(DONE)])(self.done)
        syscalls.syscall("on_sys_open_enter", arg_filters=[ValueFilter.string_exact(DONE)])(self.done)

    def _counter(self, name):
        def cb(regs):
            self.count[name] += 1
        return cb

    def done(self, *args):
        with open(join(self.outdir, "uprobe_targets.txt"), "w") as f:
            for name, want in WANT.items():
                got = self.count[name]
                f.write(f"{name}: {'passed' if got == want else 'FAILED'} ({got}, expected {want})\n")
