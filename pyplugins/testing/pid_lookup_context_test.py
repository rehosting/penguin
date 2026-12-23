"""
Modelled /proc/<pid> entries are created outside probe handlers.

The driver adds a modelled name to /proc/<pid> when a lookup there misses. The
inode it creates is a GFP_KERNEL allocation, which may sleep, so it must not
happen inside the driver's kretprobe on proc_tgid_base_lookup().

A kprobe that is hit while another kprobe's handler runs on the same CPU is
only counted as missed, and its handler is not called. So a kprobe on
proc_get_inode(), which creates the inode, sees the call only if it was made
outside a probe handler. The script opens two modelled names as comm
"plc_actor", each for the first time; both must be seen.
"""

from os.path import join

from penguin import Plugin, plugins

ACTOR = "plc_actor"
EXPECTED = 2


class PidLookupContextTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.seen = 0
        plugins.kprobes.kprobe(
            symbol="proc_get_inode", on_enter=True, process_filter=ACTOR,
        )(self.on_get_inode)

    def on_get_inode(self, pt_regs):
        self.seen += 1

    def uninit(self):
        ok = self.seen >= EXPECTED
        with open(join(self.outdir, "pid_lookup_context_test.txt"), "w") as f:
            f.write(f"inodes created outside a probe handler: {self.seen} (expected {EXPECTED})\n")
            f.write(f"pid lookup context test {'passed' if ok else 'FAILED'}\n")
