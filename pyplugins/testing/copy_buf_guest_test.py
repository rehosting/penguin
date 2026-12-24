"""
Checks that mem.copy_buf_guest allocates the whole buffer, for sizes around one
and two portal regions and for a large one. ksize() gives the real size of each
allocation: data written past a too small one still reads back, so comparing the
contents alone is not enough. Guest side: copy_buf_guest.yaml.
"""

from os.path import join

from penguin import Plugin, plugins
from apis.syscalls import ValueFilter

DONE = "/copy_buf_guest_go"
RESULT = "copy_buf_guest.txt"


class CopyBufGuestTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.done = False
        for name in ("open", "openat"):
            path = [ValueFilter.string_exact(DONE)]
            plugins.syscalls.syscall(
                f"on_sys_{name}_enter",
                arg_filters=path if name == "open" else [None] + path,
            )(self.on_open)

    def on_open(self, regs, proto, syscall, *args):
        if self.done:
            return
        self.done = True
        region = plugins.portal.regions_size
        bad = []
        sizes = (1, region - 1, region, region + 1, 2 * region - 1, 2 * region, 2 * region + 1, 100_003)
        for size in sizes:
            data = bytes((i * 7 + size) % 251 for i in range(size))
            addr = yield from plugins.mem.copy_buf_guest(data)
            if not addr:
                bad.append(f"{size}: not allocated")
                continue
            room = yield from plugins.kffi.call("ksize", addr)
            back = yield from plugins.mem.read_bytes(addr, size, required=True)
            self.logger.info(f"copy_buf_guest {size} bytes: allocation holds {room}")
            if room is None or room < size:
                # Its neighbours may be damaged: don't touch the heap again.
                bad.append(f"{size}: allocation holds {room}")
                break
            if back != data:
                bad.append(f"{size}: reads back different")
            yield from plugins.kffi.kfree(addr)
        with open(join(self.outdir, RESULT), "w") as f:
            f.write("copy_buf_guest: " + ("; ".join(bad) if bad else f"PASS ({len(sizes)} sizes)") + "\n")
