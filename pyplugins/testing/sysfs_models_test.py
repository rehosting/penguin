"""from_plugin handlers for the /sys model test (sysfs_models.yaml).

Covers the handler shapes a from_plugin model accepts: generator and plain
function, current and legacy signature, error returns, short writes and an
exception.
"""
from penguin import plugins, Plugin


class SysfsModelsTest(Plugin):
    def __init__(self):
        self.chunks = []

    def show_chunks(self, ptregs, file, user_buf, size, loff):
        """Generator: list the writes take_two() was given."""
        offset = int((yield from plugins.kffi.deref(loff)))
        data = b",".join(self.chunks)[offset:offset + int(size)]
        yield from plugins.mem.write(user_buf, data)
        yield from plugins.mem.write(loff, offset + len(data))
        ptregs.retval = len(data)

    def take_two(self, ptregs, file, user_buf, size, loff):
        """Generator: accept at most two bytes per write."""
        n = min(2, int(size))
        self.chunks.append((yield from plugins.mem.read(user_buf, n, fmt="bytes")))
        ptregs.retval = n

    def read_eio(self, ptregs, file, user_buf, size, loff):
        """Plain function returning an error."""
        ptregs.retval = -5

    def write_einval(self, ptregs, file, user_buf, size, loff):
        ptregs.retval = -22

    def legacy_read(self, node, filename, user_buf, size, offset, details=None):
        """Plain function, legacy signature; ignores size on purpose."""
        data = (filename + "\n").encode() * 1000
        return data, len(data)

    def legacy_write(self, node, filename, user_buf, size, offset, buf, details=None):
        return size if buf == b"good" else -22

    def raises(self, ptregs, file, user_buf, size, loff):
        raise RuntimeError("sysfs_models_test: expected failure")
