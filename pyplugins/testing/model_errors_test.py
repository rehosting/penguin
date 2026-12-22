"""Device models that raise (test_target's pseudofile_model_errors)."""
from penguin import Plugin, plugins


class ModelErrorsTest(Plugin):
    """from_plugin functions with a bug in every operation."""

    def __init__(self):
        self.reads = 0

    def bug(self, ptregs, file, *args):
        raise RuntimeError("model bug")

    def bug_late(self, ptregs, file, user_buf, size, loff):
        """Fails after it answered."""
        ptregs.retval = 4
        yield from plugins.mem.write(user_buf, b"late")
        raise RuntimeError("late model bug")

    def bug_once(self, ptregs, file, user_buf, size, loff):
        self.reads += 1
        if self.reads == 1:
            raise RuntimeError("first read bug")
        yield from plugins.mem.write(user_buf, b"ok")
        ptregs.retval = 2


class RaisingShow:
    def show(self, ptregs, kobj, attr, buf):
        raise RuntimeError("model bug")
