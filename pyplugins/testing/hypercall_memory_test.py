"""
Host side of guest-utils/native/test_hypercall_memory.c: answers its requests
only if every argument arrived whole, and counts them, so that a request whose
memory was not readable at first is seen to run exactly once.
"""

from os.path import join

from penguin import Plugin, plugins

ARGS = tuple(c * 2999 for c in "abcd")
OUTPUT_LEN = 0xfff


class HypercallMemoryTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.seen = []
        self.bad = 0
        plugins.send_hypercall.subscribe("hcmem", self.on_request)

    def on_request(self, num="", *args):
        if num == "unmapped":
            # Its output cannot be delivered.
            return 7, "lost"
        if not num.isdigit() or args != ARGS:
            self.bad += 1
            self.logger.error(f"Request {num!r} has damaged arguments, "
                              f"lengths {[len(a) for a in args]}")
            return 9, "damaged"
        self.seen.append(int(num))
        return 7, f"ok {num} ".ljust(OUTPUT_LEN, "x")

    def uninit(self):
        once = self.seen == list(range(len(self.seen)))
        ok = bool(self.seen) and once and not self.bad
        with open(join(self.outdir, "hypercall_memory_test.txt"), "w") as f:
            f.write(f"{'passed' if ok else 'failed'}: {len(self.seen)} requests, "
                    f"in order and once: {once}, damaged: {self.bad}\n")
