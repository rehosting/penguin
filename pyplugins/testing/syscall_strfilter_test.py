"""
String argument filters on syscall hooks (exact / startswith / endswith /
contains), including patterns longer than 256 bytes and filters that must
not match. The driver copies each guest string once before matching; these
cases check that the copy gives the same answers as reading the string
directly. Kept apart from syscall_test so it can run in the full suite.
"""

from os.path import join

from penguin import plugins, Plugin
from apis.syscalls import ValueFilter

syscalls = plugins.syscalls

# Longer than the 256-byte fast path the driver's string filters used to have.
LONG_PATH = "/tmp/sf_long_" + "x" * 300

# (filter kind, pattern, label) that the guest script makes match
POSITIVE = [
    ("string_exact", "/tmp/sf_exact", "exact"),
    ("string_startswith", "/tmp/sf_prefix_", "startswith"),
    ("string_endswith", ".sf_sfx", "endswith"),
    ("string_contains", "sf_middle", "contains"),
    ("string_exact", LONG_PATH, "long exact"),
    ("string_endswith", "x" * 280, "long endswith"),
]

# (filter kind, pattern, label) that nothing the guest opens may match
NEGATIVE = [
    # guest opens /tmp/sf_exact (and /tmp/sf_exac): neither equals this
    ("string_exact", "/tmp/sf_exact_longer", "exact longer"),
    ("string_exact", "/tmp/sf_exac_", "exact shorter"),
    # guest opens /tmp/sf_neg: shorter than the prefix
    ("string_startswith", "/tmp/sf_neg_long_prefix", "startswith"),
    # guest opens /tmp/x.sf_nsfx.no
    ("string_endswith", ".sf_nsfx", "endswith"),
    ("string_contains", "sf_absent", "contains"),
    # guest opens LONG_PATH, a strict prefix of this
    ("string_exact", LONG_PATH + "z", "long exact"),
]


class SyscallStrfilterTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.seen = set()
        for kind, pattern, label in POSITIVE:
            self._hook(kind, pattern, self._positive(label))
        for kind, pattern, label in NEGATIVE:
            self._hook(kind, pattern, self._negative(label))

    def _hook(self, kind, pattern, func):
        flt = getattr(ValueFilter, kind)
        syscalls.syscall("on_sys_openat_enter", arg_filters=[None, flt(pattern)])(func)
        syscalls.syscall("on_sys_open_enter", arg_filters=[flt(pattern)])(func)

    def _record(self, line):
        with open(join(self.outdir, "syscall_strfilter.txt"), "a") as f:
            f.write(line + "\n")

    def _positive(self, label):
        def handler(regs, proto, syscall, *args):
            if label not in self.seen:
                self.seen.add(label)
                self._record(f"strfilter {label}: passed")
        return handler

    def _negative(self, label):
        def handler(regs, proto, syscall, *args):
            self._record(f"strfilter {label}: unexpected match")
        return handler
