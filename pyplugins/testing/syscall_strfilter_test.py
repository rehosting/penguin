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


# Churn: each open of a CHURN_FLIP path unregisters the live string-filter
# hooks on CHURN_HIT and registers fresh ones, while a second guest process
# keeps opening CHURN_HIT. The driver frees an unregistered hook and its
# pattern buffers after an RCU grace period; this keeps hooks being removed
# while matching syscalls run.
CHURN_FLIP = "/tmp/sf_churn_flip_"
CHURN_HIT = "/tmp/sf_churn_hit"
CHURN_DONE = "/tmp/sf_churn_done"
CHURN_FLIPS = 40  # the guest script opens this many CHURN_FLIP paths


class SyscallStrfilterTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.seen = set()
        for kind, pattern, label in POSITIVE:
            self._hook(kind, pattern, self._positive(label))
        for kind, pattern, label in NEGATIVE:
            self._hook(kind, pattern, self._negative(label))

        self.churn_flips = 0
        self.churn_hits = 0
        self.churn_handles = []
        self._hook("string_startswith", CHURN_FLIP, self._churn_flip)
        self._hook("string_exact", CHURN_DONE, self._churn_done)
        self._churn_register()

    def _hook(self, kind, pattern, func):
        flt = getattr(ValueFilter, kind)
        return [
            syscalls.syscall("on_sys_openat_enter", arg_filters=[None, flt(pattern)])(func),
            syscalls.syscall("on_sys_open_enter", arg_filters=[flt(pattern)])(func),
        ]

    def _churn_register(self):
        # Two filter kinds on the same slot, so both the exact and the
        # contains matcher read patterns that are about to be freed.
        self.churn_handles += self._hook("string_exact", CHURN_HIT, self._churn_hit)
        self.churn_handles += self._hook("string_contains", "churn_hit", self._churn_hit)

    def _churn_flip(self, regs, proto, syscall, *args):
        self.churn_flips += 1
        # Registration is asynchronous: only hooks the kernel has already
        # accepted can be unregistered, the rest are retried on the next flip.
        keep = []
        for h in self.churn_handles:
            if h in syscalls._handle_to_hook_ptr:
                syscalls.unregister(h)
            else:
                keep.append(h)
        self.churn_handles = keep
        self._churn_register()

    def _churn_hit(self, regs, proto, syscall, *args):
        self.churn_hits += 1

    def _churn_done(self, regs, proto, syscall, *args):
        self._record(f"strfilter churn: {self.churn_flips} flips, {self.churn_hits} hits")
        if self.churn_flips >= CHURN_FLIPS and self.churn_hits > 0:
            self._record("strfilter churn: passed")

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
