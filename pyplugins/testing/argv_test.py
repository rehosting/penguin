#!/usr/bin/env python3
"""Guest check for osi.get_args (see patches/tests/argv.yaml).

/tests/argv.sh starts a background shell whose argv holds an empty argument,
arguments with a space, a tab, a newline and a UTF-8 NO-BREAK SPACE, and one
6000-byte argument, then calls send_syscall with the background pid and a long
argv of its own. On that ioctl this plugin reads both argvs -- the current
process (copy_from_user in the driver) and the background one by pid
(access_remote_vm) -- and compares them with what the script passed.

With a driver that has HYPER_OP_READ_PROCARGV both must be exact and not
truncated. With an older driver it checks what that driver can deliver: every
NUL turned into a space and the block cut one byte short of a portal chunk,
which get_args must report as truncated.
"""
from penguin import Plugin, plugins
from hyper.consts import HYPER_OP as hop

osi = plugins.osi

LONG = "L" * 6000
TRIGGER = 0x89f9
PASS_RETVAL = 42


def bg_argv():
    return ["/igloo/utils/sh", "-c", "/igloo/utils/busybox sleep 600; :",
            "bgname", "", "a b", "tab\there", "line1\nline2",
            "\xc2\xa0x", LONG, "last"]


def self_argv(bg_pid):
    return ["/igloo/utils/send_syscall", "ioctl", "0x0", f"{TRIGGER:#x}",
            f"{bg_pid:x}", "", "with space", LONG]


def old_driver_view(argv, chunk):
    """What get_args can rebuild from HYPER_OP_READ_PROCARGS."""
    block = "".join(a + "\0" for a in argv)
    cut = block[:chunk - 1]
    flat = cut[:-1].replace("\0", " ") + cut[-1:]
    truncated = len(cut) >= chunk - 1
    if flat.endswith("\0"):
        flat = flat[:-1]
    return flat.split(" "), truncated


class ArgvTest(Plugin):
    def __init__(self, panda):
        self.outdir = self.get_arg("outdir")
        self.exact = getattr(hop, "HYPER_OP_READ_PROCARGV", None) is not None

    def _check(self, label, got, want):
        if self.exact:
            want_args, want_trunc = want, False
        else:
            chunk = plugins.portal.regions_size
            want_args, want_trunc = old_driver_view(want, chunk)
        ok = list(got) == want_args and got.truncated == want_trunc
        lines = [f"{label}: {'ok' if ok else 'MISMATCH'} "
                 f"(n={len(got)}, truncated={got.truncated}, "
                 f"exact_op={self.exact})"]
        if not ok:
            lines.append(f"  want n={len(want_args)} truncated={want_trunc}")
            for i in range(max(len(got), len(want_args))):
                g = got[i] if i < len(got) else None
                w = want_args[i] if i < len(want_args) else None
                if g != w:
                    lines.append(f"  [{i}] got {g!r:.80} want {w!r:.80}")
        return ok, lines

    @plugins.syscalls.syscall("on_sys_ioctl_return", arg_filters=[None, TRIGGER])
    def on_trigger(self, regs, proto, syscall, fd, op, bg_pid):
        mine = yield from osi.get_args()
        theirs = yield from osi.get_args(bg_pid)
        ok1, l1 = self._check("self", mine, self_argv(bg_pid))
        ok2, l2 = self._check("bg", theirs, bg_argv())
        verdict = "PASS" if ok1 and ok2 else "FAIL"
        with open(f"{self.outdir}/argv_test.txt", "w") as f:
            f.write("\n".join(l1 + l2 + [f"argv_test: {verdict}"]) + "\n")
        for line in l1 + l2:
            self.logger.info(line)
        if verdict == "PASS":
            syscall.retval = PASS_RETVAL
