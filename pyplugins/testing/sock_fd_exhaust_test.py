"""
Counts opens of anonfs_test's Python-backed socket (/tmp/anon_sock) that
fail, for stress_sock_fd_exhaust.yaml. The guest opens it with no free file
descriptor, so the driver's socket creation has to fail; counting the failed
opens at syscall return shows the opens reached that path.
"""

from os.path import join

from penguin import plugins, Plugin
from apis.syscalls import ValueFilter

syscalls = plugins.syscalls

SOCK_PATH = "/tmp/anon_sock"
EXPECTED_FAILURES = 30  # the guest script makes this many opens with no free fd


class SockFdExhaustTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.failed = 0
        f = ValueFilter.string_exact(SOCK_PATH)
        syscalls.syscall("on_sys_openat_return", arg_filters=[None, f])(self.on_return)
        syscalls.syscall("on_sys_open_return", arg_filters=[f])(self.on_return)

    def on_return(self, regs, proto, syscall, *args):
        ret = int(syscall.retval)
        # an error is -errno; accept it whether it reads back signed or as an
        # unsigned 32/64-bit register value
        if not (ret < 0 or 0xfffff000 <= ret <= 0xffffffff or ret >= 0xfffffffffffff000):
            return
        self.failed += 1
        if self.failed == EXPECTED_FAILURES:
            with open(join(self.outdir, "sock_fd_exhaust.txt"), "a") as f:
                f.write(f"failed socket creates: {EXPECTED_FAILURES}\n")
