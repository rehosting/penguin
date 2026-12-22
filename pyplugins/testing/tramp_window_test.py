"""
A trampoline call doesn't run the host's queued work on a kernel that can't
tell whether the trampoline's caller may sleep.

Queued work (a "portal window") registers probes, takes mutexes and creates
files, all of which sleep. A trampoline runs in its caller's context, and a
kernel without CONFIG_PREEMPT_COUNT can't tell whether that caller holds a
spinlock. So from a syscall hook this test queues work, has the driver call a
trampoline, and checks that the window had not run by the time the callback
did, and that it runs afterwards. A kernel with CONFIG_PREEMPT_COUNT may run it
first: there only the second check applies.
"""

from os.path import join

from penguin import Plugin, plugins

kffi = plugins.kffi
syscalls = plugins.syscalls
NAME = "tramp_window_test"


class TrampWindowTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.windows = 0
        self.windows_at_callback = None
        self.preempt_count = None
        plugins.portal.register_interrupt_handler(NAME, self.on_window)

    def on_window(self):
        self.windows += 1
        return False
        yield  # a generator, as the portal expects

    def on_callback(self, pt_regs, a, b, c, d, e, f, g, h, i, j, k, last):
        self.windows_at_callback = self.windows
        return 0

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x18])
    def on_ioctl(self, regs, proto, syscall, fd, op, arg):
        # CONFIG_PREEMPTION (and PREEMPT_DYNAMIC) select PREEMPT_COUNT.
        self.preempt_count = kffi.get_function_address("preempt_schedule") is not None
        fn = kffi.ffi.get_function("igloo_test_call_cb")
        tramp = yield from kffi.callback(self.on_callback, func_type=fn.parameters[0].type_info)
        vals = kffi.new("struct igloo_cb_vals", {k: 0 for k in "abcdefghijkl"})
        plugins.portal.queue_interrupt(NAME)
        yield from kffi.call("igloo_test_call_cb", tramp, vals)

    def uninit(self):
        called = self.windows_at_callback is not None
        deferred = called and self.windows_at_callback == 0
        ok = called and self.windows == 1 and (deferred or self.preempt_count)
        with open(join(self.outdir, "tramp_window_test.txt"), "w") as f:
            f.write(f"callback ran: {called}; windows before it: {self.windows_at_callback}, "
                    f"in total: {self.windows}; kernel counts preemption: {self.preempt_count}\n")
            f.write(f"tramp window test {'passed' if ok else 'FAILED'}\n")
