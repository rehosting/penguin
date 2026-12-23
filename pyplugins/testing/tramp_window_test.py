"""
A trampoline call never runs the host's queued work.

Queued work (a "portal window") registers probes and devices and creates files.
It sleeps and takes locks, and a trampoline runs in its caller's context, which
may hold a lock that work needs. So the driver leaves it for the next syscall
entry or return.

order: a syscall hook queues work, then has the driver call a trampoline, and
notes whether the window ran before the callback. A driver that opens the window
from the trampoline does that every time. With one that doesn't, it can still
happen now and then: another task may be scheduled between the hook's portal
ops, or run on another CPU, and open the window from its own syscall. So the
script repeats this and at least one window must have come after the callback.

rtnl: SIOCSIFMTU calls the device's ndo_change_mtu, a trampoline here, with rtnl
held. The syscall's entry hook queues the registration of a second device, which
takes rtnl. If the trampoline ran it, the task would wait for itself forever.
The script gives up after a while and has on_rescue() release rtnl for the stuck
task, so that the tests after this one can still run.
"""

from os.path import join

from apis.net import Netdev
from penguin import Plugin, plugins

kffi = plugins.kffi
syscalls = plugins.syscalls
NAME = "tramp_window_test"
SIOCSIFMTU = 0x8922


class TrampWindowDev(Netdev):
    mtu_calls = 0

    def setup(self, netdev):
        ops = yield from kffi.deref(netdev.netdev_ops)
        ops.ndo_change_mtu = yield from kffi.callback(self.change_mtu, ops.ndo_change_mtu)
        yield from plugins.mem.write_bytes(netdev.netdev_ops.address, bytes(ops))

    def change_mtu(self, pt_regs, dev, mtu):
        TrampWindowDev.mtu_calls += 1
        return 0


class TrampWindowTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.queued = 0
        self.windows = 0
        self.windows_at_callback = None
        self.callbacks = 0
        self.deferred = 0
        self.rtnl_armed = False
        self.rtnl_queued = False
        self.rescued = False
        plugins.portal.register_interrupt_handler(NAME, self.on_window)
        plugins.net.register_netdev("twin0", TrampWindowDev)

    def on_window(self):
        self.windows += 1
        return False
        yield  # a generator, as the portal expects

    def on_callback(self, pt_regs, a, b, c, d, e, f, g, h, i, j, k, last):
        self.windows_at_callback = self.windows
        return 0

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x18])
    def on_order(self, regs, proto, syscall, fd, op, arg):
        fn = kffi.ffi.get_function("igloo_test_call_cb")
        tramp = yield from kffi.callback(self.on_callback, func_type=fn.parameters[0].type_info)
        vals = kffi.new("struct igloo_cb_vals", {k: 0 for k in "abcdefghijkl"})
        before = self.windows
        self.windows_at_callback = None
        self.queued += 1
        plugins.portal.queue_interrupt(NAME)
        yield from kffi.call("igloo_test_call_cb", tramp, vals)
        if self.windows_at_callback is not None:
            self.callbacks += 1
            self.deferred += self.windows_at_callback == before

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x19])
    def on_arm(self, regs, proto, syscall, fd, op, arg):
        self.rtnl_armed = True

    @syscalls.syscall("on_sys_ioctl_enter", arg_filters=[None, SIOCSIFMTU])
    def on_set_mtu(self, regs, proto, syscall, fd, op, arg):
        # The driver looked for queued work before it called this hook, so the
        # trampoline is the next place in this task that could run it.
        if self.rtnl_armed and not self.rtnl_queued:
            self.rtnl_queued = True
            plugins.net.register_netdev("twin1")

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x1a])
    def on_rescue(self, regs, proto, syscall, fd, op, arg):
        # Only after the deadlock this test looks for: its owner never will.
        self.rescued = True
        yield from kffi.call("rtnl_unlock")

    def uninit(self):
        order = self.queued > 0 and self.callbacks == self.windows == self.queued and self.deferred > 0
        rtnl = self.rtnl_queued and TrampWindowDev.mtu_calls > 0 and not self.rescued
        with open(join(self.outdir, "tramp_window_test.txt"), "w") as f:
            f.write(f"queued: {self.queued}; callbacks: {self.callbacks}; windows: {self.windows}; "
                    f"windows after the callback: {self.deferred}\n")
            f.write(f"tramp window order {'passed' if order else 'FAILED'}\n")
            f.write(f"rtnl case ran: {self.rtnl_queued}; ndo_change_mtu calls: {TrampWindowDev.mtu_calls}; "
                    f"deadlocked: {self.rescued}\n")
            f.write(f"tramp window rtnl {'passed' if rtnl else 'FAILED'}\n")
