"""
What plugins see of a guest program's registers, arguments and argv
(program_abi.yaml), for the guest's own architecture and for a 32-bit program
on a 64-bit kernel. The 32-bit program has 4-byte pointers and stack slots and
its own calling convention, although pt_regs is the kernel's.

Writes program_abi.txt with one "<program> <check>: ok" or "...: BAD" line per
check. Checks the guest cannot do are ok (skipped).
"""
from os.path import join

from penguin import Plugin, plugins

NATIVE = "/test_executable"
COMPAT = "/test_executable32"
LABEL = {NATIVE: "native", COMPAT: "32-bit"}
COMM = "test_executable"
# arm64 kernels refuse uprobes in 32-bit Arm programs (arch_uprobe_analyze_insn)
NO_COMPAT_UPROBES = ("aarch64",)
MANY_ARGS = list(range(11, 21))


class ProgramAbiTest(Plugin):
    def __init__(self):
        conf = self.get_arg("conf")
        self.path = join(self.get_arg("outdir"), "program_abi.txt")
        open(self.path, "w").close()
        self.done = set()

        plugins.syscalls.syscall("on_sys_writev_enter", comm_filter=COMM)(self.on_writev)
        plugins.subscribe(plugins.Execs, "exec_event", self.on_exec)
        self.probe(NATIVE)
        # The arch patch adds the 32-bit program where there is one.
        if COMPAT not in conf["static_files"]:
            self.skip(COMPAT, "no 32-bit program", "regs", "exec", "args", "return")
        elif conf["core"]["arch"] in NO_COMPAT_UPROBES:
            self.skip(COMPAT, "no uprobes in it", "args", "return")
        else:
            self.probe(COMPAT)

    def probe(self, program):
        def on_many(regs):
            """Ten arguments: more than any calling convention has registers for."""
            maps = yield from plugins.osi.get_mappings()
            args = yield from regs.get_args_portal(len(MANY_ARGS))
            args = [a if a is None else a & 0xffffffff for a in args]
            ret = yield from regs.get_retaddr_portal()
            self.report(program, "args", args + [self.where(maps, ret)] == MANY_ARGS + [program],
                        f"{args}, called from {ret:#x}")

        def on_many_return(regs):
            self.report(program, "return", regs.retval & 0xffffffff == -sum(MANY_ARGS) & 0xffffffff,
                        f"{regs.retval:#x}")
        target = {"path": program, "symbol": "test_many", "process_filter": COMM}
        plugins.uprobes.uprobe(**target)(on_many)
        plugins.uprobes.uretprobe(**target)(on_many_return)

    @staticmethod
    def where(maps, addr):
        m = maps.get_mapping_by_addr(addr) if addr is not None else None
        return m.name if m else None

    def report(self, program, check, ok, detail):
        if (program, check) in self.done:
            return
        self.done.add((program, check))
        with open(self.path, "a") as f:
            f.write(f"{LABEL[program]} {check}: {'ok' if ok else 'BAD'} ({detail})\n")

    def skip(self, program, why, *checks):
        for check in checks:
            self.report(program, check, True, f"skipped, {why}")

    def on_writev(self, regs, proto, syscall, fd, iov, count):
        """The registers a syscall hook gets are the program's own."""
        maps = yield from plugins.osi.get_mappings()
        # The kernel's vdso makes the call on some architectures, so find the
        # program by its text and not by the pc.
        program = next(m.name for m in maps if m.name in LABEL)
        got = [self.where(maps, regs.get_sp()), regs.in_kernel()] + [regs.get_syscall_arg(i) for i in range(3)]
        want = ["[stack]", False, int(fd), int(iov), int(count)]
        self.report(program, "regs", got == want, f"got {got} want {want}")

    def on_exec(self, event):
        """`PROGRAM exec BUSYBOX echo PROGRAM "two words" end`"""
        if event.proc.name != COMM:
            return
        want = ["/igloo/utils/busybox", "echo", None, "two words", "end"]
        program = event.argv[2] if len(event.argv) > 2 else None
        if program in LABEL:
            want[2] = program
            self.report(program, "exec", event.argv == want, f"got {event.argv}")
