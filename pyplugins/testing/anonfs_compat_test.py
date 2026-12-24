"""Host half of anonfs_compat_ioctl.yaml: an anon file that models only ioctl()."""

from apis.syscalls import ValueFilter
from hyperfile.models.base import AnonFile, CInt, FilePtr
from penguin import Plugin, plugins
from wrappers.ptregs_wrap import PtRegsWrapper


class IoctlOnly(AnonFile):
    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        ptregs.retval = 77


class AnonfsCompatTest(Plugin):
    def __init__(self) -> None:
        self.file = IoctlOnly()
        path = ValueFilter.string_exact("/tmp/anon_compat")
        plugins.syscalls.syscall("on_sys_open_enter", arg_filters=[path])(self.on_open)
        plugins.syscalls.syscall("on_sys_openat_enter", arg_filters=[None, path])(self.on_open)

    def on_open(self, regs, proto, syscall, *args):
        syscall.skip_syscall = True
        syscall.retval = yield from plugins.anonfs.register_anon_file(self.file, name="[anon_compat]")
