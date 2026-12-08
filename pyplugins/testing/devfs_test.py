from penguin import Plugin, plugins
from wrappers.ptregs_wrap import PtRegsWrapper
from hyperfile.models.base import DevFile, FilePtr, InodePtr, CharPtr, LoffTPtr, PollTablePtr, VmAreaPtr, FileLockPtr, SizeT, CInt, LoffT
from hyperfile.models.read import ReadConstBuf
from dwarffi import Ptr


class BaseTestDevFile(DevFile):
    def _verify_args(self, ptregs: PtRegsWrapper, **kwargs):
        for name, ptr in kwargs.items():
            # Block requests are processed asynchronously without a VFS file context
            if name == "file" and getattr(self, "IS_BLOCK", False):
                continue

            # Ensure arguments are dwarffi Ptr objects for VFS operations
            assert isinstance(ptr, Ptr), f"{name} must be a Ptr, got {type(ptr)}"

            if ptr.address == 0:
                self.logger.error(f"Invalid NULL pointer received for {name}!")
                ptregs.retval = -22  # -EINVAL
                return False
        return True


class SimpleDevFile(ReadConstBuf, BaseTestDevFile):
    PATH = "simple"

    def __init__(self):
        super().__init__(buffer=b"Hello DevFS\n")

    def open(self, ptregs: PtRegsWrapper, inode: InodePtr, file: FilePtr):
        if self._verify_args(ptregs, inode=inode, file=file):
            ptregs.retval = 0


class DynamicDevFile(BaseTestDevFile):
    PATH = "dynamic"

    def __init__(self):
        self.value = 0
        super().__init__()

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        data = f"{self.value}\n".encode("utf-8")

        if size_val <= 0 or offset >= len(data):
            ptregs.retval = 0
            return

        chunk = min(size_val, len(data) - offset)
        yield from plugins.mem.write(user_buf, data[offset:offset + chunk])
        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        # Bypass smart dispatcher by using string "bytes"
        raw = yield from plugins.mem.read(user_buf, size_val, fmt="bytes")
        try:
            self.value = int(raw.decode("utf-8").strip())
            ptregs.retval = size_val
        except ValueError:
            ptregs.retval = -22


class Lseek64DevFile(BaseTestDevFile):
    PATH = "lseek64"

    def __init__(self):
        self.last_seek = 0
        super().__init__()

    def lseek(self, ptregs: PtRegsWrapper, file: FilePtr, offset: LoffT, whence: CInt):
        if not self._verify_args(ptregs, file=file):
            return
        offset_val = int(offset)
        self.last_seek = offset_val
        ptregs.retval = offset_val

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        data = f"{self.last_seek}\n".encode("utf-8")

        if size_val <= 0 or offset >= len(data):
            ptregs.retval = 0
            return

        chunk = min(size_val, len(data) - offset)
        yield from plugins.mem.write(user_buf, data[offset:offset + chunk])
        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk


class Retval64DevFile(BaseTestDevFile):
    """What a trampoline hands back to its caller, and the widest arguments it
    passes in. lseek returns a value above 4 GB (offset + SEEK_ADD) or -EINVAL:
    on a 32-bit kernel loff_t comes back in a register pair, so the guest sees
    the whole value only if both halves and their order are right. fsync(file,
    loff_t start, loff_t end, int datasync) is 7 argument words on 32-bit arm
    and mips, the last ones passed on the stack; it records all three and
    returns 0, or -EIO for fdatasync. read returns the record."""
    PATH = "retval64"
    SEEK_ADD = 0x500000007

    def __init__(self):
        self.log = []
        super().__init__()

    def lseek(self, ptregs: PtRegsWrapper, file: FilePtr, offset: LoffT, whence: CInt):
        if not self._verify_args(ptregs, file=file):
            return
        off, wh = int(offset), int(whence)
        self.log.append(f"seek={off},{wh}")
        ptregs.retval = -22 if wh == 2 else off + self.SEEK_ADD  # SEEK_END: -EINVAL

    def fsync(self, ptregs: PtRegsWrapper, file: FilePtr, start: LoffT, end: LoffT, datasync: CInt):
        if not self._verify_args(ptregs, file=file):
            return
        s, e, d = int(start), int(end), int(datasync)
        self.log.append(f"fsync={s},{e},{d}")
        ptregs.retval = -5 if d else 0  # fdatasync: -EIO

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return
        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        data = (" ".join(self.log) + "\n").encode()
        if size_val <= 0 or offset >= len(data):
            ptregs.retval = 0
            return
        chunk = min(size_val, len(data) - offset)
        yield from plugins.mem.write(user_buf, data[offset:offset + chunk])
        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk


class TrackingDevFile(BaseTestDevFile):
    PATH = "tracker"

    def __init__(self):
        self.opens = 0
        self.releases = 0
        super().__init__()

    def open(self, ptregs: PtRegsWrapper, inode: InodePtr, file: FilePtr):
        if self._verify_args(ptregs, inode=inode, file=file):
            self.opens += 1
            ptregs.retval = 0

    def release(self, ptregs: PtRegsWrapper, inode: InodePtr, file: FilePtr):
        if self._verify_args(ptregs, inode=inode, file=file):
            self.releases += 1
            ptregs.retval = 0

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        data = f"o:{self.opens} r:{self.releases}\n".encode("utf-8")

        if size_val <= 0 or offset >= len(data):
            ptregs.retval = 0
            return

        chunk = min(size_val, len(data) - offset)
        yield from plugins.mem.write(user_buf, data[offset:offset + chunk])
        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk


class AdvancedOpsDevFile(BaseTestDevFile):
    PATH = "advanced"

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, offset_ptr=offset_ptr):
            return
        ptregs.retval = int(size)

    def fsync(self, ptregs: PtRegsWrapper, file: FilePtr, start: CInt, end: CInt, datasync: CInt):
        if not self._verify_args(ptregs, file=file):
            return
        ptregs.retval = 0

    def poll(self, ptregs: PtRegsWrapper, file: FilePtr, poll_table: PollTablePtr):
        if self._verify_args(ptregs, file=file, poll_table=poll_table):
            ptregs.retval = 0x41

    def lock(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, file_lock: FileLockPtr):
        if not self._verify_args(ptregs, file=file, file_lock=file_lock):
            return
        ptregs.retval = -22

    def mmap(self, ptregs: PtRegsWrapper, file: FilePtr, vm_area_struct: VmAreaPtr):
        if not self._verify_args(ptregs, file=file, vm_area_struct=vm_area_struct):
            return
        ptregs.retval = -19

    def get_unmapped_area(self, ptregs: PtRegsWrapper, file: FilePtr, addr: CInt, len_: SizeT, pgoff: CInt, flags: CInt):
        if not self._verify_args(ptregs, file=file):
            return
        ptregs.retval = int(addr)


class FixedDevFile(ReadConstBuf, BaseTestDevFile):
    PATH = "fixeddev"
    MAJOR = 120  # 120-127 is experimental range
    MINOR = 42

    def __init__(self):
        super().__init__(buffer=b"fixed\n")


class MmapSupportedDevFile(ReadConstBuf, BaseTestDevFile):
    PATH = "mmap_explicit"
    SUPPORT_MMAP = True

    def __init__(self):
        super().__init__(buffer=b"mmap_explicit\n")


class MmapCustomDevFile(ReadConstBuf, BaseTestDevFile):
    PATH = "mmap_custom"
    SUPPORT_MMAP = True

    def __init__(self):
        super().__init__(buffer=b"mmap_custom\n")

    def mmap(self, ptregs: PtRegsWrapper, file: FilePtr, vm_area_struct: VmAreaPtr):
        if not self._verify_args(ptregs, file=file, vm_area_struct=vm_area_struct):
            return
        ptregs.retval = -19  # -ENODEV


class VirtualBlockDevice(BaseTestDevFile):
    PATH = "vblock0"
    IS_BLOCK = True
    SIZE = 2 * 1024 * 1024  # 2 MB Disk
    LOGICAL_BLOCK_SIZE = 512

    def __init__(self):
        self.disk_data = bytearray(self.SIZE)
        super().__init__()

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        if offset >= self.SIZE or size_val <= 0:
            ptregs.retval = 0
            return

        chunk = min(size_val, self.SIZE - offset)
        yield from plugins.mem.write(user_buf, bytes(self.disk_data[offset:offset+chunk]))
        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff_ptr: LoffTPtr):
        if not self._verify_args(ptregs, file=file, user_buf=user_buf, loff_ptr=loff_ptr):
            return

        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff_ptr)
        if offset >= self.SIZE or size_val <= 0:
            ptregs.retval = -28  # ENOSPC
            return

        chunk = min(size_val, self.SIZE - offset)
        # Bypass smart dispatcher by using string "bytes"
        raw = yield from plugins.mem.read(user_buf, chunk, fmt="bytes")
        self.disk_data[offset:offset+chunk] = raw

        yield from plugins.mem.write(loff_ptr, offset + chunk)
        ptregs.retval = chunk


class DevfsTest(Plugin):
    def __init__(self):
        plugins.devfs.register_devfs(SimpleDevFile())
        plugins.devfs.register_devfs(DynamicDevFile())
        plugins.devfs.register_devfs(Lseek64DevFile())
        plugins.devfs.register_devfs(Retval64DevFile())
        plugins.devfs.register_devfs(TrackingDevFile())
        plugins.devfs.register_devfs(AdvancedOpsDevFile())
        plugins.devfs.register_devfs(FixedDevFile())

        # Instantiate cleanly to avoid kwarg inheritance collisions
        dev_nested = SimpleDevFile()
        plugins.devfs.register_devfs(dev_nested, path="/dev/nested/simple")

        plugins.devfs.register_devfs(MmapSupportedDevFile())
        plugins.devfs.register_devfs(MmapCustomDevFile())

        # Fallback test: enable mmap dynamically
        dev_fb = SimpleDevFile()
        dev_fb.SIZE = 4096
        plugins.devfs.register_devfs(dev_fb, path="/dev/mmap_fallback")

        plugins.devfs.register_devfs(VirtualBlockDevice())
