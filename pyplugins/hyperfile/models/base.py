from wrappers.ptregs_wrap import PtRegsWrapper
from typing import Union, Annotated
from penguin import getColoredLogger, plugins
from dwarffi import Ptr, BoundTypeInstance
import errno
import inspect

# --- DWARFFI Kernel Pointer Aliases ---
FilePtr = Annotated[Ptr, "struct file *"]
InodePtr = Annotated[Ptr, "struct inode *"]
KiocbPtr = Annotated[Ptr, "struct kiocb *"]
IovIterPtr = Annotated[Ptr, "struct iov_iter *"]
LoffTPtr = Annotated[Ptr, "loff_t *"]
CharPtr = Annotated[Ptr, "char *"]
PollTablePtr = Annotated[Ptr, "struct poll_table_struct *"]
VmAreaPtr = Annotated[Ptr, "struct vm_area_struct *"]
FileLockPtr = Annotated[Ptr, "struct file_lock *"]

# SysFS & Sysctl Specific Pointers
SizeTPtr = Annotated[Ptr, "size_t *"]
KobjPtr = Annotated[Ptr, "struct kobject *"]
AttrPtr = Annotated[Ptr, "struct attribute *"]
CtlTablePtr = Annotated[Ptr, "struct ctl_table *"]

# Socket Specific Pointers
SocketPtr = Annotated[Ptr, "struct socket *"]
SockAddrPtr = Annotated[Ptr, "struct sockaddr *"]
MsgHdrPtr = Annotated[Ptr, "struct msghdr *"]

# --- DWARFFI Value Aliases ---
CInt = Union[int, BoundTypeInstance]
SizeT = Annotated[CInt, "size_t"]
LoffT = Annotated[CInt, "loff_t"]


# Provenance tags of models that Penguin chose, not the author of the config:
#   default/discovered  stub for a path found by static analysis
#   expert              built-in list applied to every target (penguin.defaults)
#   implicit            fallback for an op the config says nothing about
DEFAULT_PROVENANCE = ("default", "discovered", "expert", "implicit")


class BaseFile:
    """
    The root base class for all file types.
    Acts as the 'Argument Sink' to prevent object.__init__ failures.
    """
    PATH = None
    FS = "unknown"
    SIZE = 0
    SUPPORT_MMAP = False  # Explicitly declare mmap capability

    # For a backing class whose __init__ doesn't call super().
    _default_hit_cb = None
    _default_answer_cb = None
    _provenance = {}

    def __init__(self, *, path: str = None, fs: str = None, size: int = None, mode: int = None, support_mmap: bool = None, default_hit_cb=None, default_answer_cb=None, **kwargs):
        """
        Consumes 'path', 'fs', 'size', 'mode', and 'support_mmap' arguments.
        """
        if path is not None:
            self.PATH = path
        if fs is not None:
            self.FS = fs

        if size is not None:
            self.SIZE = size

        if support_mmap is not None:
            self.SUPPORT_MMAP = support_mmap

        # Use provided mode, or automatically derive it
        if mode is not None:
            self.MODE = mode
        else:
            self.MODE = self._derive_mode()

        # Provenance/observability: a synthesized "default" model reports its
        # hits so it doesn't silently mask behavior. Capture per-domain
        # provenance tags (read_provenance, write_provenance, ...) and the hit
        # callback; absence makes _report_default a no-op (backwards compatible).
        self._default_hit_cb = default_hit_cb
        self._default_answer_cb = default_answer_cb
        self._default_hit_seen = set()
        self._provenance = {}
        for _op in ("read", "write", "ioctl", "poll", "lseek", "mmap", "open", "release"):
            _val = kwargs.pop(f"{_op}_provenance", None)
            if _val is not None:
                self._provenance[_op] = _val

        super().__init__()

    def _report_default(self, op: str, details: dict = None, provenance: str = None):
        """Portal generator: report that a model nobody wrote for this target
        served an access. No-op for a model without such a provenance tag.

        ``default_answer_cb`` gets every access, so it can count them.
        ``default_hit_cb`` gets each (op, distinct cmd) of a synthesized
        default once, so a hot device does not flood the failures view.
        ``provenance`` may be passed explicitly (ioctl handlers track their
        own); otherwise the per-domain tag captured at construction is used.
        """
        prov = provenance if provenance is not None else self._provenance.get(op)
        if prov not in DEFAULT_PROVENANCE:
            return
        if self._default_answer_cb is not None:
            try:
                yield from self._default_answer_cb(self.PATH, op, (details or {}).get("cmd"), prov)
            except Exception as e:  # counting must never change the answer
                self.logger.debug(f"Failed to count a default answer: {e}")
        if prov not in ("default", "discovered"):
            return
        cb = getattr(self, "_default_hit_cb", None)
        if cb is None:
            return
        details = details or {}
        key = (op, details.get("cmd"))
        if key in self._default_hit_seen:
            return
        self._default_hit_seen.add(key)
        try:
            cb(self.PATH, op, details)
        except Exception:
            pass

    def _derive_mode(self) -> int:
        """Derive appropriate file permissions based on implemented methods."""
        has_read = self._is_overridden('read') or self._is_overridden(
            'show') or self._is_overridden('read_iter')
        has_write = self._is_overridden(
            'write') or self._is_overridden('store')

        if has_read and has_write:
            return 0o666  # Read/Write
        elif has_write:
            return 0o222  # Write-only
        else:
            return 0o444  # Read-only (Default)

    def _is_overridden(self, method_name: str) -> bool:
        """Check if a method was overridden by the user's subclass."""
        if not hasattr(self, method_name):
            return False

        # Traverse the Method Resolution Order (MRO) to see where the method is defined
        for cls in type(self).__mro__:
            if method_name in cls.__dict__:
                # If the method belongs to one of our framework base classes, it's not custom
                if cls.__name__ in ('BaseFile', 'VFSFile', 'ProcFile', 'DevFile', 'SysFile', 'SysfsBridge', 'SysctlFile', 'AnonFile', 'SocketFile'):
                    return False
                # If it belongs to a subclass, the user implemented it!
                return True
        return False

    @property
    def fs_relative_path(self) -> str:
        """
        Returns the path stripped of its filesystem mount point and leading slashes.
        e.g., '/sys/class/net/eth0' -> 'class/net/eth0'
              'proc/net/dev' -> 'net/dev'
              '/proc/sys/net/ipv4/ip_forward' -> 'net/ipv4/ip_forward'
        """
        if self.PATH is None:
            return "unknown_path"

        pth = self.PATH

        # Strip prefixes based on the filesystem type
        if self.FS == "procfs":
            if pth.startswith("/proc/"):
                pth = pth[len("/proc/"):]
            elif pth.startswith("proc/"):
                pth = pth[len("proc/"):]

            # Sysctls fall under procfs, but the portal expects paths relative
            # to /proc/sys/. If this object is a sysctl, strip "sys/" if it remains.
            if self.__class__.__name__ == "SysctlFile":
                if pth.startswith("sys/"):
                    pth = pth[len("sys/"):]

        # Future-proofing in case you ever explicitly set FS="sysctl" instead of "procfs"
        elif self.FS == "sysctl":
            if pth.startswith("/proc/sys/"):
                pth = pth[len("/proc/sys/"):]
            elif pth.startswith("proc/sys/"):
                pth = pth[len("proc/sys/"):]
            elif pth.startswith("/sys/"):
                pth = pth[len("/sys/"):]
            elif pth.startswith("sys/"):
                pth = pth[len("sys/"):]

        elif self.FS == "devfs":
            if pth.startswith("/dev/"):
                pth = pth[len("/dev/"):]
            elif pth.startswith("dev/"):
                pth = pth[len("dev/"):]

        elif self.FS == "sysfs":
            if pth.startswith("/sys/"):
                pth = pth[len("/sys/"):]
            elif pth.startswith("sys/"):
                pth = pth[len("sys/"):]

        # Always strip any lingering leading slash so it is truly relative
        return pth.lstrip("/")

    @property
    def full_path(self) -> str:
        """
        Returns the guaranteed absolute path including the mount point.
        e.g., 'class/net/eth0' -> '/sys/class/net/eth0'
        """
        if self.PATH is None:
            return "unknown_path"

        rel_path = self.fs_relative_path

        if self.FS == "procfs":
            return f"/proc/{rel_path}"
        elif self.FS == "devfs":
            return f"/dev/{rel_path}"
        elif self.FS == "sysfs":
            return f"/sys/{rel_path}"
        else:
            # Fallback for generic/unknown filesystems
            return self.PATH if self.PATH.startswith("/") else f"/{self.PATH}"

    @property
    def logger(self):
        if hasattr(self, "_logger"):
            return self._logger
        self._logger = getColoredLogger(f"hyperfs.{self.full_path}")
        return self._logger


class VFSFile(BaseFile):
    """
    Base class defining the VFS interface, strictly typed with dwarffi Ptrs and BoundTypeInstances.
    """

    def open(self, ptregs: PtRegsWrapper, inode: InodePtr, file: FilePtr) -> None:
        pass

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        pass

    def read_iter(self, ptregs: PtRegsWrapper, kiocb: KiocbPtr, iov_iter: IovIterPtr) -> None:
        pass

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        pass

    def write_iter(self, ptregs: PtRegsWrapper, kiocb: KiocbPtr, iov_iter: IovIterPtr) -> None:
        # Stub so write_iter is recognizable as overridable (devfs/anonfs wire
        # it); previously referenced by the registration layer but undefined.
        pass

    def lseek(self, ptregs: PtRegsWrapper, file: FilePtr, offset: LoffT, whence: CInt) -> None:
        pass

    def release(self, ptregs: PtRegsWrapper, inode: InodePtr, file: FilePtr) -> None:
        pass

    def poll(self, ptregs: PtRegsWrapper, file: FilePtr, poll_table_struct: PollTablePtr) -> None:
        pass

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt) -> None:
        pass

    def compat_ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt) -> None:
        pass

    def mmap(self, ptregs: PtRegsWrapper, file: FilePtr, vm_area_struct: VmAreaPtr) -> None:
        pass

    def get_unmapped_area(self, ptregs: PtRegsWrapper, file: FilePtr, addr: CInt, len_: SizeT, pgoff: CInt, flags: CInt) -> None:
        pass


class ProcFile(VFSFile):
    FS = "procfs"


class DevFile(VFSFile):
    FS = "devfs"
    MAJOR = -1   # -1 for dynamic
    MINOR = 0
    IS_BLOCK = False

    def __init__(self, *, major: int = None, minor: int = None, is_block: bool = None, logical_block_size: int = None, **kwargs):
        if major is not None:
            self.MAJOR = major
        if minor is not None:
            self.MINOR = minor

        # Only overwrite the class attributes if explicitly provided
        if is_block is not None:
            self.IS_BLOCK = is_block
        if logical_block_size is not None:
            self.LOGICAL_BLOCK_SIZE = logical_block_size

        super().__init__(**kwargs)

    def flush(self, ptregs: PtRegsWrapper, file: FilePtr, owner: CInt) -> None:
        pass

    def fsync(self, ptregs: PtRegsWrapper, file: FilePtr, start: CInt, end: CInt, datasync: CInt) -> None:
        pass

    def fasync(self, ptregs: PtRegsWrapper, fd: CInt, file: FilePtr, on: CInt) -> None:
        pass

    def lock(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, file_lock: FileLockPtr) -> None:
        pass


class SysFile(BaseFile):
    """
    SysFS nodes usually use show/store rather than raw read/write.
    """
    FS = "sysfs"

    def show(self, ptregs: PtRegsWrapper, kobj: KobjPtr, attr: AttrPtr, buf: CharPtr) -> None:
        pass

    def store(self, ptregs: PtRegsWrapper, kobj: KobjPtr, attr: AttrPtr, buf: CharPtr, count: SizeT) -> None:
        pass


class SysfsBridge(SysFile):
    """
    Runs a node's read/write models behind sysfs show/store.

    show()/store() differ from read()/write() in three ways:

      - There is no file offset. The kernel calls show() once for a read from
        the start of the file, keeps the result, and serves the rest of that
        open file from it. So the model's read() is called once per show(), at
        offset 0. Rewinding the file (lseek or pread) calls show() again.
      - A model is asked for at most SHOW_MAX bytes; anything after that
        can't be read.
      - Each store() is a new value, at most a page, also at offset 0.

    There is no struct file either: models get ``file=None``, as on /proc/sys.

    A class with no read()/write() of its own serves ``data`` or ``filename``,
    and appends writes to ``write_filepath`` (or drops them).
    """
    # Models check this: each read or write is one whole value at offset 0.
    WHOLE_VALUE_IO = True

    _data = None
    filename = None
    write_filepath = None
    _discard_logged = False
    _show_warned = False
    _free_offsets = None  # guest loff_t's not in use, see _call_model
    # A show() that returns a whole page makes the kernel log "returned bad
    # count" on every read and drop the last byte.
    SHOW_MAX = 4095

    def __init__(self, *, data=None, filename=None, write_filepath=None, **kwargs):
        if data is not None:
            self._data = data
        if filename is not None:
            self.filename = filename
        if write_filepath is not None:
            self.write_filepath = write_filepath

        # Pass remaining kwargs up the MRO (eventually hitting BaseFile's sink)
        super().__init__(**kwargs)

    def _call_model(self, op: str, ptregs: PtRegsWrapper, buf: CharPtr, size: SizeT):
        """
        Call this node's VFS-style read() or write() at offset 0.

        Models read and advance the offset through a guest pointer, so it needs
        real guest memory. Calls on one node can overlap: each takes its own
        loff_t, and they are reused rather than allocated per call.
        """
        if self._free_offsets is None:
            self._free_offsets = []
        if self._free_offsets:
            offset_ptr = self._free_offsets.pop()
        else:
            addr = yield from plugins.kffi.kmalloc(8)
            if not addr:
                self.logger.error(f"{op}: no guest memory for the file offset")
                return -errno.ENOMEM
            offset_ptr = plugins.kffi.ffi.cast("loff_t *", addr)

        try:
            yield from plugins.mem.write(offset_ptr.address, bytes(8))
            # Models report through ptregs.retval; the register still holds
            # an argument, which must not be taken for a byte count.
            ptregs.retval = 0
            res = getattr(self, op)(ptregs, None, buf, size, offset_ptr)
            if inspect.isgenerator(res):
                res = yield from res
            return res
        except Exception as e:
            self.logger.error(f"{op} model failed: {type(e).__name__}: {e}")
            plugins.handler_failed(e)
            return -errno.EIO
        finally:
            self._free_offsets.append(offset_ptr)

    def show(self, ptregs: PtRegsWrapper, kobj: KobjPtr, attr: AttrPtr, buf: CharPtr):
        if self._is_overridden("read"):
            return (yield from self._call_model("read", ptregs, buf, self.SHOW_MAX))

        data = None

        # Priority 1: In-memory data
        if self._data is not None:
            data = self._data

        # Priority 2: Read from host file
        elif self.filename is not None:
            try:
                with open(self.filename, 'rb') as f:
                    data = f.read(self.SHOW_MAX + 1)
                problem = (f"is cut to {self.SHOW_MAX} bytes, the most a /sys file "
                           "can hold" if len(data) > self.SHOW_MAX else None)
            except (OSError, ValueError) as e:
                # Same as from_file on /dev and /proc
                data = b""
                problem = f"can't be read, so the guest sees an empty file: {e}"
            if problem and not self._show_warned:
                self._show_warned = True
                self.logger.warning(f"from_file: {self.filename} {problem}")

        # Write data to the kernel buffer
        if data is not None:
            if isinstance(data, str):
                data = data.encode('utf-8')

            write_size = min(len(data), self.SHOW_MAX)
            yield from plugins.mem.write(buf, data[:write_size])
            return write_size  # show() must return the number of bytes printed

        return 0

    def store(self, ptregs: PtRegsWrapper, kobj: KobjPtr, attr: AttrPtr, buf: CharPtr, count: SizeT):
        count_val = int(count)
        if count_val <= 0:
            return 0

        if self._is_overridden("write"):
            return (yield from self._call_model("write", ptregs, buf, count_val))

        # Read the data the guest wrote to the kernel buffer
        # Using fmt=bytes to explicitly request raw bytes instead of attempting string interpretation
        data = yield from plugins.mem.read(buf, size=count_val, fmt="bytes")

        # Priority 1: Write out to a host file
        if self.write_filepath is not None:
            try:
                with open(self.write_filepath, 'ab') as f:
                    f.write(data)
            except Exception as e:
                self.logger.error(
                    f"Failed to write to backing file {self.write_filepath}: {e}")
                return -errno.EIO
        # Priority 2: No backing file, just log it and consume. Firmware may
        # write the same attribute every second, so only the first is at INFO.
        else:
            log = self.logger.debug if self._discard_logged else self.logger.info
            self._discard_logged = True
            log(f"Discarding sysfs store payload: {data}")

        return count_val  # store() must return the number of bytes consumed


class SysctlFile(BaseFile):
    FS = "sysctl"
    PATH: str = ""
    MODE: int = 0o644
    MAXLEN: int = 256
    INITIAL_VALUE: Union[str, bytes] = ""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.PATH = kwargs.get("path", getattr(self, "PATH", ""))
        self.MODE = kwargs.get("mode", getattr(self, "MODE", 0o644))
        self.MAXLEN = kwargs.get("maxlen", getattr(self, "MAXLEN", 256))
        self.INITIAL_VALUE = kwargs.get(
            "INITIAL_VALUE", getattr(self, "INITIAL_VALUE", b""))

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        """No-op generator."""
        if False:
            yield
        return 0

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        """No-op generator."""
        if False:
            yield
        return 0

    def proc_handler(self, ptregs: PtRegsWrapper, ctl: CtlTablePtr, write: CInt, buffer: CharPtr, lenp: SizeTPtr, ppos_ptr: LoffTPtr):
        """
        Unified sysctl entry point.
        Extracts arguments from ptregs and routes to read() or write().
        """
        # 1. Read the current size value and position from the pointers using deref
        # This keeps the full type context (size_t and loff_t)
        size_val = yield from plugins.kffi.deref(lenp)

        # Initialize retval to 0 (success)
        ptregs.retval = 0

        if int(write):
            res = self.write(ptregs, None, buffer, size_val, ppos_ptr)
        else:
            res = self.read(ptregs, None, buffer, size_val, ppos_ptr)

        # 2. Conditionally yield if the method was a generator (e.g. uses memory plugins)
        if inspect.isgenerator(res):
            ret = yield from res
        else:
            ret = res

        # 3. Support both direct return values AND ptregs.retval updates
        # VFS mixins usually set ptregs.retval and return None.
        processed_bytes = ret if ret is not None else ptregs.retval

        # 4. Update the value at lenp with the number of bytes processed
        # and ensure a safe numeric return (0 for success, negative for error)
        if processed_bytes >= 0:
            yield from plugins.mem.write(lenp, processed_bytes)
            ret_val = 0
        else:
            ret_val = processed_bytes

        ptregs.retval = ret_val
        return ret_val


class MtdDevice(BaseFile):
    """
    Object-Oriented representation of an MTD (Memory Technology Device).
    Can be dynamically registered via plugins.mtd.register_mtd(dev)
    """
    FS = "mtd"
    NAME: str = "mtd_custom"
    SIZE: int = 0
    ERASE_SIZE: int = 131072
    WRITE_SIZE: int = 2048
    OOB_SIZE: int = 64
    TYPE: str = "nand"  # 'nand' or 'nor'

    def __init__(self, **kwargs):
        self.NAME = kwargs.get("name", getattr(self, "NAME", "mtd_custom"))
        self.SIZE = kwargs.get("size", getattr(self, "SIZE", 0))
        self.ERASE_SIZE = kwargs.get(
            "erase_size", getattr(self, "ERASE_SIZE", 131072))
        self.WRITE_SIZE = kwargs.get(
            "write_size", getattr(self, "WRITE_SIZE", 2048))
        self.OOB_SIZE = kwargs.get("oob_size", getattr(self, "OOB_SIZE", 64))
        self.TYPE = kwargs.get("type", getattr(self, "TYPE", "nand"))
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, offset: LoffT, length: SizeT, buf_ptr: CharPtr):
        """
        Reads `length` bytes from the flash starting at `offset` into `buf_ptr`.
        Should return 0 on success, or a negative error code (e.g. -EIO).
        """
        if False:
            yield
        return 0

    def write(self, ptregs: PtRegsWrapper, offset: LoffT, length: SizeT, buf_ptr: CharPtr):
        """
        Writes `length` bytes from `buf_ptr` into the flash starting at `offset`.
        Should return 0 on success, or a negative error code.
        """
        if False:
            yield
        return 0

    def erase(self, ptregs: PtRegsWrapper, offset: LoffT, length: SizeT):
        """
        Erases `length` bytes of the flash starting at `offset`.
        Should return 0 on success, or a negative error code.
        """
        if False:
            yield
        return 0


class AnonFile(VFSFile):
    """
    Base class representing a dynamic generic anonymous inode.
    Inherits standard VFS operations (read/write/ioctl/poll) and integrates
    with the anonfs subsystem to provide ad-hoc file descriptors (e.g., eventfd, bpf maps).
    """
    FS = "anonfs"


class SocketFile(BaseFile):
    """
    Base class for emulating true kernel sockets via proto_ops.
    This creates an actual S_IFSOCK object in the guest kernel,
    allowing sendmsg, recvmsg, and standard socket hooks to fire.
    """
    FS = "sockfs"

    DOMAIN: int = 0
    TYPE: int = 0
    PROTOCOL: int = 0

    def __init__(self, *, domain: int = None, type: int = None, protocol: int = None, **kwargs):
        if domain is not None:
            self.DOMAIN = domain
        if type is not None:
            self.TYPE = type
        if protocol is not None:
            self.PROTOCOL = protocol

        super().__init__(**kwargs)

    def bind(self, ptregs: PtRegsWrapper, sock: SocketPtr, myaddr: SockAddrPtr, addrlen: CInt) -> None:
        pass

    def connect(self, ptregs: PtRegsWrapper, sock: SocketPtr, vaddr: SockAddrPtr, addrlen: CInt, flags: CInt) -> None:
        pass

    def sendmsg(self, ptregs: PtRegsWrapper, sock: SocketPtr, msg: MsgHdrPtr, total_len: SizeT) -> None:
        pass

    def recvmsg(self, ptregs: PtRegsWrapper, sock: SocketPtr, msg: MsgHdrPtr, total_len: SizeT, flags: CInt) -> None:
        pass

    def release(self, ptregs: PtRegsWrapper, sock: SocketPtr) -> None:
        pass

    def poll(self, ptregs: PtRegsWrapper, file: FilePtr, sock: SocketPtr, poll_table: PollTablePtr) -> None:
        pass
