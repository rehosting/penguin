from wrappers.ptregs_wrap import PtRegsWrapper
from penguin import plugins
import errno
import inspect
import os
from os.path import isabs, join as pjoin
from .base import FilePtr, CharPtr, LoffTPtr, SizeT


def _o_append() -> int:
    """The guest's O_APPEND bit: 0x8 on MIPS, 0x400 on every other arch."""
    conf = plugins.get_arg("conf")
    arch = conf["core"]["arch"] if conf else ""
    return 0x8 if arch.startswith("mips") else 0x400


class WriteDiscard:
    '''
    This mixin discards all written data.
    '''

    def __init__(self, **kwargs):
        # Even though we don't need args, we must pass kwargs up
        # in case we are mixed with something that does.
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        """
        Discards all written data.
        Always returns the size written.
        """
        report = getattr(self, "_report_default", None)
        if report:
            buf = yield from plugins.mem.read(user_buf, int(size), fmt="bytes")
            yield from report("write", {"payload": buf[:64].hex(), "len": int(size)})
        ptregs.retval = int(size)


class WriteReturnConst:
    '''
    A mixin that returns a constant value on write.
    '''

    def __init__(self, *, const: int, **kwargs):
        self.const = const
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        ptregs.retval = self.const


class WriteUnhandled(WriteReturnConst):
    '''
    A mixin that returns -EINVAL on write.
    '''

    def __init__(self, **kwargs):
        super().__init__(const=-22, **kwargs)


class WriteRecord:
    '''
    Records all written data into self.written_data.
    '''

    def __init__(self, **kwargs):
        # Initialize the buffer here instead of doing hasattr checks in the loop.
        # Use setdefault in case another mixin touched it, though unlikely.
        if not hasattr(self, "written_data"):
            self.written_data = b""
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        """
        Records written data into self.written_data at the current file offset.
        Always returns the size written.
        """
        size_val = int(size)
        buf = yield from plugins.mem.read(user_buf, size_val, fmt="bytes")

        report = getattr(self, "_report_default", None)
        if report:
            yield from report("write", {"payload": buf[:64].hex(), "len": size_val})

        if getattr(self, "WHOLE_VALUE_IO", False):
            # /sys: each write is a new value, not a patch to the old one.
            self.written_data = buf
            ptregs.retval = size_val
            return

        offset = yield from plugins.kffi.deref(offset_ptr)
        previous = self.written_data[:offset]
        if len(previous) < offset:
            previous += b"\x00" * (offset - len(previous))

        self.written_data = (
            previous
            + buf
            + (
                self.written_data[offset + size_val:]
                if len(self.written_data) > offset + size_val
                else b""
            )
        )
        yield from plugins.mem.write(offset_ptr, offset + size_val)

        ptregs.retval = size_val


class WriteDefault(WriteRecord):
    pass


class WriteToFile:
    '''
    Writes incoming data to a file on the host.
    '''

    def __init__(self, *, write_filepath: str = None, **kwargs):
        self.proj_dir = plugins.get_arg("proj_dir")
        if not isabs(write_filepath) and self.proj_dir:
            # Paths are relative to the project directory, unless absolute
            self.write_filepath = pjoin(self.proj_dir, write_filepath)
        else:
            self.write_filepath = write_filepath
        self._append_flag = _o_append()
        self._write_failed = False
        # 2. FORWARD: Pass the rest up.
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr) -> None:
        """
        Writes all data to the specified host file, at the guest's file
        position, or at the end of the host file if the guest opened the node
        with O_APPEND (``>>``). The kernel leaves O_APPEND on device and proc
        nodes to the driver, so the position passed in is not the end.
        Returns the size written, or -EIO if the host file can't be written.
        """
        if not self.write_filepath:
            # Fallback if initialized without a path, or return error
            ptregs.retval = -22
            return

        size_val = int(size)
        buf = yield from plugins.mem.read(user_buf, size_val, fmt="bytes")
        flags = 0
        if file is not None:  # sysctl nodes have no struct file to pass
            flags = yield from plugins.kffi.read_field(file, "struct file", "f_flags")
        # /sys writes have no offset, so the host file is a log of them.
        append = (int(flags) & self._append_flag
                  or getattr(self, "WHOLE_VALUE_IO", False))
        offset = 0 if append else (yield from plugins.kffi.deref(offset_ptr))

        # No guest access from here to the end of the write, so another
        # appending writer can't get in between.
        try:
            mode = "r+b" if os.path.exists(self.write_filepath) else "w+b"
            with open(self.write_filepath, mode) as f:
                offset = f.seek(0, os.SEEK_END) if append else f.seek(offset)
                f.write(buf)
        except OSError as e:
            # Without a return value the guest sees write() return 0, and a
            # program that retries short writes then loops forever.
            if not self._write_failed:
                self._write_failed = True
                self.logger.error(
                    f"to_file: can't write {self.write_filepath}, so the "
                    f"guest's writes fail with EIO: {e}")
            ptregs.retval = -errno.EIO
            return

        yield from plugins.mem.write(offset_ptr, offset + size_val)
        ptregs.retval = size_val


class WriteFromPlugin:
    '''
    Calls a function on a plugin to handle the write.
    Example usage:
        class MyFile(WriteFromPlugin, ...):
            def __init__(self):
                super().__init__(plugin="myplugin", function="handle_write")
    '''

    def __init__(self, *, plugin: str, function: str = "write", **kwargs):
        self._kwargs = kwargs
        self._kwargs["plugin"] = plugin
        self._kwargs["function"] = function
        self._plugin_name = plugin
        self._plugin_func = function
        self._plugin_obj = getattr(plugins, plugin, None)
        if self._plugin_obj is None:
            raise ValueError(
                f"WriteFromPlugin: plugin '{plugin}' not found in plugins")
        self._func = getattr(self._plugin_obj, self._plugin_func, None)
        if self._func is None:
            raise ValueError(
                f"WriteFromPlugin: function '{function}' not found on plugin '{plugin}'")
        sig = inspect.signature(self._func)
        params = sig.parameters.values()

        required = [
            p for p in params
            if p.default is inspect._empty
            and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        optional = [
            p for p in params
            if p.default is not inspect._empty
            and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        self._old_style = (len(required) == 6 and len(optional) == 1)
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        size_val = int(size)
        buf = yield from plugins.mem.read(user_buf, size_val, fmt="bytes")
        if self._old_style:
            fname = getattr(self, "full_path", "unknown")
            res = self._func(self, fname, user_buf, size_val, loff, buf, self._kwargs)

            # Smart router for generators
            if inspect.isgenerator(res):
                result = yield from res
            else:
                result = res

            # If the plugin returns a value, use it as retval, else default to size
            ptregs.retval = result if result is not None else size_val
        else:
            # New style: (self, ptregs, file, user_buf, size, loff)
            res = self._func(ptregs, file, user_buf, size, loff)
            if inspect.isgenerator(res):
                yield from res


class WriteExternalVFS:
    """Modern VFS Write Adapter"""

    def __init__(self, *, write_plugin: str = None, write_function: str = "write", **kwargs):
        self._write_func = getattr(getattr(plugins, write_plugin), write_function)
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        res = self._write_func(ptregs, file, user_buf, size, loff)
        if inspect.isgenerator(res):
            yield from res


class WriteExternalLegacy:
    """Legacy Write Adapter"""

    def __init__(self, *, write_plugin: str = None, write_function: str = "write", **kwargs):
        self._write_func = getattr(getattr(plugins, write_plugin), write_function)
        self._legacy_kwargs = kwargs.copy()
        super().__init__(**kwargs)

    def write(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        size_val = int(size)
        # Legacy writes often expected the buffer to be pre-read for them
        buf = yield from plugins.mem.read(user_buf, size_val, fmt="bytes")
        offset = yield from plugins.kffi.deref(loff)

        res = self._write_func(self, getattr(self, "full_path", "unknown"), user_buf, size_val, offset, buf, self._legacy_kwargs)

        if inspect.isgenerator(res):
            result = yield from res
        else:
            result = res

        # Legacy plugins usually return the bytes written or an error code
        ptregs.retval = result if result is not None else size_val
        if ptregs.retval > 0:
            yield from plugins.mem.write(loff, offset + ptregs.retval)
