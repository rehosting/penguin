from typing import Union
from penguin import plugins
from wrappers.ptregs_wrap import PtRegsWrapper
from .base import FilePtr, CharPtr, LoffTPtr, SizeT
import errno
import os
import inspect


class ReadBufWrapper:
    '''
    The Logic Mixin: Consumes 'buffer' to set up the buffer.
    '''

    def __init__(self, *, buffer: Union[bytes, str] = None, cycle: bool = False, **kwargs):
        self._cycle = cycle
        if buffer is not None:
            self._data = buffer
        else:
            # If buffer is None, default to empty bytes instead of raising an exception immediately,
            # unless you strictly require it. This handles cases where a mixin chain might
            # initialize it differently, or if we want a safe default.
            # However, based on your request for "const_buf", we'll initialize it safely.
            self._data = b""
        self.SIZE = len(self._data) if self._data else 0

        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        """
        Reads data once, respecting offset and size.
        Returns 0 if offset is beyond the data.
        """
        report = getattr(self, "_report_default", None)
        if report:
            yield from report("read")
        size_val = int(size)

        if isinstance(self._data, bytes):
            data_bytes = self._data
        else:
            data_bytes = self._data.encode("utf-8")
        data_len = len(data_bytes)

        # Use deref to maintain type context (e.g. loff_t)
        offset = yield from plugins.kffi.deref(offset_ptr)

        # Check for cycling
        cycle = getattr(self, "_cycle", False)

        if size_val <= 0 or offset < 0 or (not cycle and offset >= data_len):
            ptregs.retval = 0
            return

        if not cycle:
            chunk = min(size_val, data_len - offset)
            yield from plugins.mem.write(user_buf, data_bytes[offset:offset + chunk])
            yield from plugins.mem.write(offset_ptr, offset + chunk)
            ptregs.retval = chunk
        else:
            # Cycle: repeat buffer forever, write the requested size in one go
            if data_len == 0:
                ptregs.retval = 0
                return
            # offset is a kffi BoundTypeInstance (loff_t); coerce to int — it
            # supports comparison/add/index but not %, which the cycle math needs.
            off = int(offset)
            pos = off % data_len
            # Repeat the buffer enough times to cover [pos, pos+size_val), then slice.
            reps = (pos + size_val + data_len - 1) // data_len
            chunk_data = (data_bytes * reps)[pos:pos + size_val]
            yield from plugins.mem.write(user_buf, chunk_data)
            yield from plugins.mem.write(offset_ptr, off + size_val)
            ptregs.retval = size_val


class ReadConstBuf(ReadBufWrapper):
    '''
    The Translator: Takes 'buffer' or 'const_buf'
    '''

    def __init__(self, *, const_buf: str = None, buffer: str = None,
                 null_terminate: bool = False, nul_terminate: bool = None,
                 **kwargs):
        self.cycle = False
        # Support both argument names
        buf = const_buf if const_buf is not None else buffer
        if nul_terminate:
            null_terminate = True
        if null_terminate:
            if buf is None:
                buf = b"\x00"
            elif isinstance(buf, bytes):
                buf = buf + b"\x00"
            else:
                buf = str(buf) + "\x00"
        super().__init__(buffer=buf, **kwargs)


class ReadEmpty(ReadBufWrapper):
    '''
    The Preset: Hardcodes the data.
    '''

    def __init__(self, **kwargs):
        # Just inject the hardcoded value
        super().__init__(buffer="", **kwargs)


class ReadZero(ReadBufWrapper):
    '''
    The Preset: Hardcodes the data.
    '''

    def __init__(self, **kwargs):
        # Just inject the hardcoded value
        super().__init__(buffer="0", **kwargs)


class ReadOne(ReadBufWrapper):
    '''
    The Preset: Hardcodes the data.
    '''

    def __init__(self, **kwargs):
        super().__init__(buffer="1", **kwargs)


class ReadDefault:
    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        ptregs.retval = -22


class ReadFromFile:
    '''
    The Loader: Takes 'read_filepath' or 'filename', loads it.
    '''

    def __init__(self, *, read_filepath: str = None, filename: str = None, **kwargs):
        fname = read_filepath if read_filepath is not None else filename
        self.proj_dir = plugins.get_arg("proj_dir")

        if fname and not os.path.isabs(fname) and self.proj_dir:
            # Paths are relative to proj_dir if not absolute
            self.readfile_path = os.path.join(self.proj_dir, fname)
        else:
            self.readfile_path = fname
        self._read_failed = False
        self._cut_warned = False

        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        size_val = int(size)
        offset = yield from plugins.kffi.deref(offset_ptr)

        if not self.readfile_path:
            ptregs.retval = 0
            return

        try:
            with open(self.readfile_path, "rb") as f:
                try:
                    f.seek(offset)
                    chunk = f.read(size_val)
                    cut = getattr(self, "WHOLE_VALUE_IO", False) and f.read(1)
                    if cut and not self._cut_warned:
                        self._cut_warned = True
                        self.logger.warning(
                            f"from_file: {self.readfile_path} is cut to {size_val} "
                            "bytes, the most a /sys file can hold")
                except OSError as e:
                    if e.errno != errno.EINVAL:
                        raise
                    chunk = b""     # an offset past what the host allows: EOF
        except (OSError, ValueError) as e:
            chunk = b""
            logger = getattr(self, "logger", None)
            if logger and not self._read_failed:
                self._read_failed = True
                logger.warning(
                    f"from_file: can't read {self.readfile_path}, so the guest "
                    f"sees an empty file: {e}")

        yield from plugins.mem.write(user_buf, chunk)
        yield from plugins.mem.write(offset_ptr, offset + len(chunk))
        ptregs.retval = len(chunk)


class ReadConstMap(ReadBufWrapper):
    '''
    Reads a sparse map of offsets to values, with optional padding and size.
    '''

    def __init__(self, *, vals=None, pad: Union[str, int, bytes] = b"\x00", size: int = 0x10000, **kwargs):
        self.vals = vals or {}
        # Normalize pad to bytes
        if isinstance(pad, str):
            self.pad = pad.encode()
        elif isinstance(pad, int):
            self.pad = bytes([pad])
        else:
            self.pad = pad
        self.size = size
        # Render the buffer once at init
        data = self._render_file()
        super().__init__(buffer=data, **kwargs)

    def _render_file(self):
        # sort vals dict by key, lowest to highest
        vals = {
            k: v for k, v in sorted(self.vals.items(), key=lambda item: item[0])
        }
        data = b""
        for off, val in vals.items():
            # Accept str, bytes, list[int], or list[str]
            if isinstance(val, str):
                val = val.encode()
            elif isinstance(val, (list, tuple)):
                if not len(val):
                    continue
                first_val = val[0]
                if isinstance(first_val, int):
                    val = bytes(val)
                elif isinstance(first_val, str):
                    val = b"\x00".join([x.encode() for x in val])
                else:
                    raise ValueError(
                        "const_map: list values must be int or str")
            elif isinstance(val, bytes):
                pass
            else:
                raise ValueError("const_map: vals must be str, bytes, or list")
            # Pad before this value, then add the value
            data += self.pad * (off - len(data)) + val
        # Pad up to size
        assert len(
            data) <= self.size, f"Data is too long: {len(data)} > size {self.size}"
        data += self.pad * (self.size - len(data))
        return data


class ReadConstMapFile(ReadConstMap):
    '''
    Like ReadConstMap, but persists the buffer to a file and reads from it.
    '''

    def __init__(self, *, filename=None, read_filepath=None, vals=None,
                 pad: Union[str, int, bytes] = b"\x00", size: int = 0x10000,
                 **kwargs):
        fname = filename if filename is not None else read_filepath
        self.proj_dir = plugins.get_arg("proj_dir")
        if fname and not os.path.isabs(fname) and self.proj_dir:
            self.filename = os.path.join(self.proj_dir, fname)
        else:
            self.filename = fname
        self.vals = vals or {}
        # Normalize pad to bytes
        if isinstance(pad, str):
            self.pad = pad.encode()
        elif isinstance(pad, int):
            self.pad = bytes([pad])
        else:
            self.pad = pad
        self.size = size
        # Create file if it doesn't exist
        if not os.path.isfile(self.filename):
            data = self._render_file()
            with open(self.filename, "wb") as f:
                f.write(data)
        super().__init__(vals=vals, pad=pad, size=size, **kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff)
        # Read from file
        with open(self.filename, "rb") as f:
            f.seek(offset)
            chunk = f.read(size_val)
        yield from plugins.mem.write(user_buf, chunk)
        yield from plugins.mem.write(loff, offset + len(chunk))
        ptregs.retval = len(chunk)


class ReadCycle(ReadBufWrapper):
    '''
    Like ReadBufWrapper, but cycles the buffer forever.
    '''

    def __init__(self, *, buffer: Union[bytes, str] = None, **kwargs):
        super().__init__(buffer=buffer, cycle=True, **kwargs)


class ReadZeroCycle(ReadCycle):
    '''
    Cycles "0" forever.
    '''

    def __init__(self, **kwargs):
        super().__init__(buffer="0", **kwargs)


class ReadOneCycle(ReadCycle):
    '''
    Cycles "1" forever.
    '''

    def __init__(self, **kwargs):
        super().__init__(buffer="1", **kwargs)


class ReadConstBufCycle(ReadCycle):
    '''
    Cycles a constant buffer forever.
    '''

    def __init__(self, *, buffer: str = None, **kwargs):
        super().__init__(buffer=buffer, **kwargs)


class ReadStateful:
    '''
    Reads back whatever was last written to this node.

    Serves bytes from ``self.written_data`` — the same attribute that
    ``WriteRecord``/``WriteDefault`` populate — so pairing
    ``read: {model: stateful}`` with ``write: {model: default}`` yields a
    read-after-write register expressed entirely in YAML, with no plugin.
    An optional ``initial`` value seeds the buffer.
    '''

    def __init__(self, *, initial: Union[bytes, str] = None, **kwargs):
        if not hasattr(self, "written_data"):
            if initial is None:
                self.written_data = b""
            elif isinstance(initial, bytes):
                self.written_data = initial
            else:
                self.written_data = str(initial).encode("utf-8")
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        size_val = int(size)
        data_bytes = self.written_data or b""
        data_len = len(data_bytes)

        offset = yield from plugins.kffi.deref(offset_ptr)

        if size_val <= 0 or offset < 0 or offset >= data_len:
            ptregs.retval = 0
            return

        chunk = min(size_val, data_len - offset)
        yield from plugins.mem.write(user_buf, data_bytes[offset:offset + chunk])
        yield from plugins.mem.write(offset_ptr, offset + chunk)
        ptregs.retval = chunk


class ReadSequence:
    '''
    Returns successive entries from a list on successive reads.

    Each (fresh, offset 0) read pops the next entry from ``vals``; once the
    list is exhausted the last entry is held forever, or — when ``cycle`` is
    set — the sequence wraps around. Covers the common
    "busy... busy... ready" status-polling pattern that otherwise forces a
    custom plugin. Within a single entry, offset/size are honored so partial
    reads of a large entry advance through it before moving to the next.
    '''

    def __init__(self, *, vals=None, cycle: bool = False, **kwargs):
        seq = vals or []
        self._seq = []
        for v in seq:
            if isinstance(v, bytes):
                self._seq.append(v)
            else:
                self._seq.append(str(v).encode("utf-8"))
        self._seq_cycle = cycle
        self._seq_idx = 0
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, offset_ptr: LoffTPtr):
        size_val = int(size)
        offset = yield from plugins.kffi.deref(offset_ptr)

        if size_val <= 0 or offset < 0 or not self._seq:
            ptregs.retval = 0
            return

        idx = self._seq_idx
        if idx >= len(self._seq):
            if self._seq_cycle:
                idx = idx % len(self._seq)
            else:
                idx = len(self._seq) - 1
        data_bytes = self._seq[idx]
        if getattr(self, "WHOLE_VALUE_IO", False):
            # /sys: what doesn't fit can't be read later. Drop it, or an entry
            # longer than a page would never be finished.
            data_bytes = data_bytes[:size_val]
        data_len = len(data_bytes)

        if offset >= data_len:
            # EOF for this entry; the tail-serve below already advanced the
            # index, so just report end-of-file here.
            ptregs.retval = 0
            return

        chunk = min(size_val, data_len - offset)
        yield from plugins.mem.write(user_buf, data_bytes[offset:offset + chunk])
        yield from plugins.mem.write(offset_ptr, offset + chunk)
        ptregs.retval = chunk

        # If we served the tail of this entry, advance for the next open/read.
        if offset + chunk >= data_len:
            self._seq_idx += 1


class ReadExternalVFS:
    """
    Modern Adapter: Calls a plugin function with the standard VFS signature.
    func(ptregs, file, user_buf, size, loff) -> Generator
    """

    def __init__(self, *, read_plugin: str = None, read_function: str = "read", **kwargs):
        self._read_func = getattr(getattr(plugins, read_plugin), read_function)
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        res = self._read_func(ptregs, file, user_buf, size, loff)
        if inspect.isgenerator(res):
            yield from res


class ReadExternalLegacy:
    """
    Legacy Adapter: Adapts the old synchronous/complex return signature to VFS.
    func(self, filename, user_buf, size, offset, details=kwargs) -> (data, retval)
    """

    def __init__(self, *, read_plugin: str = None, read_function: str = "read", **kwargs):
        self._read_func = getattr(getattr(plugins, read_plugin), read_function)
        self._legacy_kwargs = kwargs.copy()  # Capture extra args for 'details'
        super().__init__(**kwargs)

    def read(self, ptregs: PtRegsWrapper, file: FilePtr, user_buf: CharPtr, size: SizeT, loff: LoffTPtr):
        size_val = int(size)
        offset = yield from plugins.kffi.deref(loff)

        # Call the legacy function
        # Note: We pass 'self' as the first arg because legacy plugins expected the file instance
        # self.full_path comes from BaseFile via composition
        filename = getattr(self, "full_path", "unknown")

        res = self._read_func(self, filename, user_buf, size_val, offset, details=self._legacy_kwargs)

        if inspect.isgenerator(res):
            val = yield from res
        else:
            val = res

        # Handle the polymorphic return types of the old system
        retval = 0
        write_data = b""

        if isinstance(val, tuple) and len(val) == 2:
            write_data, retval = val
        elif isinstance(val, int):
            retval = val
        elif isinstance(val, (bytes, str)):
            write_data = val
            retval = len(val)

        if write_data:
            if isinstance(write_data, str):
                write_data = write_data.encode("utf-8")
            if getattr(self, "WHOLE_VALUE_IO", False) and len(write_data) > size_val:
                # /sys: user_buf is a kernel page, don't write past it.
                write_data = write_data[:size_val]
                retval = min(retval, size_val)
            yield from plugins.mem.write(user_buf, write_data)
            yield from plugins.mem.write(loff, offset + len(write_data))

        ptregs.retval = retval
