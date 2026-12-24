from wrappers.ptregs_wrap import PtRegsWrapper
from penguin import plugins, getColoredLogger
from typing import List, Union
from .base import FilePtr, CInt
import inspect

logger = getColoredLogger("plugins.hyperfile.ioctl")


def _struct_bytes(data: Union[bytes, str, List[int]]) -> bytes:
    """The bytes an ioctl writes for ``data``, never more than it lists.

    A string is encoded as UTF-8, where each character from U+0080 to U+00FF
    (``"\\x80"``) takes two bytes. Such a string lists bytes, so the result is
    cut at one byte per character: writing the rest would overwrite what
    follows the caller's struct. A string with a character above U+00FF can
    only be text, and is written whole. A list holds the byte values themselves.
    """
    if not isinstance(data, str):
        return bytes(data) if isinstance(data, list) else data
    raw = data.encode("utf-8")
    if len(raw) == len(data) or max(data) > "\xff":
        return raw
    logger.warning(
        f"ioctl data {data!r} has characters above \\x7f, which take two bytes each in UTF-8: "
        f"the guest gets the first {len(data)} of {len(raw)} bytes, not the values listed. "
        "Use a list of byte values to write such bytes.")
    return raw[:len(data)]


class IoctlReturnMixin:
    '''
    Base mixin that simply returns a constant integer for any IOCTL.
    '''

    def __init__(self, *, ioctl_retval: int = 0, **kwargs):
        self.ioctl_retval = ioctl_retval
        super().__init__(**kwargs)

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        ptregs.retval = self.ioctl_retval


class IoctlZero(IoctlReturnMixin):
    '''
    Always returns 0 (Success).
    '''

    def __init__(self, **kwargs):
        super().__init__(ioctl_retval=0, **kwargs)


class IoctlUnhandled(IoctlReturnMixin):
    '''
    Always returns -25 (-ENOTTY: Inappropriate ioctl for device).
    '''

    def __init__(self, **kwargs):
        super().__init__(ioctl_retval=-25, **kwargs)


class IoctlWriteDataArg:
    '''
    Writes a constant buffer to the address pointed to by 'arg'.
    Returns 0 after writing.
    '''

    def __init__(self, *, ioctl_data: Union[bytes, int, str] = b"", retval: int = 0, **kwargs):
        self.ioctl_data = _struct_bytes(ioctl_data)
        self.retval = retval
        super().__init__(**kwargs)

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        # Only write if we have data and a valid pointer
        arg_addr = int(arg)
        if self.ioctl_data and arg_addr != 0:
            yield from plugins.mem.write(arg_addr, self.ioctl_data)

        # Standard success return
        ptregs.retval = self.retval


class IoctlExternalVFS:
    """Modern VFS Ioctl Adapter"""

    def __init__(self, *, ioctl_plugin: str = None, ioctl_function: str = "ioctl", **kwargs):
        self._func = getattr(getattr(plugins, ioctl_plugin), ioctl_function)
        super().__init__(**kwargs)

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        res = self._func(ptregs, file, cmd, arg)
        if inspect.isgenerator(res):
            yield from res


class IoctlExternalLegacy:
    """Legacy Ioctl Adapter"""

    def __init__(self, *, ioctl_plugin: str = None, ioctl_function: str = "ioctl", **kwargs):
        self._func = getattr(getattr(plugins, ioctl_plugin), ioctl_function)
        self._legacy_kwargs = kwargs.copy()
        super().__init__(**kwargs)

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        # Legacy ioctls were often synchronous and returned the value directly
        res = self._func(self, getattr(self, "full_path", "unknown"), int(
            cmd), int(arg), self._legacy_kwargs)

        if inspect.isgenerator(res):
            result = yield from res
        else:
            result = res

        ptregs.retval = result if result is not None else 0


class IoctlDispatcher:
    """
    The Mixin that DevFile inherits.
    It routes the ioctl 'cmd' to the correct Handler.
    """

    def __init__(self, *, ioctl_handlers: dict = None, **kwargs):
        self.ioctl_handlers = ioctl_handlers or {}
        super().__init__(**kwargs)

    def ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        cmd_val = int(cmd)

        # 1. Try exact match
        handler = self.ioctl_handlers.get(cmd_val)

        # 2. Try string match (sometimes yaml parses numbers as strings)
        if handler is None:
            handler = self.ioctl_handlers.get(str(cmd_val))

        # 3. Try wildcard
        if handler is None:
            handler = self.ioctl_handlers.get("*")

        # 4. Dispatch or Fail
        if handler:
            # We pass 'self' so handlers can access file attributes if needed
            res = handler.handle(self, ptregs, file, cmd_val, arg)
            if inspect.isgenerator(res):
                yield from res
        else:
            # Default error for unhandled ioctl
            ptregs.retval = -25  # -ENOTTY


class CompatIoctlDispatcher:
    """Route compat_ioctl() through a handler map (32-bit-on-64-bit ioctls).

    Mirrors :class:`IoctlDispatcher` but for the ``compat_ioctl`` fop. When
    configured ``same_as_ioctl`` it is given the very same handler map as
    ``ioctl`` (the common driver pattern ``.compat_ioctl = .unlocked_ioctl``).
    """

    def __init__(self, *, compat_ioctl_handlers: dict = None, **kwargs):
        self.compat_ioctl_handlers = compat_ioctl_handlers or {}
        super().__init__(**kwargs)

    def compat_ioctl(self, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        cmd_val = int(cmd)
        handler = self.compat_ioctl_handlers.get(cmd_val)
        if handler is None:
            handler = self.compat_ioctl_handlers.get(str(cmd_val))
        if handler is None:
            handler = self.compat_ioctl_handlers.get("*")
        if handler:
            res = handler.handle(self, ptregs, file, cmd_val, arg)
            if inspect.isgenerator(res):
                yield from res
        else:
            ptregs.retval = -25  # -ENOTTY


class IoctlHandlerBase:
    def handle(self, file_obj, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        raise NotImplementedError


class IoctlReturnConst(IoctlHandlerBase):
    """Returns a static constant."""

    def __init__(self, val, provenance=None):
        self.val = val
        self.provenance = provenance

    def handle(self, file_obj, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        report = getattr(file_obj, "_report_default", None)
        if report:
            yield from report("ioctl", {"cmd": int(cmd), "arg": int(arg)}, provenance=self.provenance)
        ptregs.retval = self.val


class IoctlWriteData(IoctlHandlerBase):
    """Writes a constant buffer to the address pointed to by ``arg``.

    This is the per-command handler analogue of :class:`IoctlWriteDataArg`,
    for the ioctl command-map dispatch. Covers the very common shape of an
    ioctl that fills a user-supplied struct, then returns ``val``.
    """

    def __init__(self, data: Union[bytes, str, List[int]] = b"", val: int = 0, provenance=None):
        self.data = _struct_bytes(data)
        self.val = val
        self.provenance = provenance

    def handle(self, file_obj, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        report = getattr(file_obj, "_report_default", None)
        if report:
            yield from report("ioctl", {"cmd": int(cmd), "arg": int(arg)}, provenance=self.provenance)
        arg_addr = int(arg)
        if self.data and arg_addr != 0:
            yield from plugins.mem.write(arg_addr, self.data)
        ptregs.retval = self.val


class IoctlPluginVFS(IoctlHandlerBase):
    """Calls a modern VFS plugin function."""

    def __init__(self, plugin_name, func_name):
        self.func = getattr(getattr(plugins, plugin_name), func_name)

    def handle(self, file_obj, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        res = self.func(ptregs, file, cmd, arg)
        if inspect.isgenerator(res):
            yield from res


class IoctlPluginLegacy(IoctlHandlerBase):
    """Calls a legacy plugin function (synchronous/complex return)."""

    def __init__(self, plugin_name, func_name, extra_kwargs):
        self.func = getattr(getattr(plugins, plugin_name), func_name)
        self.extra_kwargs = extra_kwargs

    def handle(self, file_obj, ptregs: PtRegsWrapper, file: FilePtr, cmd: CInt, arg: CInt):
        # Legacy signature often expects (self, filename, cmd, arg, details)
        # We pass file_obj as 'self' to the plugin
        res = self.func(
            file_obj,
            getattr(file_obj, "full_path", "unknown"),
            int(cmd),
            int(arg),
            self.extra_kwargs
        )

        if inspect.isgenerator(res):
            result = yield from res
        else:
            result = res

        ptregs.retval = result if result is not None else 0
