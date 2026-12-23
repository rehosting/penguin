"""
Portal Plugin
=============

This module implements the Portal plugin for the Penguin hypervisor environment. It provides a mechanism for plugins to communicate with the hypervisor and each other using memory-mapped regions and hypercalls. The Portal plugin manages command and data transfer, interrupt handling, and memory region state for efficient and flexible plugin communication.

Usage
-----

The Portal plugin is loaded by the Penguin framework and is not intended for direct invocation. It provides an API for other plugins to register interrupt handlers, queue interrupts, and send/receive commands via the portal mechanism.

Example
-------

.. code-block:: python

    # Register an interrupt handler
    portal.register_interrupt_handler("my_plugin", my_handler_fn)

    # Queue an interrupt for a plugin
    portal.queue_interrupt("my_plugin")

Classes
-------

- PortalCmd: Encapsulates a command to be sent through the portal mechanism.
- Portal: Main plugin class for handling portal communication and interrupts.

Key Features
------------

- Memory-mapped command and data transfer
- Plugin interrupt registration and handling
- Command construction and parsing utilities

"""

from penguin import plugins, Plugin
from collections.abc import Iterator
from hyper.consts import igloo_hypercall_constants as iconsts
from hyper.consts import HYPER_OP as hop
from hyper.consts import portal_errno as portal_errno_consts
from hyper.consts import portal_pseudofile_abi, portal_event_bit
from typing import Union, Callable, Optional, Any
import struct
import functools

CURRENT_PID_NUM = 0xffffffff

kffi = plugins.kffi


# Global singleton for a no-operation command
_NONE_CMD = None

# Requests whose failure is part of normal operation, logged at debug rather
# than as a warning. Each one's caller already turns the failure into its own
# result (None, [], a PortalFileError or its own log line), so a portal-level
# warning adds nothing but noise:
# - OSI and per-task reads: the task exited, or is a kernel thread with no mm,
#   between being named and being asked about.
# - READ_FILE / WRITE_FILE / VFS_*: fs.py raises or warns with the path.
#   Drivers before v0.0.115 also answer READ_FILE at end of file with
#   READ_FAIL (later ones answer READ_OK with no data).
# - REGISTER_NETDEV / LOOKUP_NETDEV: the device already exists, or doesn't;
#   net.py falls back or reports.
# - KALLSYMS_LOOKUP: kffi logs the missing symbol by name.
# Everything else, guest memory reads and writes in particular, stays a
# warning: there a failure is either a bug or something a caller may silently
# read as "empty".
_EXPECTED_FAILURE_OPS = (
    "OSI_PROC", "OSI_PROC_HANDLES", "OSI_PROC_ALL", "OSI_MAPPINGS",
    "OSI_PROC_EXE", "READ_PROCARGS", "READ_PROCENV", "READ_FDS",
    "READ_FILE", "WRITE_FILE", "VFS_OPEN", "VFS_READ", "VFS_CLOSE",
    "REGISTER_NETDEV", "LOOKUP_NETDEV", "KALLSYMS_LOOKUP",
)

# Requests whose WRITE_OK / WRITE_FAIL reply is sent into the handler as True /
# False (every other request answered that way gets None).
_WRITE_REPLY_OPS = ("WRITE", "SYSCALL_LOG_SPEC")

# Requests whose data is a NUL-terminated name worth showing in the message.
_NAMED_DATA_OPS = (
    "READ_FILE", "WRITE_FILE", "VFS_OPEN", "REGISTER_NETDEV",
    "LOOKUP_NETDEV", "SET_NETDEV_STATE", "GET_NETDEV_STATE",
    "KALLSYMS_LOOKUP",
)


def _op_values(names) -> frozenset:
    """HYPER_OP values for `names`, skipping ones the pinned driver lacks."""
    out = set()
    for name in names:
        v = getattr(hop, f"HYPER_OP_{name}", None)
        if v is not None:
            out.add(int(v))
    return frozenset(out)


def _caller_chain(it, limit: int = 4) -> str:
    """Name the generators a portal request came through, outermost first.

    Walks ``gi_yieldfrom`` from the iterator the portal is driving down to the
    generator that yielded the request, and keeps the innermost `limit`
    frames, e.g. ``lifeguard.on_signal_send_syscall_enter:328 >
    osi.get_proc_name:147 > osi.get_args:124``.
    """
    frames = []
    g = it
    depth = 0
    while g is not None and depth < 64:
        fr = getattr(g, "gi_frame", None)
        if fr is None:
            break
        co = fr.f_code
        mod = co.co_filename.rsplit("/", 1)[-1]
        if mod.endswith(".py"):
            mod = mod[:-3]
        frames.append(f"{mod}.{co.co_name}:{fr.f_lineno}")
        g = getattr(g, "gi_yieldfrom", None)
        depth += 1
    if not frames:
        return "unknown"
    if len(frames) > limit:
        frames = ["..."] + frames[-limit:]
    return " > ".join(frames)


# Max pseudofile installs (devfs/procfs/sysctl/sysfs) dispatched across all
# plugins in a single portal interrupt window. Kept comfortably below the point
# where the install burst corrupts guest kernel memory (empirically ~50+ at
# once breaks MIPS targets like fwr8102; this leaves wide margin).
PORTAL_INSTALL_BUDGET_PER_WINDOW = 32

# ---------------------------------------------------------------------------
# Pseudofile op results (the host<->driver contract).
#
# The pseudofile ops (sysfs today; procfs/devfs/sysctl as their driver sides
# adopt it) answer success with HYPER_RESP_READ_NUM and a positive id. A
# refusal or error is HYPER_RESP_READ_NUM with header.size = (u64)-errno, the
# encoding handle_op_exec already uses. ids are small positive ints, so a value
# in the top PORTAL_MAX_ERRNO of the range (Linux's IS_ERR_VALUE window, where
# no id or kernel pointer can be) is an errno. Older drivers answer
# HYPER_RESP_WRITE_FAIL, which reaches the generator as None: "failed, no
# reason given".
#
# Every value below comes from the driver's ISF (igloo_driver
# portal/portal_abi.h, through hyper.consts), resolved once here at load. The
# errnos are the guest architecture's own numbers (EOPNOTSUPP is 95 on x86 and
# arm, 122 on MIPS). A driver that predates the contract has none of these
# enums; it never sends an errno or an event bit, so the empty defaults
# (nothing decodes as an errno, no event bits) are exactly right for it.
# ---------------------------------------------------------------------------
_perr = dict(portal_errno_consts.__dict__)
_PORTAL_MAX_ERRNO = _perr.get("PORTAL_MAX_ERRNO", 0)
PORTAL_ENOENT = _perr.get("PORTAL_ENOENT")
PORTAL_EAGAIN = _perr.get("PORTAL_EAGAIN")
# Refused by design: warn once and skip, it will never work for this path.
PORTAL_REFUSAL_ERRNOS = frozenset(
    _perr[n] for n in ("PORTAL_EOPNOTSUPP", "PORTAL_ENOTDIR", "PORTAL_EEXIST")
    if n in _perr)
# errno -> name, for logs ('EOPNOTSUPP', ...), in the guest's numbering.
_PORTAL_ERRNO_NAMES = {v: k[len("PORTAL_"):] for k, v in _perr.items()
                       if k != "PORTAL_MAX_ERRNO"}
# Ids are positive C ints (atomic_inc_return in the driver). Anything else that
# is not an errno is garbage, never an id to cache.
_PORTAL_MAX_ID = (1 << 31) - 1

# Version handshake: requests of a driver that speaks the errno contract carry
# an `int host_abi` field; the host sets it to PORTAL_PSEUDOFILE_ABI to say "I
# decode errnos" (see pseudofile_abi_fields()). A driver that has the field but
# gets 0 (an older Penguin) answers failures with WRITE_FAIL instead of an
# errno and logs the mismatch in the guest. None: the driver predates it.
PORTAL_PSEUDOFILE_ABI = getattr(portal_pseudofile_abi, "PORTAL_PSEUDOFILE_ABI", None)

# The portal interrupt word is written only by the host (non-zero asks for a
# window, 0 when it opens). Guest events travel the other way, without a
# shared read-modify-write: the driver sets bits in a word of its own with
# atomic ops, takes them with xchg() when it opens the window, and passes them
# as the IGLOO_HYPER_PORTAL_INTERRUPT hypercall's second argument. The ISF
# gives bit numbers; this is the mask (0 when the driver has no such event).
_netdev_bit = getattr(portal_event_bit, "PORTAL_EVENT_NETDEV_BIT", None)
PORTAL_EVENT_NETDEV = 0 if _netdev_bit is None else 1 << _netdev_bit

# A handler that raises is re-queued this many times in a row before the
# portal stops re-queueing it (so a persistent bug can't cost a window per
# syscall forever).
PORTAL_HANDLER_MAX_RETRIES = 3


def portal_errno(result: Any) -> Optional[int]:
    """
    Decode a pseudofile op result into a positive errno, or None.

    ``result`` is what a portal generator receives back: an int for
    HYPER_RESP_READ_NUM, or None for HYPER_RESP_WRITE_FAIL / no response.
    Returns the errno when the driver sent ``-errno`` (64-bit form, or the
    32-bit form defensively, or an already-negative int), else None (success
    ids, None and 0 all return None; callers keep their own checks for those).
    """
    if not isinstance(result, int) or isinstance(result, bool):
        return None
    if result < 0:
        return -result if -result <= _PORTAL_MAX_ERRNO else None
    for width in (1 << 64, 1 << 32):
        if width - _PORTAL_MAX_ERRNO <= result < width:
            return width - result
    return None


def portal_errno_name(err: Optional[int]) -> str:
    """Human-readable name for a wire errno ('EOPNOTSUPP', ...)."""
    if err is None:
        return "no errno (old driver)"
    name = _PORTAL_ERRNO_NAMES.get(err)
    return name if name is not None else f"errno {err}"


def portal_result_kind(result: Any) -> str:
    """
    Classify a pseudofile op result.

    - ``"ok"``: a positive id
    - ``"refused"``: refused by design (EOPNOTSUPP, ENOTDIR, EEXIST); skip
    - ``"defer"``: EAGAIN, the parent doesn't exist yet; retry later
    - ``"gone"``: ENOENT, the parent id is unknown or the kernel removed it
    - ``"error"``: anything else, including None/0 from an old driver
    """
    err = portal_errno(result)
    if err is None:
        if (isinstance(result, int) and not isinstance(result, bool)
                and 0 < result <= _PORTAL_MAX_ID):
            return "ok"
        return "error"
    if err in PORTAL_REFUSAL_ERRNOS:
        return "refused"
    if err == PORTAL_EAGAIN:
        return "defer"
    if err == PORTAL_ENOENT:
        return "gone"
    return "error"


_abi_checked: dict = {}


def pseudofile_abi_fields(kffi: Any, struct_name: str, logger: Any) -> dict:
    """
    Fields to add to a pseudofile request so the driver knows this host
    decodes errnos: ``{"host_abi": PORTAL_PSEUDOFILE_ABI}`` when the driver's
    ``struct_name`` has the field, else ``{}``.

    A driver without the field predates the errno contract. That pairing still
    works (failures arrive as None and are logged as errors), but it is not
    the driver this Penguin was built for, so say so once, loudly.
    """
    key = (id(kffi), struct_name)
    cached = _abi_checked.get(key)
    if cached is not None:
        return dict(cached)
    members = {}
    try:
        t = kffi.ffi.get_type(struct_name)
        members = getattr(t, "members", None) or {}
    except Exception as e:  # unknown type, no ISF: treat as an old driver
        logger.debug(f"Could not read {struct_name} from the driver ISF: {e}")
    if "host_abi" in members and PORTAL_PSEUDOFILE_ABI is not None:
        fields = {"host_abi": PORTAL_PSEUDOFILE_ABI}
    else:
        fields = {}
        logger.error(
            f"The igloo driver's {struct_name} has no host_abi field (or its ISF "
            f"has no enum portal_pseudofile_abi): the driver is older than this "
            f"Penguin. "
            f"Refusals arrive as plain failures, nothing is deferred, and paths "
            f"under namespaced kernel dirs (e.g. /sys/class/net/<missing>) can "
            f"crash the guest kernel. Use the driver this Penguin pins.")
    _abi_checked[key] = fields
    return dict(fields)


class PortalOpError(RuntimeError):
    """
    A pseudofile op failed. ``kind`` is portal_result_kind(result), ``errno``
    the driver's reason (None from drivers that predate the errno contract),
    ``path`` the component or file that failed.
    """

    def __init__(self, what: str, path: str, result: Any) -> None:
        self.path = path
        self.result = result
        self.errno = portal_errno(result)
        self.kind = portal_result_kind(result)
        super().__init__(
            f"Failed to create/lookup {what} '{path}' ({portal_errno_name(self.errno)})")


def log_portal_op_failure(logger: Any, what: str, result: Any) -> None:
    """
    Log a failed pseudofile op at the level its reason deserves: a refusal by
    design is a warning (the config asks for something the kernel owns), any
    other failure an error. ``result`` is the op result or a PortalOpError.
    """
    if isinstance(result, PortalOpError):
        result = result.result
    kind = portal_result_kind(result)
    name = portal_errno_name(portal_errno(result))
    if kind == "refused":
        logger.warning(f"Cannot model {what}: the driver refused it ({name}); skipping")
    elif kind == "defer":
        logger.warning(f"Skipping {what}: its parent does not exist yet ({name})")
    else:
        logger.error(f"Failed to register {what} ({name})")


class PortalCmd:
    """
    Encapsulates a command to be sent through the portal mechanism.

    This class centralizes the logic for constructing portal commands and
    reduces complexity in the _handle_output_cmd method.

    Attributes:
        op (int): Operation code from HYPER_OP constants.
        addr (int): Address field value.
        size (int): Size field value.
        pid (int): Process ID or CURRENT_PID_NUM for current process.
        data (Optional[bytes]): Optional data payload for the command.
    """

    __slots__ = ('op', 'addr', 'size', 'pid', 'data')

    def __init__(
        self,
        op: Union[int, str],
        addr: int = 0,
        size: int = 0,
        pid: Optional[int] = None,
        data: Optional[bytes] = None
    ) -> None:
        """
        Initialize a portal command.

        **Parameters:**
        - `op` (int | str): Operation code from HYPER_OP constants.
        - `addr` (int): Address field value.
        - `size` (int): Size field value.
        - `pid` (Optional[int]): Process ID or None for current process.
        - `data` (Optional[bytes]): Optional data payload for the command.

        **Returns:** None
        """
        op_num = None
        if isinstance(op, int):
            self.op = op
        elif isinstance(op, str):
            op_num = getattr(hop, f"HYPER_OP_{op.upper()}", None)
            if op_num is None:
                op_num = getattr(hop, op.upper(), None)
                if op_num is None:
                    raise ValueError(f"Invalid operation name: {op}")
            self.op = op_num
        else:
            raise TypeError(f"Operation must be int or str, got {type(op)}")
        if addr is None:
            self.addr = 0
        else:
            self.addr = addr
        self.size = size if size is not None else (len(data) if data else 0)
        self.data = data
        if pid is None:
            self.pid = CURRENT_PID_NUM
        else:
            self.pid = pid

    @classmethod
    def none(cls) -> "PortalCmd":
        """
        Create a command representing no operation.

        **Returns:**
        - `PortalCmd`: A command with HYPER_OP_NONE operation.
        """
        global _NONE_CMD
        if _NONE_CMD is None:
            _NONE_CMD = cls(hop.HYPER_OP_NONE, 0, 0, None, None)
        return _NONE_CMD


class Portal(Plugin):
    """
    Portal is a plugin that manages communication and interrupts between plugins and the hypervisor.

    It provides methods for registering interrupt handlers, queuing interrupts, and reading/writing
    commands and data to memory-mapped regions.

    Attributes:
        outdir (str): Output directory for plugin data.
        endian_format (str): Endianness format character for struct operations.
        portal_interrupt (Optional[int]): Address of the portal interrupt.
        _interrupt_handlers (dict): Mapping of plugin names to their interrupt handler functions.
        _pending_interrupts (set): Set of plugin names with pending interrupts.
        regions_size (int): Size of the memory region.
    """

    # Set in __init__ from the driver's ISF; None means the driver predates
    # HYPER_RESP_WOULDBLOCK (see there).
    _resp_wouldblock = None
    _opf_wouldblock = None
    _wouldblock_seen = None
    # Requests the guest answered with WOULDBLOCK, all callers.
    wouldblock_refusals = 0

    # Set in __init__; defaults for instances built without it (unit tests).
    _op_write_last = None
    _op_copy_buf_guest = None

    def __init__(self) -> None:
        """
        Initialize the Portal plugin.

        - Sets up the output directory.
        - Registers memory region and portal interrupt handlers.
        - Initializes internal state for interrupt handling.

        **Returns:** None
        """
        self.outdir = self.get_arg("outdir")
        conf = self.get_arg("conf")
        smp = 1

        # in single-cpu mode we can just cache the cpu
        # otherwise call panda.get_cpu
        if conf and "core" in conf:
            smp = int(conf["core"].get("smp", 1))
        if smp == 1:
            self._cached_single_cpu = None

            def get_cpu_fast():
                if self._cached_single_cpu is None:
                    self._cached_single_cpu = self.panda.get_cpu()
                return self._cached_single_cpu
            self._get_cpu = get_cpu_fast
        else:
            self._get_cpu = self.panda.get_cpu
        self.endian_format = '<' if self.panda.endianness == 'little' else '>'
        self.region_header_fmt = f"{self.endian_format}IIQQ"
        self.region_header_size = kffi.sizeof("region_header")
        self.region_header_struct = struct.Struct(self.region_header_fmt)
        # The driver registers this during init; keep the early interrupt path valid.
        self.regions_size = 4096 - self.region_header_size
        self.mask = 0xFFFFFFFFFFFFFFFF if self.panda.bits == 64 else 0xFFFFFFFF
        self.portal_interrupt = None
        # The guest's bounce buffer (struct portal_bounce), if its driver has
        # one: the second argument of IGLOO_HYPER_REGISTER_MEM_REGION.
        self.bounce_addr = 0
        try:
            self._op_write_last = hop.HYPER_OP_WRITE_LAST
        except (AttributeError, KeyError):
            self._op_write_last = None  # older driver
        self._op_copy_buf_guest = hop.HYPER_OP_COPY_BUF_GUEST
        # HYPER_RESP_WOULDBLOCK: the guest did not run an op because the call
        # came from a probe handler (kprobe, kretprobe, ...), where the op
        # could sleep. A driver that has it in its ISF also accepts
        # HYPER_OPF_WOULDBLOCK_OK in the op word, which asks it to answer
        # refusals with WOULDBLOCK instead of READ_FAIL. Older drivers have
        # neither, and reject an op word with the flag set, so it is sent
        # only when the driver has both.
        self._resp_wouldblock = getattr(hop, "HYPER_RESP_WOULDBLOCK", None)
        self._opf_wouldblock = getattr(hop, "HYPER_OPF_WOULDBLOCK_OK", None)
        if self._resp_wouldblock is None or self._opf_wouldblock is None:
            self._resp_wouldblock = self._opf_wouldblock = None
        # (op, caller) pairs already warned about, so a hot probe that keeps
        # asking for a refused op logs once.
        self._wouldblock_seen = set()
        # Generic interrupts mechanism
        self._interrupt_handlers = {}  # plugin_name -> handler_function
        self._pending_interrupts = set()  # Set of plugin names with pending work
        # Guest events: plugins that want a window after the guest registers a
        # netdev (the driver passes PORTAL_EVENT_NETDEV with the window).
        self._netdev_event_subscribers = set()
        self.netdev_event_seq = 0
        self._handler_failures = {}  # plugin_name -> consecutive failures

        # Global per-interrupt-window budget for pseudofile installs. Draining
        # every plugin's full pending list in one window floods the portal's
        # shared-memory path during early boot (e.g. fwr8102 installs 100+
        # /dev,/proc nodes at once), which corrupts kernel memory on some
        # targets (MIPS do_ade). Install handlers consult take_install_budget()
        # and re-queue their remainder so the combined installs per window stay
        # bounded and the guest runs between batches.
        self._install_budget_max = PORTAL_INSTALL_BUDGET_PER_WINDOW
        self._install_budget = self._install_budget_max
        # Built on the first failed request (see _report_failure).
        self._expected_failure_ops = None
        self._named_data_ops = frozenset()
        self._op_names = {}
        plugins.hypercall.hypercall(iconsts.IGLOO_HYPER_REGISTER_MEM_REGION)(
            self._register_cpu_memregion)
        plugins.hypercall.hypercall(iconsts.IGLOO_HYPER_ENABLE_PORTAL_INTERRUPT)(
            self._register_portal_interrupt)
        # Don't wrap _portal_interrupt - it's not a generator function
        plugins.hypercall.hypercall(iconsts.IGLOO_HYPER_PORTAL_INTERRUPT)(
            self.wrap(self._portal_interrupt))

    def _register_portal_interrupt(self, cpu: Any) -> None:
        """
        Register the portal interrupt address for the current CPU.

        **Parameters:**
        - `cpu` (Any): CPU object.

        **Returns:** None
        """
        self.portal_interrupt = self.panda.arch.get_arg(
            cpu, 1, convention="syscall")
        assert self.panda.arch.get_arg(
            cpu, 2, convention="syscall") == 0

    def _portal_interrupt(self, cpu: Any) -> Iterator:
        """
        Handle portal interrupts and process pending items from registered plugins.

        **Parameters:**
        - `cpu` (Any): CPU object.

        **Yields:** None
        """
        # Guest event bits ride in the hypercall's second argument (0 from
        # drivers without events, and in the driver's init-time window).
        events = self._portal_event_bits(cpu)
        # Clear the word BEFORE taking the pending set: work queued after the
        # snapshot writes PENDING again and gets the next window; clearing
        # after the snapshot could erase that write and strand the work.
        self._portal_clear_interrupt()
        # Process one item from each plugin that has pending interrupts
        interrupts = self._pending_interrupts.copy()
        self._pending_interrupts.clear()
        if events & PORTAL_EVENT_NETDEV:
            self.netdev_event_seq += 1
            self.logger.debug("Guest netdev event; waking %s",
                              sorted(self._netdev_event_subscribers))
            interrupts |= self._netdev_event_subscribers
        # Refill the per-window install budget. Install handlers decrement it
        # via take_install_budget() and re-queue their remainder if it runs out.
        self._install_budget = self._install_budget_max
        for plugin_name in list(interrupts):
            if plugin_name in self._interrupt_handlers:
                handler_fn = self._interrupt_handlers[plugin_name]
                self.logger.debug(f"Processing interrupt for {plugin_name}")
                # Call handler function without any arguments
                # Plugin is responsible for tracking its own pending work.
                # One plugin's exception must not drop the others in this
                # batch (they were already removed from _pending_interrupts).
                try:
                    yield from handler_fn()
                except Exception as e:
                    self._handler_failed(plugin_name, e)
                else:
                    self._handler_failures.pop(plugin_name, None)

    def _handler_failed(self, plugin_name: str, exc: Exception) -> None:
        """
        Log a handler exception and re-queue the plugin, a bounded number of
        times in a row, so the rest of its pending work gets another window.
        """
        failures = self._handler_failures.get(plugin_name, 0) + 1
        self._handler_failures[plugin_name] = failures
        self.logger.error(
            f"Interrupt handler for {plugin_name} raised {type(exc).__name__}: {exc}",
            exc_info=exc)
        if failures <= PORTAL_HANDLER_MAX_RETRIES:
            self.queue_interrupt(plugin_name)
        else:
            self.logger.error(
                f"Not re-queueing {plugin_name}: its handler failed {failures} times in a row")

    def subscribe_netdev_events(self, plugin_name: str) -> None:
        """
        Run ``plugin_name``'s interrupt handler in the window after the guest
        registers or renames a network interface (in init_net).

        Needs a driver that raises PORTAL_EVENT_NETDEV; with older drivers
        the subscription is simply never triggered. Handlers can compare
        ``netdev_event_seq`` to tell an event window from other windows.
        """
        self._netdev_event_subscribers.add(plugin_name)

    def unsubscribe_netdev_events(self, plugin_name: str) -> None:
        """Undo subscribe_netdev_events()."""
        self._netdev_event_subscribers.discard(plugin_name)

    def register_interrupt_handler(
            self, plugin_name: str, handler_fn: Callable[[], Iterator]) -> None:
        """
        Register a plugin to handle portal interrupts.

        Parameters:
        - plugin_name (str): Name of the plugin.
        - handler_fn (Callable[[], Iterator]): Function to handle interrupts for this plugin.

        Must be a generator function that can be used with yield from.

        Returns: None
        """
        self.logger.debug(f"Registering interrupt handler for {plugin_name}")
        # The handler function should be a wrapped generator
        self._interrupt_handlers[plugin_name] = handler_fn
        if plugin_name in self._pending_interrupts:
            self.logger.debug(
                f"Plugin {plugin_name} already had pending interrupts")

    def take_install_budget(self) -> bool:
        """
        Consume one unit of the per-interrupt-window pseudofile-install budget.

        Returns True if budget remained (and one unit was consumed), False if
        the window's budget is exhausted. Install interrupt handlers should call
        this before each install and, when it returns False, stop and re-queue
        their interrupt so the remainder is processed in a later window.
        """
        if self._install_budget <= 0:
            return False
        self._install_budget -= 1
        return True

    def queue_interrupt(self, plugin_name: str) -> bool:
        """
        Queue an interrupt for a plugin.

        **Parameters:**
        - `plugin_name` (str): Name of the plugin.

        **Returns:**
        - `bool`: True if queued successfully, False otherwise.
        """
        if plugin_name not in self._interrupt_handlers:
            self.logger.error(
                f"No interrupt handler registered for {plugin_name}")
            return False

        # Add plugin to pending set
        if plugin_name not in self._pending_interrupts:
            # Trigger an interrupt to process the item
            self._portal_set_interrupt()

        self._pending_interrupts.add(plugin_name)
        return True

    def _cleanup_all_interrupts(self) -> None:
        """
        Clean up all registered interrupt handlers and pending interrupts.

        **Returns:** None
        """
        self._interrupt_handlers = {}
        self._pending_interrupts = set()
        self._netdev_event_subscribers = set()

    def _portal_event_bits(self, cpu: Any) -> int:
        """
        The guest event bits passed with this interrupt window (hypercall
        argument 2), or 0 if they can't be read.
        """
        if cpu is None:
            return 0
        try:
            return int(self.panda.arch.get_arg(cpu, 2, convention="syscall")) & self.mask
        except Exception as e:
            self.logger.debug(f"Failed to read portal event bits: {e}")
            return 0

    def _portal_set_interrupt_value(self, value: int) -> None:
        """
        Set the portal interrupt value in memory.

        **Parameters:**
        - `value` (int): Value to write to the portal interrupt address.

        **Returns:** None
        """
        if self.portal_interrupt:
            buf = struct.pack(f"{self.endian_format}Q", value)
            try:
                plugins.mem.write_bytes_panda(
                    self._get_cpu(), self.portal_interrupt, buf)
            except ValueError as e:
                # Failures are fine, we get them on the next portal interrupt
                # as long as we've queued an interrupt
                self.logger.debug(f"Failed to write portal interrupt: {e}")

    def _portal_set_interrupt(self) -> None:
        """
        Set the portal interrupt to signal an event.

        The host is the only writer of this word (guest events travel in the
        hypercall argument), so a plain write loses nothing.

        **Returns:** None
        """
        self._portal_set_interrupt_value(1)

    def _portal_clear_interrupt(self) -> None:
        """
        Clear the portal interrupt.

        **Returns:** None
        """
        self._portal_set_interrupt_value(0)

    '''
    Our memregion is the first available memregion OR the one that is owned by us

    This can return none
    '''

    def _read_memregion_state(self, cpum: tuple) -> tuple:
        """
        Read the state of the memory region.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).

        **Returns:**
        - `(op, addr, size)`: Tuple of operation, address, and size.
        """
        cpu, cpu_memregion = cpum
        try:
            buf = plugins.mem.read_bytes_panda(cpu, cpu_memregion, self.region_header_size)
            _, _, addr, size = self.region_header_struct.unpack(buf)
        except ValueError as e:
            self.logger.error(f"Failed to read memregion state: {e}")
            return 0, 0

        return addr, size

    def _read_memregion_data(self, cpum: tuple, size: int) -> Optional[bytes]:
        """
        Read data from the memory region.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).
        - `size` (int): Number of bytes to read.

        **Returns:**
        - `Optional[bytes]`: Data read from the memory region, or None on error.
        """
        cpu, cpu_memregion = cpum
        if size > self.regions_size:
            self.logger.error(
                f"Size {size} exceeds chunk size {self.regions_size}")
            size = self.regions_size
        try:
            mem = plugins.mem.read_bytes_panda(
                cpu, cpu_memregion + self.region_header_size, size)
            return mem
        except ValueError as e:
            self.logger.error(f"Failed to read memory: {e}")

    def _read_memregion_state_and_data(self, cpum: tuple) -> tuple:
        """
        Read the state and data from the memory region.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).

        **Returns:**
        - `(addr, size, data)`: Tuple of address, size, and data read from the memory region.
        """
        cpu, cpu_memregion = cpum
        try:
            buf = plugins.mem.read_bytes_panda(cpu, cpu_memregion, self.region_header_size + self.regions_size)
        except ValueError as e:
            self.logger.error(f"Failed to read memregion state and data: {e}")
            return 0, 0, None

        _, _, addr, size = self.region_header_struct.unpack_from(buf, 0)
        data = buf[self.region_header_size:self.region_header_size + size]
        return addr, size, data

    def _write_memregion_state(
        self, cpum: tuple, op: int, addr: int, size: int, pid: Optional[int] = None,
        data: Optional[bytes] = None
    ) -> None:
        """
        Write the state to the memory region.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).
        - `op` (int): Operation code.
        - `addr` (int): Address value.
        - `size` (int): Size value.
        - `pid` (Optional[int]): Process ID.

        **Returns:** None
        """
        cpu, cpu_memregion = cpum
        # Two ops have a size that is not the length of the data in the region:
        # COPY_BUF_GUEST allocates that much and gets the rest of the data in
        # later writes, and a WRITE_LAST with no data hands over the bounce
        # buffer (see _claim_bounce).
        whole = op == self._op_copy_buf_guest or (
            data is None and op == self._op_write_last)
        if size > self.regions_size and not whole:
            self.logger.error(
                f"Size {size} exceeds chunk size {self.regions_size}")
            size = self.regions_size
        if size < 0:
            self.logger.error(f"Size {size} is negative")
            size = 0
        if addr < 0:
            addr = addr & self.mask

        pid = pid or CURRENT_PID_NUM

        if op and self._opf_wouldblock is not None:
            op |= self._opf_wouldblock
        to_write = self.region_header_struct.pack(op, pid, addr, size)

        if data:
            if len(data) > self.regions_size:
                self.logger.error(
                    f"Data length {len(data)} exceeds chunk size {self.regions_size}")
                data = data[:self.regions_size]
            to_write += data
        try:
            plugins.mem.write_bytes_panda(cpu, cpu_memregion, to_write)
        except ValueError as e:
            self.logger.error(f"Failed to write memregion state: {e}")

    def _handle_input_state(self, cpum: tuple, op: int) -> Optional[tuple]:
        """
        Handle the input state from the memory region and process the operation.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).

        **Returns:**
        - `Optional[tuple]`: Operation and associated data, or None.
        """
        in_op = None
        if op == hop.HYPER_OP_NONE:
            pass
        elif op & hop.HYPER_RESP_NONE == 0:
            self.logger.error(f"Invalid operation OP in return {op:#x}")
        elif op < hop.HYPER_RESP_NONE or op > hop.HYPER_RESP_MAX:
            self.logger.error(f"Invalid operation: {op:#x}")
        elif op == hop.HYPER_RESP_READ_OK:
            _, _, data = self._read_memregion_state_and_data(cpum)
            in_op = (op, data)
        elif op == hop.HYPER_RESP_READ_FAIL:
            # Reported by the wrapper (_report_failure), which knows which
            # request failed and who asked for it.
            pass
        elif op == hop.HYPER_RESP_READ_PARTIAL:
            _, _, data = self._read_memregion_state_and_data(cpum)
            in_op = (op, data)
        elif op == hop.HYPER_RESP_WRITE_OK:
            pass
        elif op == hop.HYPER_RESP_WRITE_FAIL:
            pass  # reported by the wrapper, as READ_FAIL
        elif op == hop.HYPER_RESP_READ_NUM:
            _, size = self._read_memregion_state(cpum)
            in_op = (op, size)
        elif op == hop.HYPER_RESP_NONE:
            pass
        elif op == self._resp_wouldblock:
            pass  # reported by the wrapper (_report_wouldblock)
        else:
            self.logger.error(f"Unknown operation: {op:#x}")
        return in_op

    def _report_failure_init(self) -> None:
        self._expected_failure_ops = _op_values(_EXPECTED_FAILURE_OPS)
        self._named_data_ops = _op_values(_NAMED_DATA_OPS)
        self._op_names = {}
        for k in dir(hop):
            if k.startswith("HYPER_OP_"):
                try:
                    self._op_names[int(getattr(hop, k))] = k[len("HYPER_OP_"):]
                except (TypeError, ValueError):
                    pass

    def _report_failure(self, resp: int, cmd: Optional[PortalCmd], it: Any) -> None:
        """Log a READ_FAIL / WRITE_FAIL with the request that caused it.

        Only runs on a failure. The request is the last PortalCmd written to
        this CPU's region, and the caller is read off the suspended generator
        chain, so nothing extra is computed for requests that succeed.

        A failure the caller expects and handles (see _EXPECTED_FAILURE_OPS)
        is logged at debug, everything else as a warning: the caller is about
        to get None, which it is free to read as "no data".
        """
        if getattr(self, "_expected_failure_ops", None) is None:
            self._report_failure_init()
        what = "READ_FAIL" if resp == hop.HYPER_RESP_READ_FAIL else "WRITE_FAIL"
        if cmd is None:
            req, detail, expected = "unknown request", "", False
        else:
            op = int(cmd.op)
            req = self._op_names.get(op, f"op {op:#x}")
            detail = f" addr={(cmd.addr or 0) & self.mask:#x} size={cmd.size}"
            if cmd.pid is not None and cmd.pid != CURRENT_PID_NUM:
                detail += f" pid={cmd.pid}"
            if op in self._named_data_ops and cmd.data:
                name = bytes(cmd.data[:256]).split(b"\0", 1)[0]
                detail += f" name={name.decode('latin-1')!r}"
            expected = op in self._expected_failure_ops
        log = self.logger.debug if expected else self.logger.warning
        log("portal: %s failed in the guest (%s):%s; caller %s",
            req, what, detail, _caller_chain(it))

    def _report_wouldblock(self, cmd: Optional[PortalCmd], it: Any) -> None:
        """Log a request the guest refused because it may sleep there.

        The guest answers HYPER_RESP_WOULDBLOCK when a portal call from a
        probe handler (kprobe, kretprobe) asks for an op that may sleep: VFS
        and file ops, registrations, another task's argv, and so on. The
        caller gets None, as for READ_FAIL. Unlike a READ_FAIL this is a bug
        in the caller, not a property of the guest, so it is a warning, once
        per (op, caller).
        """
        self.wouldblock_refusals += 1
        if getattr(self, "_expected_failure_ops", None) is None:
            self._report_failure_init()
        if cmd is None:
            req = "unknown request"
        else:
            op = int(cmd.op)
            req = self._op_names.get(op, f"op {op:#x}")
        caller = _caller_chain(it)
        key = (req, caller)
        if self._wouldblock_seen is None:
            self._wouldblock_seen = set()
        if key in self._wouldblock_seen:
            self.logger.debug("portal: %s refused in probe context; caller %s", req, caller)
            return
        self._wouldblock_seen.add(key)
        self.logger.warning(
            "portal: %s refused by the guest: it may sleep, and this call came "
            "from a probe handler (kprobe/kretprobe), where the guest can't "
            "sleep. The caller gets None. Issue it from a syscall or uprobe "
            "hook instead, or read the data host-side. Caller %s",
            req, caller)

    def _write_portalcmd(self, cpum: tuple, cmd: PortalCmd) -> None:
        """
        Write a PortalCmd to the memory region.

        **Parameters:**
        - `cpum` (tuple): Tuple of (cpu, cpu_memregion).
        - `cmd` (PortalCmd): PortalCmd instance to write.

        **Returns:** None
        """
        self._write_memregion_state(cpum, cmd.op, cmd.addr, cmd.size, cmd.pid, cmd.data)

    def wrap(self, f: Callable, defer_user_writes: bool = True) -> Callable:
        """
        Wrap a function to manage portal command iteration and state.

        **Parameters:**
        - `f` (Callable): Function to wrap.
        - `defer_user_writes` (bool): queue the handler's user-memory writes
          and send the last one as HYPER_OP_WRITE_LAST (default). Pass False
          for handlers the guest can run in atomic context (kprobes, kffi
          trampolines), where a user write that needs a page fault fails:
          unqueued, each write gets its real result.

        **Returns:**
        - `Callable`: Wrapped function.
        """
        iterators = {}
        # Per region: ops queued behind deferred user writes, as a list of
        # (PortalCmd, kind, fn_return, item). kind is DEFERRED (a queued user
        # write, whose reply the portal checks itself), CMD (the handler's own
        # next op, whose reply goes to the handler) or LAST
        # (HYPER_OP_WRITE_LAST, after which the guest returns without another
        # hypercall). item is the index of the queued write a DEFERRED or
        # LAST command is part of (a large one is split into regions).
        outq = {}
        deferred = {}
        # Per region: the deferred write whose reply is due next,
        # (addr, len, index of the queued write it is part of).
        inflight = {}
        DEFERRED, CMD, LAST = 0, 1, 2
        mem = plugins.mem
        try:
            HYPER_OP_WRITE_LAST = hop.HYPER_OP_WRITE_LAST
        except (AttributeError, KeyError):
            HYPER_OP_WRITE_LAST = None  # older driver: no deferral
        if not defer_user_writes:
            HYPER_OP_WRITE_LAST = None
        syscall_convention = self.panda.arch.call_conventions["syscall"]
        cpu_memregion_reg = syscall_convention[3]
        op_reg = syscall_convention[4]
        get_reg = self.panda.arch.get_reg
        get_cpu = self._get_cpu
        handle_input_state = self._handle_input_state
        write_portalcmd = self._write_portalcmd
        deferred_cmds = self._deferred_cmds
        HYPER_RESP_READ_OK = hop.HYPER_RESP_READ_OK
        HYPER_RESP_READ_NUM = hop.HYPER_RESP_READ_NUM
        HYPER_RESP_READ_PARTIAL = hop.HYPER_RESP_READ_PARTIAL
        HYPER_RESP_WRITE_OK = hop.HYPER_RESP_WRITE_OK
        HYPER_RESP_WRITE_FAIL = hop.HYPER_RESP_WRITE_FAIL
        HYPER_OP_NONE = hop.HYPER_OP_NONE
        HYPER_OP_WRITE = hop.HYPER_OP_WRITE
        write_reply_ops = _op_values(_WRITE_REPLY_OPS) | {HYPER_OP_WRITE}
        HYPER_RESP_READ_FAIL = hop.HYPER_RESP_READ_FAIL
        HYPER_RESP_WOULDBLOCK = self._resp_wouldblock  # None: older driver
        report_failure = self._report_failure
        report_wouldblock = self._report_wouldblock
        # Regions whose last command was a HYPER_OP_WRITE (or another of
        # _WRITE_REPLY_OPS). Their next response is sent into the generator as
        # True (WRITE_OK) or False (WRITE_FAIL), so mem.write_bytes can tell a
        # refused write from a done one. Other commands answered with
        # WRITE_OK/FAIL keep receiving None.
        pending_writes = set()
        # Last request written per region, so a failure can name it. One dict
        # store per request; everything else happens only on failure.
        last_cmd = {}

        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            if self._pending_interrupts:
                self.logger.debug("Pending interrupts detected, setting interrupt")
                self._portal_set_interrupt()
            cpu = get_cpu()
            cpu_memregion = get_reg(cpu, cpu_memregion_reg)
            cpum = cpu, cpu_memregion
            fn_return = None

            if inflight:
                sent = inflight.pop(cpu_memregion, None)
                if sent is not None and get_reg(cpu, op_reg) == HYPER_RESP_WRITE_FAIL:
                    # The handler was already told this write was done (it
                    # was queued); all that is left is to say so, and not to
                    # send the rest of that write, as an unqueued write stops
                    # at its first refused region.
                    addr, size, item = sent
                    q = outq.get(cpu_memregion) or []
                    while q and q[0][3] == item and q[0][1] == DEFERRED:
                        size += q.pop(0)[0].size
                    if q and q[0][3] == item and q[0][1] == LAST:
                        size += q[0][0].size
                        # End the call without the rest of the write.
                        q[0] = (PortalCmd.none(), LAST, q[0][2], item)
                    try:
                        mem.note_deferred_write_failed(addr, size)
                    except Exception as e:
                        self.logger.error(f"portal: noting a refused deferred write: {e}")

            q = outq.get(cpu_memregion)
            if q:
                # Still sending ops queued behind deferred writes.
                cmd, kind, ret, item = q.pop(0)
                if not q:
                    del outq[cpu_memregion]
                write_portalcmd(cpum, cmd)
                if kind == DEFERRED:
                    inflight[cpu_memregion] = (cmd.addr, cmd.size, item)
                elif kind == CMD and cmd.op in write_reply_ops:
                    # The handler's own write: its reply goes back to it.
                    pending_writes.add(cpu_memregion)
                return ret if kind == LAST else None

            current_iter = iterators.get(cpu_memregion, None)
            if current_iter is None:
                # self.logger.debug("Creating new iterator")
                # Revert to calling the original function f with self_
                fn_ret = f(*args, **kwargs)

                if not isinstance(fn_ret, Iterator):
                    return fn_ret

                iterators[cpu_memregion] = fn_ret
                current_iter = fn_ret
                in_op = None
                new_iterator = True
                pending_writes.discard(cpu_memregion)
            else:
                op = get_reg(cpu, op_reg)
                in_op = handle_input_state(cpum, op)
                new_iterator = False
                if in_op is None and (op == HYPER_RESP_READ_FAIL
                                      or op == HYPER_RESP_WRITE_FAIL):
                    report_failure(op, last_cmd.get(cpu_memregion), current_iter)
                elif op == HYPER_RESP_WOULDBLOCK and in_op is None:
                    report_wouldblock(last_cmd.get(cpu_memregion), current_iter)
                if pending_writes and cpu_memregion in pending_writes:
                    pending_writes.discard(cpu_memregion)
                    if op == HYPER_RESP_WRITE_OK or op == HYPER_RESP_WRITE_FAIL:
                        in_op = (op, op == HYPER_RESP_WRITE_OK)
                    elif op == HYPER_RESP_WOULDBLOCK:
                        in_op = (HYPER_RESP_WRITE_FAIL, False)

            dq = None
            if HYPER_OP_WRITE_LAST is not None:
                dq = deferred.get(cpu_memregion)
                if dq is None:
                    dq = deferred[cpu_memregion] = []
                saved_deferred = mem._deferred
                mem._deferred = dq
            try:
                if not in_op:
                    cmd = next(current_iter)
                elif in_op[0] == HYPER_RESP_READ_OK:
                    cmd = current_iter.send(in_op[1])
                elif in_op[0] == HYPER_RESP_READ_NUM:
                    cmd = current_iter.send(in_op[1])
                elif in_op[0] == HYPER_RESP_READ_PARTIAL:
                    cmd = current_iter.send(in_op[1])
                elif in_op[0] == HYPER_RESP_WRITE_OK or in_op[0] == HYPER_RESP_WRITE_FAIL:
                    cmd = current_iter.send(in_op[1])
                else:
                    iterators[cpu_memregion] = None
                    raise Exception(f"Invalid state cmd is {in_op}")
            except StopIteration as e:
                del iterators[cpu_memregion]
                # The function has completed, and we need to return the value
                fn_return = e.value
                cmd = PortalCmd.none()
            except Exception as e:
                self.logger.error(f"Error in portal iterator: {e}")
                cmd = e
            finally:
                if dq is not None:
                    mem._deferred = saved_deferred

            if dq:
                # Deferred user writes go out before anything else the
                # handler does in the guest, in order.
                final = cmd.__class__.__name__ == "PortalCmd" and cmd.op == HYPER_OP_NONE
                writes = deferred_cmds(cpum, dq, final)
                # Which queued write (index in dq) each command belongs to;
                # a large one is split into regions.
                items, i, done = [], 0, 0
                for w in writes:
                    items.append(i)
                    done += w.size
                    if done >= len(dq[i][1]):
                        i, done = i + 1, 0
                n_queued = len(dq)
                del dq[:]
                if final:
                    # Handler finished: the last write also ends the call.
                    deferred.pop(cpu_memregion, None)
                    last = writes[-1]
                    last.op = HYPER_OP_WRITE_LAST
                    if len(writes) == 1:
                        # No reply: the guest's result for this write never
                        # reaches the host. (Once igloo_driver#123 is in, a
                        # direct trampoline turns a fault there into -EFAULT
                        # for the guest caller.)
                        write_portalcmd(cpum, last)
                        return fn_return
                    outq[cpu_memregion] = [(w, DEFERRED, None, t) for w, t in zip(writes[1:-1], items[1:-1])] + [
                        (last, LAST, fn_return, items[-1])]
                    write_portalcmd(cpum, writes[0])
                    inflight[cpu_memregion] = (writes[0].addr, writes[0].size, items[0])
                    return None
                if cmd.__class__.__name__ == "PortalCmd":
                    outq[cpu_memregion] = [(w, DEFERRED, None, t) for w, t in zip(writes[1:], items[1:])] + [
                        (cmd, CMD, None, None)]
                    write_portalcmd(cpum, writes[0])
                    inflight[cpu_memregion] = (writes[0].addr, writes[0].size, items[0])
                    return fn_return
                # write_bytes already counted these as written.
                mem.deferred_write_failures += n_queued
                self.logger.error("portal: dropping %d deferred user write(s) after a handler error", n_queued)
            elif dq is not None and cpu_memregion not in iterators:
                deferred.pop(cpu_memregion, None)

            if cmd.__class__.__name__ == "PortalCmd":
                if not (new_iterator and cmd.op == HYPER_OP_NONE):
                    write_portalcmd(cpum, cmd)
                    last_cmd[cpu_memregion] = cmd
                if cmd.op in write_reply_ops:
                    pending_writes.add(cpu_memregion)
            elif isinstance(cmd, Exception):
                write_portalcmd(cpum, PortalCmd.none())
                raise cmd
            elif cmd is not None:
                self.logger.error(
                    f"Invalid return to portal: {type(cmd)} {cmd}")
            return fn_return
        return wrapper

    def _register_cpu_memregion(self, cpu: Any) -> None:
        """
        Register the memory region size for the current CPU.

        **Parameters:**
        - `cpu` (Any): CPU object.

        **Returns:** None
        """
        self.regions_size = self.panda.arch.get_arg(
            cpu, 1, convention="syscall")
        self.bounce_addr = self.panda.arch.get_arg(
            cpu, 2, convention="syscall") & self.mask

    def _claim_bounce(self, cpum: tuple, data: bytes) -> bool:
        """
        Put ``data`` in the guest's bounce buffer for the call on this
        portal region, if the buffer is free and big enough. The driver then
        copies it to the user address of the WRITE_LAST that follows.

        Layout (struct portal_bounce): owner and size words, then the data.
        The host claims the buffer only when owner is 0, by writing the
        region address there; the guest writes 0 back when done.
        """
        cpu, region = cpum
        w = self.panda.bits // 8
        fmt = f"{self.endian_format}{'Q' if w == 8 else 'I'}"
        try:
            raw = self.panda.virtual_memory_read(cpu, self.bounce_addr, 2 * w)
            owner = struct.unpack_from(fmt, raw, 0)[0]
            size = struct.unpack_from(fmt, raw, w)[0]
            if owner or len(data) > size:
                return False
            plugins.mem.write_bytes_panda(cpu, self.bounce_addr + 2 * w, data)
            plugins.mem.write_bytes_panda(cpu, self.bounce_addr, struct.pack(fmt, region))
        except ValueError:
            return False
        return True

    def _deferred_cmds(self, cpum: tuple, dq: list, final: bool) -> list:
        """
        The PortalCmds for deferred user writes ``dq`` [(addr, data)], split
        into regions. With ``final``, the last write goes in the bounce
        buffer as one command (full size, no data) when it is larger than a
        region and the guest has a free buffer; the caller turns the last
        command into HYPER_OP_WRITE_LAST, which is what tells the guest to
        copy from the buffer.
        """
        rsize = self.regions_size
        tail = []
        if final and self.bounce_addr and len(dq[-1][1]) > rsize:
            a, d = dq[-1]
            if self._claim_bounce(cpum, d):
                dq = dq[:-1]
                tail = [PortalCmd(hop.HYPER_OP_WRITE, a, len(d), None, None)]
        cmds = []
        for a, d in dq:
            for off in range(0, max(len(d), 1), rsize):
                chunk = d[off:off + rsize]
                cmds.append(PortalCmd(hop.HYPER_OP_WRITE, a + off, len(chunk), None, chunk))
        return cmds + tail

    def uninit(self) -> None:
        """
        Clean up all interrupt handlers and pending interrupts on plugin unload.

        **Returns:** None
        """
        self._cleanup_all_interrupts()
