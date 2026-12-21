"""
.. include:: /docs/syscalls.md
   :parser: myst_parser.sphinx_
"""

from penguin import plugins, Plugin
import json
from typing import NamedTuple, Dict, List, Any, Callable, Optional, Iterator, Set, Union
from hyper.consts import value_filter_type as vft
from hyper.consts import igloo_hypercall_constants as iconsts
from hyper.consts import igloo_base_hypercalls as bconsts
from hyper.portal import PortalCmd
from apis.delivery import _DELIVERY, observation_delivery, resolve_delivery, validate_observer
from wrappers.ptregs_wrap import get_pt_regs_wrapper
import functools
import threading
import struct
from collections import OrderedDict, defaultdict
from hyper.consts import HYPER_OP as hop

# allows us to not include SyscallPrototype which is internal
__all__ = [
    "ValueFilter",
    "Syscalls",
    "SyscallSnapshot",
    "resolve_delivery",
]


class RowLayoutError(Exception):
    """The driver has guest log rows, but their layout is not what this
    code reads (a driver/penguin mismatch)."""


class SyscallSnapshot(NamedTuple):
    """Captured guest words only; addresses are integers, not live pointers."""
    name: str
    phase: str
    args: tuple[int, ...]
    retval: Optional[int]
    tgid: int
    tid: int
    time_ns: int
    seq: Optional[int]


class _Observation:
    structured_rows = True

    def __init__(self, phase, entry=None):
        self.phase = phase
        self.entry = entry

    @staticmethod
    def log_row_spec(proto):
        # One driver spec per name, even across hooks. Mirror PyPandaSysLog
        # without importing/activating a logger plugin for observation alone.
        strings = ("const char *", "char *")
        spec = []
        for i, (name, typ) in enumerate(zip(proto.names, proto.types)):
            if name.endswith("dfd") or (name == "fd" and "execveat" in proto.name):
                path = next((j for j in range(i + 1, proto.nargs) if proto.types[j] in strings), -1)
                spec.append(("SYSCALL_LOG_DFD", path))
            elif name == "fd":
                spec.append(("SYSCALL_LOG_FD",))
            elif typ in strings:
                spec.append(("SYSCALL_LOG_STR",))
            elif typ == "const char *const *":
                spec.append(("SYSCALL_LOG_STRV",))
            elif "*" in typ:
                spec.append(("SYSCALL_LOG_PTR",))
            else:
                spec.append(("SYSCALL_LOG_INT",))
        return spec

    @staticmethod
    def log_row_info(proto):
        # Retain the prototype until a logger needs its own render metadata.
        return proto


class SyscallEvent:
    __slots__ = ('_sce', 'name')

    def __init__(self, sce):
        self._sce = sce

        # 1. Fast C-string extraction natively supported by dwarffi.
        # Calling bytes() on the array field does a direct buffer slice
        # (equivalent to your old start:start+size math) without the boilerplate.
        raw_bytes = bytes(sce.syscall_name)

        # 2. Parse the C-string
        self.name = raw_bytes.split(b'\x00', 1)[0].decode('utf-8', errors='replace')

    def __getattr__(self, attr):
        # 3. Transparently pass through any standard field accesses
        # (e.g., event.orig_x0) to the underlying dwarffi instance.
        return getattr(self._sce, attr)

    def __bytes__(self) -> bytes:
        # 4. Allow bytes() to be called on the wrapper to get the raw bytes for writing back to memory.
        return bytes(self._sce)

    def __setattr__(self, attr, value):
        # If the attribute belongs to the wrapper, set it locally
        if attr in self.__slots__:
            object.__setattr__(self, attr, value)
        else:
            # Otherwise, forward the write to the underlying dwarffi instance
            setattr(self._sce, attr, value)

    @property
    def size(self) -> int:
        # Expose the size from the underlying dwarffi BoundTypeInstance
        return self._sce._instance_type_def.size


class ValueFilter:
    """
    ValueFilter
    ===========
    Represents a complex value filter for syscall arguments or return values.

    Attributes
    ----------
    filter_type : int
        The type of filter.
    value : int
        The value for the filter.
    min_value : int
        The minimum value for range filters.
    max_value : int
        The maximum value for range filters.
    bitmask : int
        The bitmask for bitmask filters.
    """

    __slots__ = ('filter_type', 'value', 'min_value', 'max_value', 'bitmask', 'pattern')

    def __init__(self, filter_type: int = vft.SYSCALLS_HC_FILTER_EXACT, value: int = 0,
                 min_value: int = 0, max_value: int = 0, bitmask: int = 0,
                 pattern: Optional[bytes] = None) -> None:
        """
        Initialize a ValueFilter.

        Parameters
        ----------
        filter_type : int
            The type of filter.
        value : int
            The value for the filter.
        min_value : int
            The minimum value for range filters.
        max_value : int
            The maximum value for range filters.
        bitmask : int
            The bitmask for bitmask filters.
        """
        self.filter_type = filter_type
        self.value = value
        self.min_value = min_value
        self.max_value = max_value
        self.bitmask = bitmask
        self.pattern = pattern

    @classmethod
    def _encode_pattern(cls, pattern: str) -> bytes:
        """
        Encodes a string pattern to bytes with a null terminator.
        """
        if pattern is None:
            return None
        # Ensure it's null-terminated for C-string safety
        return pattern.encode('utf-8') + b'\x00'

    @classmethod
    def exact(cls, value: int) -> "ValueFilter":
        """
        Create an exact match filter.

        Parameters
        ----------
        value : int
            The value to match.

        Returns
        -------
        ValueFilter
            An exact match filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_EXACT, value=value)

    @classmethod
    def greater(cls, value: int) -> "ValueFilter":
        """
        Create a greater than filter.

        Parameters
        ----------
        value : int
            The value to compare.

        Returns
        -------
        ValueFilter
            A greater than filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_GREATER, value=value)

    @classmethod
    def greater_equal(cls, value: int) -> "ValueFilter":
        """
        Create a greater than or equal filter.

        Parameters
        ----------
        value : int
            The value to compare.

        Returns
        -------
        ValueFilter
            A greater than or equal filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_GREATER_EQUAL, value=value)

    @classmethod
    def less(cls, value: int) -> "ValueFilter":
        """
        Create a less than filter.

        Parameters
        ----------
        value : int
            The value to compare.

        Returns
        -------
        ValueFilter
            A less than filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_LESS, value=value)

    @classmethod
    def less_equal(cls, value: int) -> "ValueFilter":
        """
        Create a less than or equal filter.

        Parameters
        ----------
        value : int
            The value to compare.

        Returns
        -------
        ValueFilter
            A less than or equal filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_LESS_EQUAL, value=value)

    @classmethod
    def not_equal(cls, value: int) -> "ValueFilter":
        """
        Create a not equal filter.

        Parameters
        ----------
        value : int
            The value to compare.

        Returns
        -------
        ValueFilter
            A not equal filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_NOT_EQUAL, value=value)

    @classmethod
    def range(cls, min_value: int, max_value: int) -> "ValueFilter":
        """
        Create a range filter.

        Parameters
        ----------
        min_value : int
            The minimum value.
        max_value : int
            The maximum value.

        Returns
        -------
        ValueFilter
            A range filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_RANGE,
                   min_value=min_value, max_value=max_value)

    @classmethod
    def success(cls) -> "ValueFilter":
        """
        Create a success filter (>= 0).

        Returns
        -------
        ValueFilter
            A success filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_SUCCESS)

    @classmethod
    def error(cls) -> "ValueFilter":
        """
        Create an error filter (< 0).

        Returns
        -------
        ValueFilter
            An error filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_ERROR)

    @classmethod
    def bitmask_set(cls, bitmask: int) -> "ValueFilter":
        """
        Create a bitmask set filter.

        Parameters
        ----------
        bitmask : int
            The bitmask to set.

        Returns
        -------
        ValueFilter
            A bitmask set filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_BITMASK_SET,
                   bitmask=bitmask)

    @classmethod
    def bitmask_clear(cls, bitmask: int) -> "ValueFilter":
        """
        Create a bitmask clear filter.

        Parameters
        ----------
        bitmask : int
            The bitmask to clear.

        Returns
        -------
        ValueFilter
            A bitmask clear filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_BITMASK_CLEAR,
                   bitmask=bitmask)

    @classmethod
    def string_exact(cls, pattern: str) -> "ValueFilter":
        """
        Create an exact string match filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_STR_EXACT,
                   pattern=cls._encode_pattern(pattern))

    @classmethod
    def string_contains(cls, pattern: str) -> "ValueFilter":
        """
        Create a string contains filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_STR_CONTAINS,
                   pattern=cls._encode_pattern(pattern))

    @classmethod
    def string_startswith(cls, pattern: str) -> "ValueFilter":
        """
        Create a string starts-with filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_STR_STARTSWITH,
                   pattern=cls._encode_pattern(pattern))

    @classmethod
    def string_endswith(cls, pattern: str) -> "ValueFilter":
        """
        Create a string ends-with filter.
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_STR_ENDSWITH,
                   pattern=cls._encode_pattern(pattern))

    @classmethod
    def string_not_startswith_supported(cls) -> bool:
        """
        Whether the loaded igloo driver has the STR_NOT_STARTSWITH filter
        (it is read from the driver's ISF, so older drivers lack it).
        """
        return hasattr(vft, "SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH")

    @classmethod
    def string_not_startswith(cls, pattern: str) -> "ValueFilter":
        """
        Create a filter matching a non-NULL string that does not start with
        `pattern`. A string the kernel cannot read also matches. Needs a driver
        with STR_NOT_STARTSWITH; check string_not_startswith_supported().
        """
        return cls(filter_type=vft.SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH,
                   pattern=cls._encode_pattern(pattern))


class SyscallPrototype:
    """
    SyscallPrototype
    ================
    Represents syscall metadata, including argument types and names.

    This is an internal class used by the Syscalls plugin to store syscall information.

    Attributes
    ----------
    name : str
        The syscall name.
    types : list
        List of argument types.
    names : list
        List of argument names.
    args : list
        List of argument type/name pairs.
    unknown_args : bool
        Whether the arguments are unknown.
    nargs : int
        Number of arguments.
    """
    __slots__ = ('name', 'types', 'names', 'args', 'unknown_args', 'nargs')

    def __init__(self, name: str,
                 args: Optional[List[Any]] = None, unknown_args: bool = False) -> None:
        """
        Initialize a SyscallPrototype.

        Parameters
        ----------
        name : str
            The syscall name.
        args : list, optional
            List of argument type/name pairs.
        unknown_args : bool
            Whether the arguments are unknown.
        """
        # Store the name as the primary identifier
        self.name = name
        self.types = []
        self.names = []
        self.args = args
        self.unknown_args = unknown_args
        if args:
            for i, j in args:
                self.types.append(i)
                self.names.append(j)
        self.nargs = len(self.types)

    def __repr__(self) -> str:
        """
        Return a string representation of the SyscallPrototype.

        Returns
        -------
        str
            String representation.
        """
        return f"<SyscallPrototype name='{self.name}' nargs={self.nargs}>"

    def arg_index(self, *names: str, fallback_index: Optional[int] = None) -> Optional[int]:
        """
        Resolve a syscall argument index from the prototype's argument names.

        Parameters
        ----------
        names : str
            Argument names to check, in priority order.
        fallback_index : int, optional
            Positional fallback to use when none of the names are present.

        Returns
        -------
        int or None
            The resolved argument index.
        """
        for name in names:
            if name in self.names:
                return self.names.index(name)
        return fallback_index

    def arg_value(
            self,
            values: tuple,
            *names: str,
            fallback_index: Optional[int] = None,
            default: Any = None) -> Any:
        """
        Resolve a syscall argument value from named prototype metadata.

        Parameters
        ----------
        values : tuple
            Runtime syscall argument values.
        names : str
            Argument names to check, in priority order.
        fallback_index : int, optional
            Positional fallback to use when none of the names are present.
        default : Any
            Value returned when no argument can be resolved.

        Returns
        -------
        Any
            The resolved argument value.
        """
        idx = self.arg_index(*names, fallback_index=fallback_index)
        if idx is None or idx >= len(values):
            return default
        return values[idx]


class Syscalls(Plugin):
    """
    Syscalls Plugin
    ===============
    Provides an interface to monitor and intercept system calls.
    Uses the portal's interrupt mechanism to handle registration and event delivery.
    """

    _last_subscription_id = 0
    _snapshot_enabled = False
    _row_cancelled_count = 0
    _retiring: tuple = ()  # replaced, never mutated in place
    _ring_pre_dispatch_on = False

    def __init__(self) -> None:
        """
        Initialize the Syscalls plugin.

        Registers with portal and sets up syscall metadata.
        """
        self.outdir = self.get_arg("outdir")

        # Map hook pointers to callbacks
        # Maps hook pointers to (on_all, callback_func, is_method, read_only) tuples
        self._hooks: Dict[int, tuple] = {}
        self._hook_info = {}

        # Track function -> hook_ptr and name -> hook_ptr for easier lookup
        # Track mappings for unregistering
        # specific handle -> hook_ptr
        self._handle_to_hook_ptr: Dict[Callable, int] = {}
        self._func_to_hook_ptrs: Dict[Callable, List[int]] = defaultdict(
            list)  # original func -> [hook_ptrs]
        self._name_to_hook_ptrs: Dict[str, List[int]] = defaultdict(
            list)  # name -> [hook_ptrs]

        # Syscall type information - using dictionary for fast name-based
        # lookups
        self._syscall_info_table: Dict[str, SyscallPrototype] = {}

        # OPTIMIZATION: Raw Name Cache (read -> Proto)
        # Prevents re-cleaning strings for global hooks
        self._raw_name_proto_cache: Dict[str, SyscallPrototype] = {}

        # OPTIMIZATION: Hook Ptr Cache (0x1234 -> Proto)
        # Fast path for specific hooks
        self._hook_proto_cache: Dict[int, SyscallPrototype] = {}

        # Register with portal's interrupt handler system
        plugins.portal.register_interrupt_handler(
            "syscalls", self._syscall_interrupt_handler)

        # Register handlers for syscall setup and events
        plugins.hypercall.hypercall(bconsts.IGLOO_HYP_SETUP_SYSCALL)(
            self._setup_syscall_handler)

        # Register syscall enter/return hypercalls
        plugins.hypercall.hypercall(iconsts.IGLOO_HYP_SYSCALL_ENTER)(
            self._syscall_enter_event)
        plugins.hypercall.hypercall(iconsts.IGLOO_HYP_SYSCALL_RETURN)(
            self._syscall_return_event)

        # Add a queue for pending hook registrations
        # Timer observers may register/unregister concurrently with portal
        # replies. Never hold this across a yield, callback or interrupt kick.
        self._hook_lock = threading.RLock()
        self._pending_hooks = []
        # Includes registrations detached from the queue by an interrupt,
        # even while a portal command is outstanding.
        self._registering: Dict[Callable, dict] = {}
        self._syscall_event = plugins.portal.wrap(self._syscall_event)

        # Guest-captured log records (see log_rows_supported()).
        # subscription_id -> consumer. Guest addresses are live portal handles only.
        self._row_loggers: Dict[int, Any] = {}
        # subscription_id -> the exec snapshot consumer of that hook, and the
        # last few snapshots routed (a syscall matching two hooks of one
        # consumer yields two records for one exec)
        self._exec_routes: Dict[int, Callable] = {}
        self._exec_recent: "OrderedDict[tuple, None]" = OrderedDict()
        # syscall_event.syscall_name up to its first NUL -> name_id, once its
        # spec is sent; name_id -> the row logger's info for that name
        self._row_name_id: Dict[bytes, int] = {}
        self._row_info_by_id: Dict[int, Any] = {}
        self._row_spec_tries: Dict[bytes, int] = defaultdict(int)
        self._row_layout: Any = None
        self.row_layout_error: Optional[str] = None
        self._row_spec_rejected: Set[bytes] = set()
        self._next_row_name_id = 1
        # VM snapshots restore guest ring pointers/counters but not the host
        # merge queue, timer, sequence cursor or record consumers. Force all
        # producers (including exec-only observers) onto live callbacks.
        self._snapshot_enabled = getattr(self.panda, "snapshot_enabled", False)
        if self._snapshot_enabled:
            self.logger.info("VM snapshot run: using live syscall and exec callbacks")
        # records the row logger declined, or could not be matched
        self._row_declined_count = 0
        self._row_declined_names: Set[Any] = set()
        # the log ring (log_ring.py): None until a row logger is registered
        self._ring: Any = None
        self._ring_cfg: Dict[str, Any] = {"mode": "host"}
        self._ring_sent = False
        self._ring_pre_dispatch_on = False
        self._loss_event = None
        # hook pointer -> subscription ID of a hook being unregistered: its
        # consumer stays until the guest has stopped capturing for it and the
        # records captured before that are delivered
        self._unregister_subs: Dict[int, int] = {}
        # (seq boundary, subscription ID): consumers retired once delivery
        # has passed every record visible when the guest acknowledged
        self._retiring = ()

    def _setup_syscall_handler(self, cpu: int) -> None:
        """
        Handler for setting up syscall definitions.

        Parameters
        ----------
        cpu : int
            CPU id.

        Returns
        -------
        None
        """
        reg1 = self.panda.arch.get_arg(cpu, 1, convention="syscall")

        # Read the JSON string at reg1
        json_str = plugins.mem.read_str_panda(cpu, reg1)
        syscall_data = json.loads(json_str)

        # Clean the syscall name
        name = syscall_data["name"]
        clean_name = self._clean_syscall_name(name)
        unknown_args = syscall_data.get("args", "") == "unknown"

        if unknown_args:
            args = []
        else:
            args = syscall_data.get("args") or []

        # Create prototype without syscall_nr
        sysinfo = SyscallPrototype(
            name=f'sys_{clean_name}',
            args=args,
            unknown_args=unknown_args
        )

        # Store by cleaned name in the hash table
        if unknown_args and clean_name in self._syscall_info_table:
            self.logger.debug(
                f"Syscall {name} is a compat syscall, skipping it for a better match")
        else:
            self._syscall_info_table[clean_name] = sysinfo
            # Clear caches that rely on names if we update definitions
            self._raw_name_proto_cache.clear()
            self.logger.debug(
                f"Registered syscall {name} (cleaned: {clean_name})")

    def _clean_syscall_name(self, name: str) -> str:
        """
        Clean a syscall name.

        Removes various prefixes and architecture-specific parts.

        Parameters
        ----------
        name : str
            The syscall name.

        Returns
        -------
        str
            Cleaned syscall name.
        """
        if name.startswith("compat_"):
            name = name[7:]
        # First remove sys_ prefix if present
        if name.startswith("sys_"):
            name = name[4:]

        # Then remove any remaining leading underscores
        name = name.lstrip("_")

        return name

    def _syscall_interrupt_handler(self) -> bool:
        """
        Handle interrupts from the portal for syscall hook registration.

        Returns
        -------
        bool
            True if more hooks are pending, False otherwise.
        """
        with self._hook_lock:
            pending_hooks, self._pending_hooks = self._pending_hooks, []
        for config, handle in pending_hooks:
            if config == 'unregister':
                yield PortalCmd(hop.HYPER_OP_UNREGISTER_SYSCALL_HOOK, addr=handle)
                with self._hook_lock:
                    sub = self._unregister_subs.pop(handle, None)
                self._retire_subscription(sub)
                continue
            with self._hook_lock:
                if handle not in self._registering:
                    continue  # cancelled before registration started
            config["handle"] = handle
            try:
                ptr = yield from self._register_syscall_hook(config)
            except BaseException:
                with self._hook_lock:
                    self._registering.pop(handle, None)
                    self._drop_routes(config.get("subscription_id"))
                raise
            with self._hook_lock:
                # Unregister sees either a cancellable pending registration
                # or the complete active mapping, never a gap between them.
                if self._registering.pop(handle, None) is not None:
                    self._publish_hook(ptr, config, handle)
                    continue
            # Finish the guest transaction (including ownership of filter
            # allocations), but never publish a cancelled callback. What it
            # captured meanwhile is delivered first, as for any unregister.
            yield PortalCmd(hop.HYPER_OP_UNREGISTER_SYSCALL_HOOK, addr=ptr)
            self._retire_subscription(config.get("subscription_id"))

    def _drop_routes(self, sub) -> None:
        """Forget a subscription's record consumers (under _hook_lock)."""
        if sub is not None:
            self._row_loggers.pop(sub, None)
            self._exec_routes.pop(sub, None)

    def _retire_subscription(self, sub) -> None:
        """The guest no longer captures for sub. Deliver what it captured
        before (drain the rings), then drop its consumers once delivery has
        passed every record visible now; a record held behind a seq gap still
        reaches its consumer."""
        if sub is None:
            return
        ring = self._ring
        if ring is None or not ring.mode:
            with self._hook_lock:
                self._drop_routes(sub)
            return
        ring.drain("unregister")
        with ring.lock:
            boundary = max((r.seq for r in ring.held), default=0)
            if boundary < ring.next_seq:
                with self._hook_lock:
                    self._drop_routes(sub)
                return
            self._retiring = (*self._retiring, (boundary, sub))

    def _reap_retired(self, ring) -> None:
        """Drop retired consumers whose records have all been delivered
        (ring.lock held by the caller's delivery)."""
        keep = []
        with self._hook_lock:
            for boundary, sub in self._retiring:
                if ring.next_seq > boundary or not ring.held:
                    self._drop_routes(sub)
                else:
                    keep.append((boundary, sub))
            self._retiring = tuple(keep)

    @staticmethod
    def _hook_entry(config, handle):
        return (config["on_all"], handle, config["is_method"], config["read_only"], config["callback"])

    def _publish_hook(self, hook_ptr, config, handle):
        """Install an acknowledged registration under _hook_lock."""
        original_func = config["callback"]
        config["handle"] = handle
        self._hook_info[hook_ptr] = config
        entry = self._hook_entry(config, handle)
        self._hooks[hook_ptr] = entry
        self._handle_to_hook_ptr[handle] = hook_ptr
        self._func_to_hook_ptrs[original_func].append(hook_ptr)
        func_name = getattr(original_func, "__name__", None)
        if func_name:
            self._name_to_hook_ptrs[func_name].append(hook_ptr)

        # Publish last: one lookup claims a record for this exact generation.
        rl = config.get("log_row")
        if rl is not None:
            if isinstance(rl, _Observation):
                rl = _Observation(rl.phase, entry)
            self._row_loggers[config["subscription_id"]] = rl

    def _get_proto(self, cpu: int, sce: Any, on_all: bool) -> SyscallPrototype:
        """
        Get the syscall prototype for a given event.

        Parameters
        ----------
        cpu : int
            CPU id.
        sce : Any
            Syscall event object.
        on_all : bool
            Whether this is a global hook (determines caching strategy).

        Returns
        -------
        SyscallPrototype
            The prototype for the syscall.
        """
        # OPTIMIZATION: Tier 1 Cache - Hook Pointer (Specific Hooks Only)
        # If this is not a global hook, the hook pointer maps 1:1 to a syscall prototype
        if not on_all:
            hook_ptr = sce.hook.address
            if hook_ptr in self._hook_proto_cache:
                return self._hook_proto_cache[hook_ptr]

        # Get syscall name from the event
        name = sce.name

        # OPTIMIZATION: Tier 2 Cache - Raw Name (Global Hooks)
        # Avoids repeated string cleaning and dict lookups for global hooks
        if name in self._raw_name_proto_cache:
            proto = self._raw_name_proto_cache[name]
            # If we found it via name but we are in a specific hook, upgrade to Tier 1
            if not on_all:
                self._hook_proto_cache[sce.hook.address] = proto
            return proto

        # Clean the syscall name
        cleaned_name = self._clean_syscall_name(name)

        # Look up the prototype by cleaned name directly using hash table (O(1)
        # lookup)
        proto = self._syscall_info_table.get(cleaned_name)

        # If not found, try removing architecture prefix
        if not proto:
            # Try removing everything up to and including the first underscore
            if '_' in cleaned_name:
                arch_stripped_name = cleaned_name.split('_', 1)[1]
                proto = self._syscall_info_table.get(arch_stripped_name)

                if proto:
                    self.logger.debug(
                        f"Found syscall after removing architecture prefix: {cleaned_name} → {arch_stripped_name}")

        # If still not found, create a new generic prototype with unknown args
        if not proto:
            generic_args = [("int", f"unknown{i+1}") for i in range(6)]
            proto = SyscallPrototype(name=f'sys_{cleaned_name}', args=generic_args)
            self._syscall_info_table[cleaned_name] = proto
            self.logger.debug(
                f"Syscall {name} not registered {cleaned_name=}, created generic prototype with {len(generic_args)} args")

        # Update caches
        self._raw_name_proto_cache[name] = proto
        if not on_all:
            self._hook_proto_cache[sce.hook.address] = proto

        return proto

    def _resolve_syscall_callback(self, f, is_method, hook_ptr=None, claimed=None):
        """
        Resolve and bind the function or method for a syscall event.

        If a method is resolved, update self._hooks[hook_ptr] to store the bound method.
        Returns the callable (already bound if needed), or None on error.

        Parameters
        ----------
        f : callable
            Function or method.
        is_method : bool
            Whether it's a method.
        hook_ptr : optional
            Hook pointer.
        claimed : tuple, optional
            Exact registration claimed before reading registers.

        Returns
        -------
        callable or None
            The resolved callable.
        """
        if (is_method and hasattr(f, '__qualname__')
                and '.' in f.__qualname__
                and '<locals>' not in f.__qualname__):
            class_name = f.__qualname__.split('.')[0]
            method_name = f.__qualname__.split('.')[-1]
            try:
                instance = getattr(plugins, class_name)
                if instance and hasattr(instance, method_name):
                    bound_method = getattr(instance, method_name)
                    # Reading pt_regs yielded: the address may now belong to
                    # a different generation, even of the same method.
                    if claimed is not None:
                        with self._hook_lock:
                            if self._hooks.get(hook_ptr) is claimed:
                                on_all, _, _, read_only, original_func = claimed
                                self._hooks[hook_ptr] = (
                                    on_all, bound_method, False, read_only, original_func)
                    return bound_method
                else:
                    self.logger.error(
                        f"Could not find method {method_name} on instance")
                    return None
            except AttributeError:
                self.logger.error(
                    f"Could not find instance for class {class_name}")
                return None
        return f

    def _syscall_enter_event(self, cpu: int) -> None:
        """
        Handler for syscall entry events from the hypervisor.

        Parameters
        ----------
        cpu : int
            CPU id.

        Returns
        -------
        None
        """
        self._syscall_event(cpu, is_enter=True)

    def _syscall_return_event(self, cpu: int) -> None:
        """
        Handler for syscall return events from the hypervisor.

        Parameters
        ----------
        cpu : int
            CPU id.

        Returns
        -------
        None
        """
        self._syscall_event(cpu, is_enter=False)

    # ---- guest-built log rows ----

    def log_rows_supported(self) -> bool:
        """
        True if the guest driver can build log rows (``syscall_hook.log_row``,
        ``HYPER_OP_SYSCALL_LOG_SPEC``) for structured consumers. Legacy
        formatted-row hooks and VM snapshots use their live callback.
        Incompatible driver layouts are reported in row_layout_error.
        """
        return not self._snapshot_enabled and self._subscription_ids_supported()

    def _subscription_ids_supported(self) -> bool:
        if self._row_layout is None:
            try:
                self._row_layout = self._compute_row_layout() or False
            except RowLayoutError as e:
                self._row_layout = False
                self.row_layout_error = str(e)
                self.logger.error(f"guest syscall log rows are off: {e}")
            except Exception as e:
                self._row_layout = False
                self.row_layout_error = f"computing the row layout failed: {e!r}"
                self.logger.error(f"guest syscall log rows are off: {self.row_layout_error}")
        # Pointer-only records cannot safely outlive unregister. Older guests
        # must use live callbacks, even when their transport supports batching.
        return bool(self._row_layout and self._row_layout.get("subscription_id"))

    def _compute_row_layout(self):
        """The fast path's layout; None for a driver from before log rows.
        Raises RowLayoutError when the driver has them but not in a layout
        this code reads."""
        ffi = plugins.kffi.ffi
        has_op = getattr(hop, "HYPER_OP_SYSCALL_LOG_SPEC", None) is not None
        spec_t = ffi.get_user_type("syscall_log_spec")
        if not has_op and not spec_t:
            return None
        if not (has_op and spec_t):
            raise RowLayoutError(
                "the driver ISF has " + ("HYPER_OP_SYSCALL_LOG_SPEC but no struct syscall_log_spec"
                                         if has_op else "struct syscall_log_spec but no HYPER_OP_SYSCALL_LOG_SPEC"))
        # Before structured records the guest sent preformatted strings.
        # That known ABI still works through the live callback.
        if (getattr(iconsts, "IGLOO_HYP_LOG_RECORDS", None) is None
                and "name_id" not in spec_t.fields and {"pre", "suf"}.issubset(spec_t.fields)):
            return None
        hook_t = ffi.get_user_type("syscall_hook")
        ev_t = ffi.get_user_type("syscall_event")
        missing = []
        if getattr(iconsts, "IGLOO_HYP_LOG_RECORDS", None) is None:
            missing.append("IGLOO_HYP_LOG_RECORDS")
        if getattr(iconsts, "IGLOO_HYP_RING_DOORBELL", None) is None:
            missing.append("IGLOO_HYP_RING_DOORBELL")
        missing += [f"syscall_hook.{f}" for f in ("log_row", "read_only")
                    if not hook_t or f not in hook_t.fields]
        if not ev_t:
            missing.append("struct syscall_event")
        else:
            missing += [f"syscall_event.{f}" for f in
                        ("log_row", "log_row_len", "log_row_status", "tgid", "time_ns", "comm", "compat")
                        if f not in ev_t.fields]
        missing += [f"syscall_log_spec.{f}" for f in ("name", "nargs", "kinds", "path_arg", "name_id")
                    if f not in spec_t.fields]
        status = ffi.get_enum("syscall_log_row_status")
        kinds = ffi.get_enum("syscall_log_kind")
        if status is None:
            missing.append("enum syscall_log_row_status")
        else:
            missing += [n for n in ("SYSCALL_LOG_ROW_OK", "SYSCALL_LOG_ROW_NOSPEC")
                        if n not in status.constants]
        if kinds is None:
            missing.append("enum syscall_log_kind")
        else:
            missing += [n for n in ("SYSCALL_LOG_FD", "SYSCALL_LOG_DFD", "SYSCALL_LOG_INT", "SYSCALL_LOG_STR",
                                    "SYSCALL_LOG_STRV", "SYSCALL_LOG_PTR", "SYSCALL_LOG_UNSUPPORTED")
                        if n not in kinds.constants]
        if missing:
            raise RowLayoutError("the driver ISF lacks " + ", ".join(missing))
        ev0 = ffi.from_buffer("syscall_event", bytearray(ffi.sizeof("syscall_event")))
        name_len = len(bytes(ev0.syscall_name))
        e = plugins.mem.endian_format
        return {
            "ok": status.constants["SYSCALL_LOG_ROW_OK"],
            "nospec": status.constants["SYSCALL_LOG_ROW_NOSPEC"],
            "kinds": dict(kinds.constants),
            "spec_size": ffi.sizeof("syscall_log_spec"),
            "spec_off": {n: ffi.offsetof("syscall_log_spec", n)
                         for n in ("name", "nargs", "name_id", "kinds", "path_arg")},
            "name_len": name_len,
            "e": e,
            "ring_op": getattr(hop, "HYPER_OP_LOG_RING_CONFIG", None),
            "delivery": "delivery" in hook_t.fields,
            "subscription_id": "subscription_id" in hook_t.fields and "subscription_id" in ev_t.fields,
            "exec_event": "exec_event" in hook_t.fields and "delivery" in hook_t.fields,
        }

    # ---- log records and the log ring ----

    def configure_log_ring(self, **cfg) -> None:
        """
        How read_only log_row hooks' records reach the host (before the first
        such hook fires): ``mode`` ``"host"`` (default: the host reads the
        guest's per-CPU rings), ``"guest"`` (the guest triggers physical
        drains via synchronous doorbells) or ``"off"`` (one hypercall per record);
        ``size`` (bytes per CPU), ``doorbell_pct``, ``timer_ms`` (positive, default 50: the
        host timer in host mode; in guest mode the guest's drain timer, and
        the host's gap expiry tick), ``test_flags``, ``tick_us``,
        ``track_seqs`` (tests: keep every seq). ``delivery`` sets the minimum
        delivery for subsequently registered syscall record hooks, independently
        of the transport: ring (default), ring+flush or sync.
        """
        if cfg.get("delivery") is not None:
            resolve_delivery("syscall", cfg["delivery"])
        if cfg.get("timer_ms") is not None and int(cfg["timer_ms"]) <= 0:
            # The timer is the only time bound on a committed record in an
            # idle guest (and the gap expiry derives from it).
            raise ValueError(f"log ring timer_ms must be positive, got {cfg['timer_ms']}")
        self._ring_cfg.update({k: v for k, v in cfg.items() if v is not None})

    @property
    def log_ring(self):
        if self._snapshot_enabled:
            raise RuntimeError("Buffered log transport is unavailable during VM snapshot runs")
        if self._ring is None:
            from apis.log_ring import LogRing, REC_SYSCALL
            from pengutils.events import LogDrop

            # Resolve the DB now, not during a timer drain or shutdown. Guest
            # counters cover every record type on the CPU, not a single table.
            db = plugins.DB

            def on_loss(reason: str, cpu: int, count: int) -> None:
                db.add_event(LogDrop, {"procname": "[log ring]", "proc_id": 0, "source": "log_ring",
                                       "cpu": cpu, "count": count, "reason": reason})

            self._ring = LogRing(self.panda, self.logger, plugins.mem.endian_format)
            self._ring.on_loss = on_loss
            # Hook (un)registrations queued from the QEMU main loop must not
            # wait for an unrelated portal exit when every hook is ring-only.
            self._ring.on_tick = getattr(plugins.portal, "retry_pending_interrupts", None)
            self._ring.consumers[REC_SYSCALL] = self._on_syscall_records
            if self._ring_cfg.get("track_seqs"):
                self._ring.seqs = []
            plugins.hypercall.hypercall(iconsts.IGLOO_HYP_LOG_RECORDS)(
                self._ring.on_records_hypercall)
            plugins.hypercall.hypercall(iconsts.IGLOO_HYP_RING_DOORBELL)(
                self._on_ring_doorbell)
        return self._ring

    def _on_ring_doorbell(self, cpu: int) -> None:
        reason = self.panda.arch.get_arg(cpu, 2, convention="syscall")
        why = {1: "watermark", 2: "panic", 3: "reboot", 4: "exit", 5: "guest_timer", 6: "flush"}.get(reason, f"r{reason}")
        if why == "reboot":
            # The kernel is going away; with core.allow_reboot QEMU resets in
            # place and the next kernel reuses this memory. Never read or
            # write the old rings again: the next driver configures new ones.
            self._ring.reset_after_reboot()
            self._ring_sent = False
            # The next kernel's driver knows no row specs.
            self._row_name_id.clear()
            self._row_spec_tries.clear()
            return
        self._ring.drain(why)

    def _ring_pre_dispatch(self, cpu, nr) -> None:
        """Deliver all visible predecessors before an ordinary live handler."""
        self._ring.drain_live()

    def _send_ring_config(self) -> Iterator:
        """Enable the ring (once, from the first spec's portal call)."""
        if self._ring_sent:
            return
        self._ring_sent = True
        from apis.log_ring import MODES, CFG_FMT, F_ALLOC_FAILED, F_SIZE_REDUCED
        lay = self._row_layout
        cfg = self._ring_cfg
        mode = MODES[cfg.get("mode", "host")]
        ring = self.log_ring
        if lay["ring_op"] is None:
            mode = 0
        if mode == 0:
            return
        e = lay["e"]
        fmt = struct.Struct(e + CFG_FMT)
        timer_ms = int(cfg.get("timer_ms", 50))
        data = fmt.pack(mode, int(cfg.get("size", 0)), int(cfg.get("doorbell_pct", 0)),
                        timer_ms if mode == MODES["guest"] else int(cfg.get("guest_timer_ms", 0)),
                        int(cfg.get("test_flags", 0)), int(cfg.get("tick_us", 0)),
                        0, 0, 0, 0, 0, 0)
        reply = yield PortalCmd(lay["ring_op"], size=len(data), data=data)
        if not reply or len(reply) < fmt.size:
            self.logger.error("log ring: the guest refused the config; one exit per record")
            return
        (_m, _s, _d, _t, _f, _u, ncpus, stride, ctl_pa, _ctl_va, size, flags) = fmt.unpack_from(reply)
        if _m == 0 and flags & F_ALLOC_FAILED:
            # Visible, not only a log line: every record is now an exit.
            ring.stats["ring_unavailable"] += 1
            ring.loss("ring_unavailable", -1, 0)
            self.logger.error("log ring: the guest could not allocate its rings; one exit per record")
            return
        if _m != mode:
            raise ValueError(f"log ring protocol mismatch: requested mode {mode}, received {_m}")
        ring.configured(mode, ncpus, stride, ctl_pa, size, flags)
        self.logger.info(f"log ring: mode {cfg.get('mode')}, {ncpus} CPUs x {size} bytes at {ctl_pa:#x}")
        if flags & F_SIZE_REDUCED:
            ring.stats["ring_size_reduced"] = size
            self.logger.warning(f"log ring: the guest reduced the ring to {size} bytes per CPU (memory cap)")
        if not self._ring_pre_dispatch_on:
            # Once: a reconfiguration after a reboot reuses it.
            self._ring_pre_dispatch_on = True
            plugins.hypercall.add_pre_dispatch(
                self._ring_pre_dispatch,
                skip=(iconsts.IGLOO_HYP_RING_DOORBELL, iconsts.IGLOO_HYP_LOG_RECORDS,
                      iconsts.IGLOO_HYP_SYSCALL_ENTER, iconsts.IGLOO_HYP_SYSCALL_RETURN))
        ring.start_timer((_t or timer_ms) if mode == MODES["guest"] else timer_ms)
        # Optional prompt streams stay live until the ring is fully mapped.
        observe = getattr(hop, "HYPER_OP_LOG_RING_OBSERVE", None)
        if observe is not None:
            from apis.prompt_events import install_observers
            yield from install_observers(plugins, ring, observe, PortalCmd)

    def log_ring_final_drain(self) -> None:
        if self._ring is not None:
            self._ring.final_drain()

    drain_before_unload = log_ring_final_drain

    def _piggyback_record(self, cpu, sce, config) -> tuple[bool, Optional[int]]:
        """Return (handled, seq to mark after the live verification callback)."""
        from apis.log_ring import RING_MODES, parse_records
        ring = self.log_ring
        fast = config.get("log_row_fast", True)
        if not fast and ring.mode not in RING_MODES:
            return False, None
        ptr = sce.log_row
        try:
            raw = plugins.mem.read_bytes_panda(cpu, getattr(ptr, "address", ptr), sce.log_row_len)
        except ValueError:
            return False, None  # slow callback; normal merge timeout covers the gap
        records = parse_records(raw)
        if len(records) != 1:
            return False, None
        seq = records[0].seq
        host = ring.mode in RING_MODES
        with ring.lock:
            if host:
                ring.before_sync_locked(seq, verifying=not fast)
            if not fast:
                return False, seq
            # note_sync tracks the seq itself; ring.deliver would double count.
            self._on_syscall_records(records)
        if host:
            ring.note_sync(seq)
        return True, None

    def _on_syscall_records(self, recs) -> None:
        from apis.log_ring import decode_syscall
        loggers = self._row_loggers
        infos = self._row_info_by_id
        lost: Dict[str, int] = defaultdict(int)
        try:
            self._syscall_records(recs, loggers, infos, decode_syscall, lost)
        finally:
            ring = getattr(self, "_ring", None)
            if ring is not None:
                for reason, n in lost.items():
                    ring.loss(reason, -1, n)
                if self._retiring:
                    self._reap_retired(ring)

    def _syscall_records(self, recs, loggers, infos, decode_syscall, lost) -> None:
        for r in recs:
            try:
                hook, ret, name_id, flags, args, blobs = decode_syscall(r)
                rl = loggers.get(hook)
                info = infos.get(name_id)
                if isinstance(rl, _Observation) and info is not None:
                    phase = "enter" if flags & 1 else "return"  # IGLOO_REC_F_ENTER
                    nargs = info.nargs if isinstance(info, SyscallPrototype) else len(info[1])
                    if phase != rl.phase or len(args) != nargs:
                        raise ValueError(f"expected {rl.phase}/{nargs} args, got {phase}/{len(args)}")
            except (struct.error, ValueError) as e:
                if getattr(self, "_ring", None) is not None:
                    self._ring.stats["syscall_bad"] += 1
                lost["malformed"] += 1
                self._row_declined(None, f"malformed syscall seq {r.seq}: {e}")
                continue
            if rl is None and 0 < hook <= self._last_subscription_id:
                self._row_cancelled_count += 1
                self._ring.stats["cancelled"] = self._row_cancelled_count
                lost["cancelled"] += 1
                self._row_declined(info, f"cancelled record for retired subscription {hook:#x}")
                continue
            if rl is None or info is None:
                lost["unknown"] += 1
                self._row_declined(info, f"record for unknown hook {hook:#x} / name {name_id}")
                continue
            try:
                if isinstance(rl, _Observation):
                    name = info.name if isinstance(info, SyscallPrototype) else info[0]
                    self._deliver_snapshot(rl.entry, rl.phase, name, args, ret, r.tgid, r.tid, r.time_ns, r.seq)
                    continue
                if isinstance(info, SyscallPrototype):
                    # Observer installed this name first. Build logger metadata
                    # lazily, including when the logger was enabled later.
                    infos[name_id] = info = rl.log_row_info(info)
                if rl.log_record(info, r, ret, flags, args, blobs) is False:
                    self._row_declined(info, "record declined")
            except Exception as e:
                self._row_declined(info, f"log_record failed: {e!r}")

    def _on_exec_records(self, recs) -> None:
        """Route exec snapshots to their hook's consumer by subscription ID,
        keeping order. A retired or unknown ID is counted, not published, and
        one exec seen by two hooks of the same consumer is published once."""
        from apis.log_ring import EXEC_FIXED
        ring = self._ring
        stats = ring.stats
        recent = self._exec_recent
        out, target = [], None
        for r in recs:
            if len(r.body) < EXEC_FIXED.size:
                stats["exec_bad"] += 1
                ring.loss("malformed", -1, 1)
                continue
            sub = EXEC_FIXED.unpack_from(r.body)[0]
            consumer = self._exec_routes.get(sub)
            if consumer is None:
                retired = 0 < sub <= self._last_subscription_id
                stats["exec_cancelled" if retired else "exec_unknown"] += 1
                ring.loss("cancelled" if retired else "unknown", -1, 1)
                continue
            key = (consumer, r.tgid, r.tid, r.time_ns)
            if key in recent:
                stats["exec_dupes"] += 1
                continue
            recent[key] = None
            if len(recent) > 64:
                recent.popitem(last=False)
            if consumer != target and out:  # bound methods: compare, not identity
                target(out)
                out = []
            target = consumer
            out.append(r)
        if out:
            target(out)
        if self._retiring:
            self._reap_retired(ring)

    def _row_declined(self, info: Any, why: str) -> None:
        """Count a record that was not logged; warn once per name."""
        self._row_declined_count += 1
        key = info[0] if isinstance(info, tuple) and info else repr(info)
        if key not in self._row_declined_names:
            self._row_declined_names.add(key)
            self.logger.warning(f"log record for {key}: {why}")

    def _send_row_spec(self, sce: Any, proto: Any, rl: Any) -> Iterator:
        """Send the row logger's spec for this event's syscall name (once)."""
        name = bytes(sce.syscall_name).split(b"\0", 1)[0]
        if name in self._row_name_id or self._row_spec_tries[name] >= 2:
            return
        self._row_spec_tries[name] += 1
        yield from self._send_ring_config()
        lay = self._row_layout
        spec = rl.log_row_spec(proto)
        kinds = lay["kinds"]
        buf = bytearray(lay["spec_size"])
        off = lay["spec_off"]
        e = lay["e"]
        # Refused specs leave holes; never reuse an in-flight name's ID.
        name_id = self._next_row_name_id
        self._next_row_name_id += 1
        buf[off["name"]:off["name"] + len(name)] = name[:lay["name_len"]]
        if spec is None:
            spec = [("SYSCALL_LOG_UNSUPPORTED",)]
        struct.pack_into(e + "I", buf, off["nargs"], len(spec))
        struct.pack_into(e + "I", buf, off["name_id"], name_id)
        for i, (kind, *rest) in enumerate(spec[:6]):
            struct.pack_into(e + "I", buf, off["kinds"] + 4 * i, kinds[kind])
            struct.pack_into(e + "i", buf, off["path_arg"] + 4 * i, rest[0] if rest else -1)
        # the info first: a record can arrive as soon as the spec is in
        self._row_info_by_id[name_id] = rl.log_row_info(proto)
        # The portal sends a WRITE_OK/WRITE_FAIL reply to this op as True/False.
        ok = yield PortalCmd(hop.HYPER_OP_SYSCALL_LOG_SPEC, size=len(buf), data=bytes(buf))
        if ok is not True:
            del self._row_info_by_id[name_id]
            if name not in self._row_spec_rejected:
                self._row_spec_rejected.add(name)
                self.logger.warning(
                    f"the guest refused the log row spec for {name.decode('latin-1')!r}; "
                    "its rows are built on the host")
            return
        self._row_name_id[name] = name_id

    def _syscall_event(self, cpu: int, is_enter: Optional[bool] = None) -> Any:
        """
        Handle a syscall event, dispatching to the registered callback.

        Parameters
        ----------
        cpu : int
            CPU id.
        is_enter : bool, optional
            True if entry event, False if return event.

        Returns
        -------
        Any
            The result of the callback.
        """
        arg = self.panda.arch.get_arg(cpu, 1, convention="syscall")

        # 1. Get Event Object (No bytes serialization yet)
        sce = SyscallEvent(plugins.kffi.read_type_panda(cpu, arg, "syscall_event"))
        # Classify here rather than reading the event twice in pre-dispatch.
        # Piggybacks drain only up to their own sequence in before_sync_locked.
        status = getattr(sce, "log_row_status", None) if self._row_loggers else None
        if self._ring is not None and (status is None or status != self._row_layout["ok"]):
            self._ring.drain_live()
        hook_ptr = sce.hook.address
        with self._hook_lock:
            entry = self._hooks.get(hook_ptr)
            if entry is None:
                return
            config = self._hook_info[hook_ptr]
            # A live fallback can have been captured before RCU retirement.
            if "subscription_id" in config and sce.subscription_id != config["subscription_id"]:
                return
            on_all, f, is_method, read_only = entry[:4]
            proto = self._get_proto(cpu, sce, on_all)

        original = None if read_only else bytes(sce)
        verify_seq = None
        if status is not None:
            rl = config.get("log_row")
            if rl is not None and status == self._row_layout["nospec"]:
                yield from self._send_row_spec(sce, proto, rl)
            elif rl is not None and status == self._row_layout["ok"]:
                handled, verify_seq = self._piggyback_record(cpu, sce, config)
                if handled:
                    return
                if verify_seq is None:  # unreadable piggyback, live fallback
                    self._ring.drain_live()

        # Verification writes the row in the live callback, which can yield.
        # Do not release a waiting suffix before that callback has finished.
        try:
            observer = config.get("observer") if read_only else None
            if observer is not None:
                # NOSPEC, unsupported/oversize row, or an older driver. Never
                # expose the live event or read registers for an observation.
                values = tuple(sce.args[i] for i in range(min(proto.nargs, 6)))
                self._deliver_snapshot(entry, observer.phase, proto.name, values, sce.retval,
                                       getattr(sce, "tgid", sce.pid), sce.pid, getattr(sce, "time_ns", 0), None)
                return

            pt_regs_raw = yield from plugins.kffi.read_type(sce.regs.address, "pt_regs")
            pt_regs = get_pt_regs_wrapper(self.panda, pt_regs_raw)

            if on_all or proto is None or sce.argc == 0:
                args = (pt_regs, proto, sce)
            else:
                sysargs = [sce.args[i] for i in range(sce.argc)]
                args = (pt_regs, proto, sce, *sysargs)

            # Fast path: already bound or standard function
            if not is_method:
                result = f(*args)
            else:
                # Slow path: resolve, bind, cache
                fn_to_call = self._resolve_syscall_callback(f, is_method, hook_ptr, entry)
                if fn_to_call:
                    result = fn_to_call(*args)
                else:
                    return

            if isinstance(result, Iterator):
                result = yield from result

            # 5. Write Back (Skipped if read_only)
            if not read_only:
                new = bytes(sce)
                if original != new:
                    if getattr(self.panda, "direct_syscall_event_writeback", False):
                        try:
                            plugins.mem.write_bytes_panda(
                                cpu, arg & plugins.mem.addr_mask, new)
                        except ValueError:
                            # Direct write failed (e.g. page not resident); fall
                            # back to the guest-mediated portal write so the
                            # syscall modification is not silently dropped.
                            yield from plugins.mem.write_bytes(arg, new)
                    else:
                        yield from plugins.mem.write_bytes(arg, new)

            return result
        finally:
            if verify_seq is not None:
                self.log_ring.note_sync(verify_seq)

    def _register_syscall_hook(
            self, hook_config: Dict[str, Any]) -> Iterator[int]:
        """
        Register a syscall hook with the kernel using the portal.

        Parameters
        ----------
        hook_config : dict
            Hook configuration dictionary.

        Returns
        -------
        Iterator[int]
            Yields the hook pointer.
        """
        # Clone the hook config for internal storage and ensure it has enabled
        # flag
        def _parse_filter(f):
            """Helper to translate a ValueFilter object or primitive into a dwarffi init dict."""
            if f is None:
                return {
                    "enabled": False,
                    "type": vft.SYSCALLS_HC_FILTER_EXACT,
                    "value": 0,
                    "min_value": 0,
                    "max_value": 0,
                    "bitmask": 0
                }
            if getattr(f, "__class__", None) and f.__class__.__name__ == 'ValueFilter':
                res = {
                    "enabled": True,
                    "type": f.filter_type,
                    "value": f.value,
                    "min_value": f.min_value,
                    "max_value": f.max_value,
                    "bitmask": f.bitmask
                }
                if getattr(f, 'pattern', None):
                    plen = len(f.pattern)
                    # Exclude the null terminator from the pattern length consistently
                    if f.pattern.endswith(b'\x00'):
                        plen -= 1
                    res["pattern_len"] = plen
                    res["pattern"] = yield from plugins.mem.copy_buf_guest(f.pattern)
                return res
            elif isinstance(f, (int, float)):
                return {
                    "enabled": True,
                    "type": vft.SYSCALLS_HC_FILTER_EXACT,
                    "value": int(f),
                    "min_value": 0,
                    "max_value": 0,
                    "bitmask": 0
                }
            elif isinstance(f, str):
                # Simple exact match for strings
                encoded = f.encode('utf-8')
                plen = len(encoded)
                encoded += b'\x00'
                return {
                    "enabled": True,
                    "type": vft.SYSCALLS_HC_FILTER_STR_STARTSWITH,
                    "value": 0,
                    "min_value": 0,
                    "max_value": 0,
                    "bitmask": 0,
                    "pattern_len": plen,
                    "pattern": (yield from plugins.mem.copy_buf_guest(encoded))
                }
            return {"enabled": False}

        raw_arg_filters = hook_config.get("arg_filters", []) or []
        arg_filters_init = []
        for i in range(6):  # IGLOO_SYSCALL_MAXARGS
            f_val = raw_arg_filters[i] if i < len(raw_arg_filters) else None
            arg_filters_init.append((yield from _parse_filter(f_val)))

        procname = hook_config.get("procname", None)
        pid_filter = hook_config.get("pid_filter", None)
        # Analysis scoping: hooks default to firmware-only scope, so once
        # scoping is enabled they skip Penguin's own infrastructure (boot
        # machinery and the vpnguin/console/guesthopper helpers). This applies
        # to interventions too -- a hook a user adds in a default context is
        # meant to analyze/affect the firmware, not Penguin's plumbing. The
        # handful of hooks that must run for infra (the portal transport in
        # particular) opt out with scope_filter=False.
        scope_filter = hook_config.get("scope_filter")
        if scope_filter is None:
            scope_filter = True
        init_data = {
            "enabled": hook_config.get("enabled", True),
            "on_enter": hook_config.get("on_enter", False),
            "on_return": hook_config.get("on_return", False),
            "on_all": hook_config.get("on_all", False),

            "name": hook_config.get("name", ""),

            "comm_filter_enabled": procname is not None,
            "comm_filter": procname or "",

            "scope_filter_enabled": bool(scope_filter),

            "pid_filter_enabled": pid_filter is not None,
            "filter_pid": pid_filter if pid_filter is not None else 0,

            # Nested structs and arrays are passed as lists of dicts
            "arg_filters": arg_filters_init,
            "retval_filter": (yield from _parse_filter(hook_config.get("retval_filter", None)))
        }
        if hook_config.get("exec_event"):
            # Resolve after plugin loading, independently of syscall logging.
            # Leave the original mutating callback installed for fallback.
            source = plugins.Execs
            capable = self.log_rows_supported() and self._row_layout.get("exec_event")
            mode = source.lock_delivery(bool(capable))
            if mode != "sync":
                from apis.log_ring import REC_EXEC
                self.log_ring.consumers[REC_EXEC] = self._on_exec_records
                hook_config["exec_consumer"] = source.on_records
                yield from self._send_ring_config()
                # Every subscriber is a snapshot observer: the guest captures
                # only for an observe-only (read_only) hook.
                init_data.update(exec_event=True, delivery=_DELIVERY[mode], read_only=True)
        # A live or exec fallback can be delayed past RCU retirement too.
        if self._subscription_ids_supported():
            with self._hook_lock:
                if self._last_subscription_id >= (1 << 64) - 1:
                    raise OverflowError("syscall subscription IDs exhausted")
                self._last_subscription_id += 1
                init_data["subscription_id"] = hook_config["subscription_id"] = self._last_subscription_id
                if hook_config.get("exec_consumer") is not None:
                    # Before the guest can capture: an exec snapshot cannot
                    # be taken again later.
                    self._exec_routes[self._last_subscription_id] = hook_config["exec_consumer"]
                rl = hook_config.get("log_row")
                if rl is not None:
                    # Likewise for records: the guest hook is live on every
                    # CPU before its reply, and a drain on another vCPU or the
                    # timer can deliver one first. _publish_hook installs the
                    # same consumer again.
                    if isinstance(rl, _Observation):
                        rl = _Observation(rl.phase, self._hook_entry(hook_config, hook_config.get("handle")))
                    self._row_loggers[self._last_subscription_id] = rl
        if hook_config.get("log_row") is not None:
            init_data["log_row"] = True
            fast = bool(hook_config.get("read_only")) and hook_config.get("log_row_fast", True)
            mode = resolve_delivery("syscall", self._ring_cfg.get("delivery"),
                                    hook_config.get("delivery"), intervention=not fast)
            if self._row_layout.get("delivery"):
                init_data["delivery"] = _DELIVERY[mode]
            elif mode != "ring":
                # v1 has no per-hook policy. Ask for a synchronous piggyback
                # instead, without disabling batching for unrelated hooks.
                fast = False
            init_data["read_only"] = fast

        # 4. Allocate and initialize in one call!
        sch = plugins.kffi.new("struct syscall_hook", init_data)

        # 3. ZERO-COPY UPGRADE
        as_bytes = bytes(sch)
        # Send to kernel via portal
        result = yield PortalCmd(hop.HYPER_OP_REGISTER_SYSCALL_HOOK, size=len(as_bytes), data=as_bytes)
        return result

    def _deliver_snapshot(self, entry, phase, name, args, ret, tgid, tid, time_ns, seq):
        _, callback, is_method, _, _ = entry
        if is_method:
            callback = self._resolve_syscall_callback(callback, True)
            if callback is None:
                return
        sign = 1 << (self.panda.bits - 1)
        mask = 2 * sign - 1
        retval = ((int(ret) & mask) ^ sign) - sign if phase == "return" else None
        callback(SyscallSnapshot(name, phase, tuple(int(v) & mask for v in args), retval,
                                 int(tgid), int(tid), int(time_ns), seq))

    def observe(
        self, name: str, *, timely: bool = True, phase: str = "enter",
        comm_filter: Optional[str] = None, arg_filters: Optional[List[Any]] = None,
        pid_filter: Optional[int] = None, retval_filter: Optional[Union[ValueFilter, str, int]] = None,
        enabled: bool = True, scope_filter: Optional[bool] = None,
    ) -> Callable:
        """Call a plain (non-generator) callback with one immutable SyscallSnapshot.

        Use a syscall name or ``*``. Timely requests immediate notification,
        not a synchronous intervention; False allows batching. Live fallbacks
        have no sequence number and may precede earlier batched records.
        """
        if phase not in ("enter", "return"):
            raise ValueError("phase must be 'enter' or 'return'")
        if not isinstance(name, str) or not name or name.startswith("on_"):
            raise ValueError("expected a syscall name or '*'")
        return self.syscall(
            f"on_all_sys_{phase}" if name == "*" else name,
            on_enter=phase == "enter", on_return=phase == "return", read_only=True,
            log_row=_Observation(phase), delivery=observation_delivery(timely),
            comm_filter=comm_filter, arg_filters=arg_filters, pid_filter=pid_filter,
            retval_filter=retval_filter, enabled=enabled, scope_filter=scope_filter,
        )

    def syscall(
        self,
        name_or_pattern: Optional[str] = None,
        on_enter: Optional[bool] = None,
        on_return: Optional[bool] = None,
        comm_filter: Optional[str] = None,
        arg_filters: Optional[List[Any]] = None,
        pid_filter: Optional[int] = None,
        retval_filter: Optional[Union[ValueFilter, str, int]] = None,
        enabled: bool = True,
        read_only: bool = False,
        scope_filter: Optional[bool] = None,
        log_row: Any = None,
        log_row_fast: bool = True,
        delivery: Optional[str] = None,
        _exec_event: bool = False,
    ) -> Callable:
        """
        Decorator for registering syscall callbacks.

        Parameters
        ----------
        name_or_pattern : str, optional
            Syscall name or pattern.
        on_enter : bool, optional
            Register for entry events.
        on_return : bool, optional
            Register for return events.
        comm_filter : str, optional
            Process name filter.
        arg_filters : list, optional
            Argument filters.
        pid_filter : int, optional
            PID filter.
        retval_filter : any, optional
            Return value filter.
        enabled : bool
            Whether the hook is enabled.
        read_only : bool
            Whether the hook modifies arguments (set to True to optimize).
        scope_filter : bool, optional
            Whether to restrict this hook to the firmware-under-analysis process
            subtree when analysis scoping is enabled. Defaults to True (firmware
            only). Set False for hooks that must also fire for Penguin's own
            infrastructure (e.g. the portal transport).
        log_row : object, optional
            Optional read-only logging optimization. Legacy loggers supplying
            ``log_row_spec(proto)`` tuples of ``(kind, prefix, suffix[, path_arg])``
            and ``log_row(info, args, retval, row, ident)`` require guest-rendered
            bytes. Structured drivers don't produce those rows, so these hooks
            always run ``func`` live, just as on an unsupported driver.

            Internal structured consumers explicitly set ``structured_rows = True``.
            Their specs contain ``(kind,)`` or ``(kind, path_arg)`` and they
            implement ``log_row_info(proto)`` and ``log_record(info, record,
            retval, flags, args, blobs)``. Deferred records cannot fall back to
            a live callback after dispatch.
        log_row_fast : bool
            False sends every event to ``func`` even when it carries a row
            (``sce.log_row``); for checking rows against ``func``'s output.
        delivery : str, optional
            Minimum for read-only log records: ``ring`` (default), ``ring+flush``
            (notify on commit; still subject to ring drops and merge ordering),
            or ``sync`` (deliver directly before the guest continues). The
            strongest matching record hook wins on policy-capable drivers.
            Regular callbacks and verification always stay synchronous.

        Returns
        -------
        Callable
            Decorator function.
        """
        resolve_delivery("syscall", delivery)

        def decorator(func):
            # Parse pattern if provided in the hsyscall format
            syscall_name = ""
            on_all = False
            on_unknown = False
            hook_on_enter = on_enter
            hook_on_return = on_return

            if name_or_pattern and isinstance(name_or_pattern, str):
                # Check if using the hsyscall-style pattern
                if name_or_pattern.startswith("on_"):
                    parts = name_or_pattern.split('_')

                    # Handle different pattern formats
                    if len(parts) >= 3:
                        # Format: on_sys_NAME_enter/return or
                        # on_all/unknown_sys_enter/return
                        if parts[1] == "all" and len(
                                parts) >= 4 and parts[2] == "sys":
                            on_all = True
                            syscall_name = ""
                            hook_on_enter = parts[3] == "enter"
                            hook_on_return = parts[3] == "return"
                        elif parts[1] == "unknown" and len(parts) >= 4 and parts[2] == "sys":
                            on_unknown = True
                            syscall_name = ""
                            hook_on_enter = parts[3] == "enter"
                            hook_on_return = parts[3] == "return"
                        elif parts[1] == "sys" and len(parts) >= 4:
                            # Format: on_sys_NAME_enter/return
                            # Handle case where syscall name itself contains underscores
                            # Last part is enter/return, everything between
                            # "sys" and that is the syscall name
                            last_part = parts[-1]
                            if last_part in ["enter", "return"]:
                                hook_on_enter = last_part == "enter"
                                hook_on_return = last_part == "return"
                                # Combine all middle parts for the syscall name
                                syscall_name = "_".join(parts[2:-1])
                            else:
                                # If it doesn't end with enter/return, treat
                                # the whole thing as name_enter
                                syscall_name = "_".join(parts[2:])
                                hook_on_enter = True
                                hook_on_return = False
                    else:
                        # Fallback to treating the input as a syscall name
                        syscall_name = name_or_pattern
                else:
                    # If it doesn't start with on_, treat it as a syscall name
                    syscall_name = name_or_pattern
            else:
                # Use the provided values for name, on_enter, on_return
                syscall_name = name_or_pattern if name_or_pattern else ""
                if syscall_name == "all":
                    on_all = True
                    syscall_name = ""
                elif syscall_name == "unknown":
                    on_unknown = True
                    syscall_name = ""

            # Ensure at least one of hook_on_enter or hook_on_return is True
            if not (hook_on_enter or hook_on_return):
                hook_on_enter = True  # Default to entry if neither is specified

            # Detect if this is a method by checking if it has __self__ (bound method)
            # or if it's being called on a class (unbound method during class
            # definition). A nested closure (e.g. a handler defined inside another
            # method) also has a dotted __qualname__, but it carries '<locals>' and
            # is NOT resolvable via getattr(plugins, ClassName) -- exclude it so it
            # is used directly rather than dropped at resolution time.
            is_method = hasattr(func, '__self__') or (
                hasattr(func, '__qualname__')
                and '.' in func.__qualname__
                and '<locals>' not in func.__qualname__)

            # Create hook configuration
            hook_config = {
                "name": syscall_name,
                "on_enter": hook_on_enter,
                "on_return": hook_on_return,
                "on_all": on_all,
                "on_unknown": on_unknown,
                "procname": comm_filter,  # Use comm_filter instead of procname
                "arg_filters": arg_filters,  # Now supports complex filtering
                "enabled": enabled,
                "callback": func,
                "exec_event": _exec_event,
                "decorator": decorator,
                "pid_filter": pid_filter,
                "retval_filter": retval_filter,  # Now supports complex filtering
                "is_method": is_method,  # Store method detection result
                "read_only": read_only,  # Store read_only flag
                # None => default to firmware-only scope (see register_syscall_hook);
                # set False on hooks that must also run for Penguin infrastructure.
                "scope_filter": scope_filter,
            }
            if isinstance(log_row, _Observation):
                validate_observer(func, "syscall")
                hook_config["observer"] = log_row
                if getattr(func, "__self__", None) is not None:
                    hook_config["is_method"] = False  # already bound
            # A legacy formatted row is not a structured record: its string
            # prefixes would be mistaken for path indices in _send_row_spec.
            if read_only and getattr(log_row, "structured_rows", False) is True and self.log_rows_supported():
                hook_config["log_row"] = log_row
                hook_config["log_row_fast"] = log_row_fast
                hook_config["delivery"] = delivery
                hook_config["read_only"] = True
                self.log_ring  # register the record hypercalls now

            # Create a unique wrapper handle for this registration
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                return func(*args, **kwargs)

            # Attach original function to wrapper for lookup
            wrapper._original_func = func

            # Add to pending hooks and queue interrupt
            with self._hook_lock:
                self._registering[wrapper] = hook_config
                self._pending_hooks.append((hook_config, wrapper))
            plugins.portal.queue_interrupt("syscalls")
            return wrapper

        return decorator

    def _cleanup_hook_maps(self, hook_ptr: int):
        """Clean up local maps for a specific hook pointer"""
        if hook_ptr not in self._hooks:
            return

        # Unpack tuple (on_all, handle, is_method, read_only, original_func)
        entry = self._hooks[hook_ptr]
        original_func = entry[4]

        # Unregister can run inside a delivery callback, so do not drain
        # here. The record consumers stay until the guest has unregistered
        # and the records it captured before that are delivered
        # (_retire_subscription, after the guest's reply).
        config = self._hook_info.pop(hook_ptr)
        if "subscription_id" in config:
            self._unregister_subs[hook_ptr] = config["subscription_id"]
        self._hook_proto_cache.pop(hook_ptr, None)

        # 1. Remove from handle map
        # Resolution may have replaced the wrapper in _hooks with a bound method.
        self._handle_to_hook_ptr.pop(config["handle"], None)

        # 2. Remove from func map list
        if original_func in self._func_to_hook_ptrs:
            if hook_ptr in self._func_to_hook_ptrs[original_func]:
                self._func_to_hook_ptrs[original_func].remove(hook_ptr)
            if not self._func_to_hook_ptrs[original_func]:
                del self._func_to_hook_ptrs[original_func]

        # 3. Remove from name map list
        func_name = getattr(original_func, "__name__", None)
        if func_name and func_name in self._name_to_hook_ptrs:
            if hook_ptr in self._name_to_hook_ptrs[func_name]:
                self._name_to_hook_ptrs[func_name].remove(hook_ptr)
            if not self._name_to_hook_ptrs[func_name]:
                del self._name_to_hook_ptrs[func_name]

        # 4. Remove from main hooks map
        del self._hooks[hook_ptr]

        # Queue the kernel unregistration
        self._pending_hooks.append(('unregister', hook_ptr))

    def unregister(self, target: Any) -> None:
        """
        Unregister syscall hook(s). Live callbacks stop at once. Records the
        guest captured for the hook before it unregistered are still
        delivered (the rings are drained after the guest's reply); records
        with a retired ID after that are counted as cancelled.

        Can accept:
        1. A specific handle returned by syscall() (unregisters only that hook).
        2. The original function (unregisters ALL hooks for that function).
        3. A string name (unregisters ALL hooks with that name).

        Parameters
        ----------
        target : callable or str
            The handle, function, or name to unregister.
        """
        with self._hook_lock:
            queued = self._unregister_locked(target)
        if queued:
            plugins.portal.queue_interrupt("syscalls")

    def _unregister_locked(self, target):
        targets_found = []
        if callable(target) and target in self._registering:
            del self._registering[target]
            return

        cancelled = False
        if not (callable(target) and target in self._handle_to_hook_ptr):
            for handle, config in list(self._registering.items()):
                func = config["callback"]
                if ((isinstance(target, str) and target == getattr(func, "__name__", None))
                        or (callable(target) and (target == func or getattr(target, "__func__", None) is func))):
                    del self._registering[handle]
                    cancelled = True

        # Case 1: Specific Handle (Result of decorator)
        if callable(target) and target in self._handle_to_hook_ptr:
            targets_found.append(self._handle_to_hook_ptr[target])

        # Case 2: Original Function (e.g., self.callback)
        # Check direct match
        elif callable(target) and target in self._func_to_hook_ptrs:
            targets_found.extend(self._func_to_hook_ptrs[target])
        # Check __func__ (unbound method vs bound method match)
        elif callable(target) and hasattr(target, '__func__') and target.__func__ in self._func_to_hook_ptrs:
            targets_found.extend(self._func_to_hook_ptrs[target.__func__])

        # Case 3: Name
        elif isinstance(target, str) and target in self._name_to_hook_ptrs:
            targets_found.extend(self._name_to_hook_ptrs[target])

        if not targets_found and not cancelled:
            self.logger.warning(
                f"Could not find hook to unregister for {target}")
            return

        # Unregister all found matches
        for ptr in targets_found:
            self._cleanup_hook_maps(ptr)
        return bool(targets_found)
