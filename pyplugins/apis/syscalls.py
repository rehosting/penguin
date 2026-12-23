"""
.. include:: /docs/syscalls.md
   :parser: myst_parser.sphinx_
"""

from penguin import plugins, Plugin
import json
from typing import Dict, List, Any, Callable, Optional, Iterator, Set, Union
from hyper.consts import value_filter_type as vft
from hyper.consts import igloo_hypercall_constants as iconsts
from hyper.consts import igloo_base_hypercalls as bconsts
from hyper.portal import PortalCmd
from wrappers.ptregs_wrap import get_pt_regs_wrapper
import difflib
import functools
import re
import struct
from collections import defaultdict
from hyper.consts import HYPER_OP as hop

# allows us to not include SyscallPrototype which is internal
__all__ = [
    "ValueFilter",
    "Syscalls"
]


# A row logger's log_row() returns this to take the row and still have the
# hook function run for the same event (to check the row against it).
LOG_ROW_ALSO_HOOK = "also_hook"


class RowLayoutError(Exception):
    """The driver has guest log rows, but their layout is not what this
    code reads (a driver/penguin mismatch)."""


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
        self._pending_hooks = []
        self._syscall_event = plugins.portal.wrap(self._syscall_event)

        # Guest-built log rows (see log_rows_supported()).
        # hook_ptr -> row logger, for every hook registered with log_row
        self._row_loggers: Dict[int, Any] = {}
        # hook_ptr -> row logger, for those whose rows take the fast path
        self._row_fast: Dict[int, Any] = {}
        # syscall_event.syscall_name up to its first NUL -> row logger's info,
        # once its spec is sent
        self._row_info: Dict[bytes, Any] = {}
        self._row_spec_tries: Dict[bytes, int] = defaultdict(int)
        self._row_layout: Any = None
        # Why rows are off although the driver has them (see
        # log_rows_supported()); None when they are on or the driver predates
        # them.
        self.row_layout_error: Optional[str] = None
        # names whose spec the guest refused (WRITE_FAIL)
        self._row_spec_rejected: Set[bytes] = set()
        # (cpu, address, bytes) of the event _row_event read and passed on
        self._ev_raw: Optional[tuple] = None
        # guest rows the row logger declined (sent to the hook function)
        self._row_declined_count = 0
        self._row_declined_names: Set[Any] = set()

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
        # Always ensure we yield at least once so the function returns a proper
        # generator
        if not self._pending_hooks:
            self.logger.debug("No pending syscall hooks to register")
            # Yield a no-op operation to ensure this is always an iterator
            return False

        pending_hooks = self._pending_hooks[:]
        self._pending_hooks = []
        while pending_hooks:
            # Take one item from the queue
            item = pending_hooks.pop(0)
            # Check if this is an unregister request
            if isinstance(item, tuple) and item[0] == 'unregister':
                _, hook_ptr = item
                yield PortalCmd(hop.HYPER_OP_UNREGISTER_SYSCALL_HOOK, addr=hook_ptr)
            else:
                hook_config, handle = item
                # handle is the wrapper created in the decorator
                original_func = getattr(handle, '_original_func', handle)

                # Register the syscall hook
                hook_ptr = yield from self._register_syscall_hook(hook_config)
                on_all = hook_config.get("on_all", False)
                is_method = hook_config.get("is_method", False)
                read_only = hook_config.get("read_only", False)

                # Store 5-tuple (on_all, handle, is_method, read_only, original_func)
                self._hooks[hook_ptr] = (
                    on_all, handle, is_method, read_only, original_func)
                rl = hook_config.get("log_row")
                if rl is not None:
                    self._row_loggers[hook_ptr] = rl
                    if hook_config.get("log_row_fast", True):
                        self._row_fast[hook_ptr] = rl

                # 1. Map specific handle (fun1, fun2) to hook_ptr
                self._handle_to_hook_ptr[handle] = hook_ptr

                # 2. Map original function to list of hook_ptrs
                self._func_to_hook_ptrs[original_func].append(hook_ptr)

                # 3. Map name to list of hook_ptrs
                func_name = getattr(original_func, "__name__", None)
                if func_name:
                    self._name_to_hook_ptrs[func_name].append(hook_ptr)

    def check_name(self, name: str) -> None:
        """
        Raise ValueError if the guest's kernel has no system call ``name``: a
        hook on it would never fire.

        The kernel lists its system calls when it boots. Before that, any name
        passes, as do the ``on_...`` forms and "all" and "unknown".

        Parameters
        ----------
        name : str
            A system call name, with or without ``sys_``.
        """
        known = self._syscall_info_table
        # The prefixes that the driver skips
        clean = re.sub(r"^_*((compat|arm64|riscv)_)?sys_", "", name).lstrip("_")
        if not known or clean in known or name in ("", "all", "unknown") or name.startswith("on_"):
            return
        similar = [n for n in known if n.endswith("_" + clean) or n.startswith((clean, "new" + clean))]
        similar += [n for n in difflib.get_close_matches(clean, known) if n not in similar]
        hint = f" Similar: {', '.join('sys_' + n for n in similar[:5])}." if similar else ""
        raise ValueError(f"This guest's kernel has no system call '{name}'.{hint}")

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

    def _resolve_syscall_callback(self, f, is_method, hook_ptr=None):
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
                    # Update cache for fast-path next time
                    if hook_ptr is not None and hook_ptr in self._hooks:
                        on_all, _, _, read_only, original_func = self._hooks[hook_ptr]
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
        if self._row_fast and self._row_event(cpu):
            return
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
        if self._row_fast and self._row_event(cpu):
            return
        self._syscall_event(cpu, is_enter=False)

    # ---- guest-built log rows ----

    def log_rows_supported(self) -> bool:
        """
        True if the guest driver can build log rows (``syscall_hook.log_row``,
        ``HYPER_OP_SYSCALL_LOG_SPEC``). Hooks registered with ``log_row=``
        then get the rows; with an older driver they run as before.

        A driver from before log rows (neither the op nor the
        ``syscall_log_spec`` type in its ISF) is not an error. One that has
        them in a layout this code does not read is: rows are off, the
        reason is logged as an error and kept in ``row_layout_error``.
        """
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
        return bool(self._row_layout)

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
        hook_t = ffi.get_user_type("syscall_hook")
        ev_t = ffi.get_user_type("syscall_event")
        missing = []
        if not hook_t or "log_row" not in hook_t.fields:
            missing.append("syscall_hook.log_row")
        if not ev_t:
            missing.append("struct syscall_event")
        else:
            missing += [f"syscall_event.{f}" for f in
                        ("log_row", "log_row_len", "log_row_status", "tgid", "time_ns", "comm", "compat")
                        if f not in ev_t.fields]
        missing += [f"syscall_log_spec.{f}" for f in ("name", "nargs", "kinds", "path_arg", "pre", "suf")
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
        comm_len = len(bytes(ev0.comm))
        e = plugins.mem.endian_format
        ptr = "Q" if plugins.mem.ptr_size == 8 else "I"
        lng = "q" if plugins.mem.ptr_size == 8 else "i"
        # syscall_event fields the fast path reads, in one unpack
        fields = [("args", "6Q"), ("hook", ptr), ("retval", lng),
                  ("syscall_name", f"{name_len}s"), ("log_row", ptr),
                  ("log_row_len", "I"), ("log_row_status", "I"),
                  ("pid", "Q"), ("tgid", "I"), ("time_ns", "Q"), ("comm", f"{comm_len}s")]
        placed = sorted((ffi.offsetof("syscall_event", n), n, f) for n, f in fields)
        fmt, at, order = e, 0, []
        for off, n, f in placed:
            if off < at:
                raise RowLayoutError(f"syscall_event.{n} at {off} overlaps the field before it")
            fmt += (f"{off - at}x" if off > at else "") + f
            at = off + struct.calcsize(e + f)
            order.append(n)
        idx = {}
        i = 0
        for n in order:
            idx[n] = i
            i += 6 if n == "args" else 1
        return {
            "ev": struct.Struct(fmt), "idx": idx, "size": ffi.sizeof("syscall_event"),
            "ok": status.constants["SYSCALL_LOG_ROW_OK"],
            "nospec": status.constants["SYSCALL_LOG_ROW_NOSPEC"],
            "kinds": dict(kinds.constants),
            "spec_size": ffi.sizeof("syscall_log_spec"),
            "spec_off": {n: ffi.offsetof("syscall_log_spec", n)
                         for n in ("name", "nargs", "kinds", "path_arg", "pre", "suf")},
            "name_len": name_len,
            # char pre[6][N], char suf[6][M], suf last: no padding in either
            "pre_max": (ffi.offsetof("syscall_log_spec", "suf")
                        - ffi.offsetof("syscall_log_spec", "pre")) // 6,
            "suf_max": (ffi.sizeof("syscall_log_spec")
                        - ffi.offsetof("syscall_log_spec", "suf")) // 6,
            "e": e,
            "conv": self.panda.arch.call_conventions["syscall"],
        }

    def _row_event(self, cpu: int) -> bool:
        """
        Fast path for an event whose hook has a guest-built row: decode the
        event and the row straight from guest kernel memory and hand them to
        the row logger, without the portal generator, pt_regs or the
        prototype lookup. Returns False (nothing done) for anything else,
        which then takes the normal path.
        """
        self._ev_raw = None
        lay = self._row_layout
        conv = lay["conv"]
        get_reg = self.panda.arch.get_reg
        # A nonzero op is the guest's reply on a call already in flight.
        if get_reg(cpu, conv[4]) != 0:
            return False
        arg = self.panda.arch.get_arg(cpu, 1, convention="syscall")
        mem = plugins.mem
        try:
            raw = mem.read_bytes_panda(cpu, arg, lay["size"])
        except ValueError:
            return False
        v = lay["ev"].unpack_from(raw)
        idx = lay["idx"]
        # An event passed on to the normal path takes this read with it
        # (_syscall_event), rather than being read again.
        self._ev_raw = (cpu, arg, raw)
        rl = self._row_fast.get(v[idx["hook"]])
        if rl is None or v[idx["log_row_status"]] != lay["ok"]:
            return False
        info = self._row_info.get(v[idx["syscall_name"]].split(b"\0", 1)[0])
        if info is None:
            return False
        try:
            row = mem.read_bytes_panda(cpu, v[idx["log_row"]], v[idx["log_row_len"]])
        except ValueError:
            return False
        a = idx["args"]
        # A row the logger can't use (it returns False, or raises) goes to the
        # hook function like any event without a row, rather than being lost.
        # LOG_ROW_ALSO_HOOK: the logger took the row and wants the hook
        # function to run as well (verification); the event read goes with it.
        ident = (v[idx["tgid"]], v[idx["pid"]], v[idx["time_ns"]], v[idx["comm"]])
        try:
            used = rl.log_row(info, v[a:a + 6], v[idx["retval"]], row, ident)
        except Exception as e:
            used = False
            self._row_declined(info, f"log_row failed: {e!r}")
        else:
            if used is False:
                self._row_declined(info, "row declined")
        if used is False or used == LOG_ROW_ALSO_HOOK:
            return False
        self._ev_raw = None
        portal = plugins.portal
        if portal._pending_interrupts:
            portal._portal_set_interrupt()
        return True

    def _row_declined(self, info: Any, why: str) -> None:
        """Count a guest row that went to the host path; warn once per name."""
        self._row_declined_count += 1
        key = info[0] if isinstance(info, tuple) and info else repr(info)
        if key not in self._row_declined_names:
            self._row_declined_names.add(key)
            self.logger.warning(f"guest row for {key}: {why}; using the host path")

    def _send_row_spec(self, sce: Any, proto: Any, rl: Any) -> Iterator:
        """Send the row logger's spec for this event's syscall name (once;
        a second time if the first was refused). A name whose spec the guest
        refuses (WRITE_FAIL) keeps the host path, with a warning."""
        name = bytes(sce.syscall_name).split(b"\0", 1)[0]
        if name in self._row_info or self._row_spec_tries[name] >= 2:
            return
        self._row_spec_tries[name] += 1
        lay = self._row_layout
        spec = rl.log_row_spec(proto)
        kinds = lay["kinds"]
        buf = bytearray(lay["spec_size"])
        off = lay["spec_off"]
        e = lay["e"]
        buf[off["name"]:off["name"] + len(name)] = name[:lay["name_len"]]
        if spec is None:
            spec = [("SYSCALL_LOG_UNSUPPORTED", "", "")]
        struct.pack_into(e + "I", buf, off["nargs"], len(spec))
        for i, (kind, pre, suf, *rest) in enumerate(spec[:6]):
            pre_b, suf_b = pre.encode("latin-1"), suf.encode("latin-1")
            if len(pre_b) >= lay["pre_max"] or len(suf_b) >= lay["suf_max"]:
                kind, pre_b, suf_b = "SYSCALL_LOG_UNSUPPORTED", b"", b""
            struct.pack_into(e + "I", buf, off["kinds"] + 4 * i, kinds[kind])
            struct.pack_into(e + "i", buf, off["path_arg"] + 4 * i, rest[0] if rest else -1)
            p = off["pre"] + i * lay["pre_max"]
            buf[p:p + len(pre_b)] = pre_b
            p = off["suf"] + i * lay["suf_max"]
            buf[p:p + len(suf_b)] = suf_b
        # The portal sends a WRITE_OK/WRITE_FAIL reply to this op as True/False.
        ok = yield PortalCmd(hop.HYPER_OP_SYSCALL_LOG_SPEC, size=len(buf), data=bytes(buf))
        if ok is not True:
            if name not in self._row_spec_rejected:
                self._row_spec_rejected.add(name)
                self.logger.warning(
                    f"the guest refused the log row spec for {name.decode('latin-1')!r}; "
                    "its rows are built on the host")
            return
        self._row_info[name] = rl.log_row_info(proto)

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

        # 1. Get Event Object (No bytes serialization yet), reusing the fast
        # path's read of this same event when it passed the event on
        pre, self._ev_raw = self._ev_raw, None
        if pre is not None and pre[0] == cpu and pre[1] == arg:
            sce = SyscallEvent(plugins.kffi.ffi.from_buffer(
                "syscall_event", bytearray(pre[2]), address=arg))
        else:
            sce = SyscallEvent(plugins.kffi.read_type_panda(cpu, arg, "syscall_event"))
        hook_ptr = sce.hook.address
        if hook_ptr not in self._hooks:
            return

        # 2. Unpack Hook Data including read_only flag
        # _hooks now stores (on_all, handle, is_method, read_only, original_func)
        entry = self._hooks[hook_ptr]
        on_all, f, is_method, read_only = entry[0], entry[1], entry[2], entry[3]

        # 1. ZERO-COPY UPGRADE
        original = None
        if not read_only:
            original = bytes(sce)

        # 4. Get Prototype (Optimized with Caching)
        proto = self._get_proto(cpu, sce, on_all)

        if self._row_loggers:
            rl = self._row_loggers.get(hook_ptr)
            if rl is not None and sce.log_row_status == self._row_layout["nospec"]:
                yield from self._send_row_spec(sce, proto, rl)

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
            fn_to_call = self._resolve_syscall_callback(f, is_method, hook_ptr)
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
        if hook_config.get("log_row") is not None:
            init_data["log_row"] = True

        # 4. Allocate and initialize in one call!
        sch = plugins.kffi.new("struct syscall_hook", init_data)

        # 3. ZERO-COPY UPGRADE
        as_bytes = bytes(sch)
        # Send to kernel via portal
        result = yield PortalCmd(hop.HYPER_OP_REGISTER_SYSCALL_HOOK, size=len(as_bytes), data=as_bytes)
        self._hook_info[result] = hook_config
        return result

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
        log_row_fast: bool = True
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
            A row logger: have the guest build this hook's log row (see
            ``log_rows_supported()``; ignored when it is False). It provides
            ``log_row_spec(proto)``, a list of ``(kind, prefix, suffix)`` per
            argument (kind a ``syscall_log_kind`` name; ``SYSCALL_LOG_DFD``
            adds a fourth item, its path argument's index or -1) or None to render
            nothing in the guest; ``log_row_info(proto)``, kept per syscall
            name; and ``log_row(info, args, retval, row, ident)``, called
            instead of ``func`` for an event that carries a row (``ident`` is
            the event's ``(tgid, pid, time_ns, comm)``); it returns False (or
            raises) to have ``func`` handle that event instead, or
            ``LOG_ROW_ALSO_HOOK`` to have ``func`` run for it as well (for
            checking the row against ``func``'s output). ``func`` still
            runs for the rest (first event of a name, rows the guest could
            not build).
            Requires ``read_only``.
        log_row_fast : bool
            False sends every event to ``func`` even when it carries a row
            (``sce.log_row``), without calling ``log_row``.

        Returns
        -------
        Callable
            Decorator function.
        """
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
                "decorator": decorator,
                "pid_filter": pid_filter,
                "retval_filter": retval_filter,  # Now supports complex filtering
                "is_method": is_method,  # Store method detection result
                "read_only": read_only,  # Store read_only flag
                # None => default to firmware-only scope (see register_syscall_hook);
                # set False on hooks that must also run for Penguin infrastructure.
                "scope_filter": scope_filter,
            }
            if log_row is not None and read_only and self.log_rows_supported():
                hook_config["log_row"] = log_row
                hook_config["log_row_fast"] = log_row_fast

            # Create a unique wrapper handle for this registration
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                return func(*args, **kwargs)

            # Attach original function to wrapper for lookup
            wrapper._original_func = func

            # Add to pending hooks and queue interrupt
            self._pending_hooks.append((hook_config, wrapper))
            plugins.portal.queue_interrupt("syscalls")
            return wrapper

        return decorator

    def _queue_unregister(self, hook_ptr: int):
        """Helper to queue unregister command"""
        self._pending_hooks.append(('unregister', hook_ptr))
        plugins.portal.queue_interrupt("syscalls")

    def _cleanup_hook_maps(self, hook_ptr: int):
        """Clean up local maps for a specific hook pointer"""
        if hook_ptr not in self._hooks:
            return

        # Unpack tuple (on_all, handle, is_method, read_only, original_func)
        entry = self._hooks[hook_ptr]
        handle = entry[1]
        original_func = entry[4]

        self._row_loggers.pop(hook_ptr, None)
        self._row_fast.pop(hook_ptr, None)

        # 1. Remove from handle map
        if handle in self._handle_to_hook_ptr:
            del self._handle_to_hook_ptr[handle]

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
        self._queue_unregister(hook_ptr)

    def unregister(self, target: Any) -> None:
        """
        Unregister syscall hook(s).

        Can accept:
        1. A specific handle returned by syscall() (unregisters only that hook).
        2. The original function (unregisters ALL hooks for that function).
        3. A string name (unregisters ALL hooks with that name).

        Parameters
        ----------
        target : callable or str
            The handle, function, or name to unregister.
        """
        targets_found = []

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

        if not targets_found:
            self.logger.warning(
                f"Could not find hook to unregister for {target}")
            return

        # Unregister all found matches
        for ptr in targets_found:
            self._cleanup_hook_maps(ptr)
