"""
Execs
=====

This plugin provides a generic interface for monitoring process execution events in the guest.
It subscribes to syscall events for both ``execve`` and ``execveat``, extracts execution details (process name,
arguments, environment), and publishes this information to listeners via the plugin event system.
Other plugins can subscribe to these events for custom analysis, logging, or automation.

Arguments
---------

- ``outdir`` (``str``): Output directory for any optional logging or artifacts.

Plugin Interface
----------------

Publishes ``exec_event`` with a dictionary containing execution details:

::

    {
        'procname': str or None,      # Name of the executed program (target of exec), resolved via OSI if AT_EMPTY_PATH
        'proc': Wrapper,              # Process info wrapper for the process being exec'd
        'argv': list[str],            # Argument vector for the new program
        'envp': dict[str, str],       # Environment for the new program
        'raw_args': tuple,            # Live syscall arguments (sync only)
        'parent': Wrapper or None,    # Process info wrapper for the parent process
        'retval': int,                # Always zero at syscall entry
    }

Both execve and execveat fire at entry, including failed attempts. Unmarked
subscribers force synchronous delivery. Register live subscribers before
startup: late subscriptions cannot strengthen an installed delivery policy.
Snapshot-only subscribers can opt into deferred notification::

    from apis.exec_events import exec_observer

    @plugins.subscribe(plugins.Execs, "exec_event")
    @exec_observer
    def on_exec(self, event):
        self.commands.append(event.argv)

Use ``@exec_observer(timely=True)`` to request prompt notification without
blocking the guest. Neither form may yield, access live state or rely on
``raw_args``. The strongest request wins across subscribers.

Overall Purpose
---------------

The Execs plugin provides a flexible, extensible interface for tracking process execution events
in the guest, enabling downstream plugins to implement their own analysis or response logic.
"""

import struct
from typing import List, Dict, Any, Generator, Optional
from apis.delivery import resolve_delivery, validate_observer
from apis.exec_events import exec_observer as exec_observer  # noqa: F401 - public re-export
from apis.mem import decode_ptr_array
from apis.osi import decode_proc
from penguin import plugins, Plugin
from wrappers.generic import Wrapper
from wrappers.ptregs_wrap import PtRegsWrapper

# Constants needed for execveat handling (define these elsewhere as needed)
AT_FDCWD: int = -100  # Placeholder, define actual value as needed
AT_EMPTY_PATH: int = 0x1000  # Placeholder, define actual value as needed


class Execs(Plugin):
    """
    Execs Plugin
    ============

    Monitors execve and execveat syscalls and publishes normalized execution events.

    Publishes 'exec_event' with a dictionary containing:
        procname (str or None): Name of the executed program (target of exec), resolved via OSI if AT_EMPTY_PATH
        proc (Wrapper): Process info wrapper for the process being exec'd
        argv (List[str]): Argument vector for the new program
        envp (Dict[str, str]): Environment for the new program
        raw_args (tuple): Live syscall arguments (sync only)
        parent (Wrapper or None): Process info wrapper for the parent process
        retval (int): Always zero at syscall entry
    """

    def __init__(self) -> None:
        """
        Initialize Execs plugin and subscribe to execve/execveat syscalls.

        Registers the plugin and sets up syscall hooks.
        """
        self._requested = resolve_delivery("exec")
        self._locked = None
        plugins.register(self, "exec_event")

    def validate_subscription(self, event, callback):
        # Unmarked consumers (including processes, whose create_time cache
        # must precede signal/exit) retain the full live portal contract.
        delivery = getattr(callback, "_exec_delivery", "sync")
        if delivery != "sync":
            # An outer decorator may have copied the marker onto a new callback.
            validate_observer(callback, "exec")
        mode = resolve_delivery("exec", self._locked or self._requested, delivery)
        if self._locked and mode != self._locked:
            raise RuntimeError("exec_event delivery already installed; subscribe before startup")
        self._requested = mode

    def lock_delivery(self, capable):
        if self._locked is None:
            self._locked = self._requested if capable else "sync"
            self.logger.info(f"exec_event delivery: {self._locked}")
        return self._locked

    def on_records(self, records):
        """Decode only captured bytes; even the OSI objects are local copies."""
        for record in records:
            try:
                event = self._decode_entry(record.body, record.seq, record.time_ns)
            except Exception:
                ring = plugins.syscalls.log_ring
                ring.stats["exec_bad"] += 1
                ring.loss("malformed", -1, 1)
                self.logger.exception(f"exec_event seq {record.seq} decode failed")
                continue
            try:
                plugins.publish(self, "exec_event", event)
            except Exception:
                self.logger.exception(f"exec_event seq {record.seq} publish failed")

    def _decode_entry(self, body, seq=None, time_ns=None):
        """A captured exec snapshot, with its record's seq and guest time
        (``local_clock()``, as on syscall rows)."""
        # u64 subscription_id (routed by Syscalls), then the five lengths
        sizes = struct.unpack_from("<5H", body, 8)
        end = 18 + sum(sizes)
        if not 0 <= len(body) - end < 8 or any(body[end:]):
            raise ValueError("invalid exec record length or padding")
        fields = []
        at = 18
        for size in sizes:
            fields.append(bytes(body[at:at + size]))
            at += size
        filename, argv, envp, proc, parent = fields

        if any(raw and not raw.endswith(b"\0") for raw in (argv, envp)):
            raise ValueError("unterminated exec vector")
        return Wrapper(dict(procname=filename.decode("latin-1"), argv=decode_ptr_array(argv),
                            envp=self._parse_envp(decode_ptr_array(envp)),
                            proc=decode_proc(proc, plugins.kffi, snapshot=True),
                            parent=decode_proc(parent, plugins.kffi, snapshot=True), retval=0,
                            seq=seq, time_ns=time_ns))

    def _parse_envp(self, envp_list: List[str]) -> Dict[str, str]:
        """
        Convert envp list to a dictionary, handling both 'key=value' and 'key' (empty value) cases.

        Parameters
        ----------
        envp_list : List[str]
            List of environment variable strings.

        Returns
        -------
        Dict[str, str]
            Dictionary of environment variables.
        """
        env_dict = {}
        for entry in envp_list:
            if '=' in entry:
                k, v = entry.split('=', 1)
                env_dict[k] = v
            else:
                env_dict[entry] = ''
        return env_dict

    def _parse_args_env(
            self, argv_ptr: int, envp_ptr: int) -> Generator[Any, None, tuple[List[str], Dict[str, str]]]:
        """
        Unified parsing for argv and envp pointers using the portal's optimized handler.

        Coroutine: use ``yield from`` to call.

        Parameters
        ----------
        argv_ptr : int
            Pointer to argv list.
        envp_ptr : int
            Pointer to envp list.

        Returns
        -------
        Tuple[List[str], Dict[str, str]]
            argv list and envp dictionary.
        """
        argv_list = yield from plugins.mem.read_ptr_array(argv_ptr)
        envp_list = yield from plugins.mem.read_ptr_array(envp_ptr)
        envp_dict = self._parse_envp(envp_list)
        return argv_list, envp_dict

    def _resolve_procname_val(
            self, procname: str, dirfd: Optional[int], flags: Optional[int]) -> Generator[Any, None, Optional[str]]:
        """
        Helper to resolve the effective procname value for execve/execveat, handling dirfd and flags.

        Coroutine: use ``yield from`` to call.

        Parameters
        ----------
        procname : str
            The raw procname string from memory.
        dirfd : Optional[int]
            Directory file descriptor (for execveat).
        flags : Optional[int]
            Flags for execveat.

        Returns
        -------
        str or None
            The resolved procname value.
        """
        if dirfd is not None and flags is not None:
            def is_at_fdcwd(val):
                return int(val) == AT_FDCWD or (isinstance(val, int)
                                                and (val & 0xFFFFFFFF) == (AT_FDCWD & 0xFFFFFFFF))

            is_absolute = procname.startswith("/")

            if procname == "" and (flags & AT_EMPTY_PATH):
                # AT_EMPTY_PATH: execute the program referred to by dirfd
                return (yield from plugins.OSI.get_fd_name(dirfd))
            elif is_absolute:
                # Absolute path: dirfd is ignored
                return procname
            elif is_at_fdcwd(dirfd):
                # AT_FDCWD with relative path: interpret relative to current working directory
                # The procname is already relative, so we return it as-is since the kernel
                # will resolve it relative to the current working directory
                return procname
            else:
                # Relative path with specific dirfd: the path is relative to the directory
                # referred to by dirfd. We return the relative path as-is since the kernel
                # handles the resolution.
                return procname
        else:
            # execve case: no dirfd or flags
            return procname

    def _handle_exec_event(
        self,
        regs: PtRegsWrapper,
        proto: Any,
        syscall: int,
        fname_ptr: int,
        argv_ptr: int,
        envp_ptr: int,
        dirfd: Optional[int] = None,
        flags: Optional[int] = None,
    ) -> Generator[Any, None, None]:
        """
        Shared handler for execve and execveat syscalls. Handles argument parsing and event publishing.

        Parameters
        ----------
        cpu : int
            CPU id.
        proto : Any
            Protocol object.
        syscall : int
            Syscall number.
        fname_ptr : int
            Pointer to filename string.
        argv_ptr : int
            Pointer to argv list.
        envp_ptr : int
            Pointer to envp list.
        dirfd : Optional[int]
            Directory file descriptor (for execveat).
        flags : Optional[int]
            Flags for execveat.

        Returns
        -------
        None
        """
        procname = yield from plugins.mem.read_str(fname_ptr)
        argv_list, envp_dict = yield from self._parse_args_env(argv_ptr, envp_ptr)
        proc = yield from plugins.OSI.get_proc()
        if proc:
            parent = yield from plugins.OSI.get_proc(proc.ppid)
            if parent:
                procname_val = yield from self._resolve_procname_val(procname, dirfd, flags)
                event = {
                    'procname': procname_val,
                    'proc': proc,
                    'argv': argv_list,
                    'envp': envp_dict,
                    'raw_args': (regs, proto, syscall, dirfd, fname_ptr, argv_ptr, envp_ptr, flags) if dirfd is not None and flags is not None else (regs, proto, syscall, fname_ptr, argv_ptr, envp_ptr),
                    'parent': parent,
                    "retval": syscall.retval,
                }
                yield from plugins.portal_publish(self, "exec_event", Wrapper(event))
            else:
                self.logger.warning("Execs: Could not retrieve parent process info for exec event")
        else:
            self.logger.warning("Execs: Could not retrieve current process info for exec event")

    @plugins.syscalls.syscall("on_sys_execve_enter", _exec_event=True)
    def on_execve(self, regs: PtRegsWrapper, proto: Any, syscall: int,
                  fname_ptr: int, argv_ptr: int, envp_ptr: int) -> Generator[Any, None, None]:
        """
        Callback for execve syscall. Delegates to shared handler.

        Returns
        -------
        None
        """
        yield from self._handle_exec_event(regs, proto, syscall, fname_ptr, argv_ptr, envp_ptr)

    @plugins.syscalls.syscall("on_sys_execveat_enter", _exec_event=True)
    def on_execveat(self, regs: PtRegsWrapper, proto: Any, syscall: int, dirfd: int,
                    fname_ptr: int, argv_ptr: int, envp_ptr: int, flags: int) -> Generator[Any, None, None]:
        """
        Callback for execveat syscall. Delegates to shared handler.

        Returns
        -------
        None
        """
        yield from self._handle_exec_event(regs, proto, syscall, fname_ptr, argv_ptr, envp_ptr, dirfd, flags)
