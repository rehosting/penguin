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
        'raw_args': tuple,            # Raw syscall arguments to the handler
        'parent': Wrapper or None,    # Process info wrapper for the parent process, None if it has exited
        'retval': int,                # Return value of the syscall (negative on failure)
    }

Both execve and execveat syscalls are tracked and normalized into this unified event format.

``exec_event`` is published when the call starts, so its ``retval`` says nothing about the result: a shell
that looks for a program in each directory of its ``PATH`` causes one event per directory. A call that then
fails also publishes ``exec_failed``:

::

    {
        'procname': str or None,      # as in the call's exec_event
        'argv': list[str],            # as in the call's exec_event
        'retval': int,                # the error, e.g. -2 (ENOENT)
    }

The guest filters on the return value, so only failed calls cost anything.

Overall Purpose
---------------

The Execs plugin provides a flexible, extensible interface for tracking process execution events
in the guest, enabling downstream plugins to implement their own analysis or response logic.
"""

from typing import List, Dict, Any, Generator, Optional
from penguin import plugins, Plugin
from wrappers.generic import Wrapper
from wrappers.ptregs_wrap import PtRegsWrapper
from apis.syscalls import ValueFilter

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
        raw_args (tuple): Raw syscall arguments to the handler
        parent (Wrapper or None): Process info wrapper for the parent process, None if it has exited
        retval (int): Return value of the syscall (negative on failure)
    """

    def __init__(self) -> None:
        """
        Initialize Execs plugin and subscribe to execve/execveat syscalls.

        Registers the plugin and sets up syscall hooks.
        """
        plugins.register(self, "exec_event")
        plugins.register(self, "exec_failed")
        # thread id -> (procname, argv) of its latest exec, for exec_failed
        self._latest = {}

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
        self._latest.pop(int(syscall.pid), None)
        procname = yield from plugins.mem.read_str(fname_ptr)
        argv_list, envp_dict = yield from self._parse_args_env(argv_ptr, envp_ptr)
        proc = yield from plugins.OSI.get_proc()
        if not proc:
            self.logger.warning("Execs: Could not retrieve current process info for exec event")
            return
        # None if the parent has already exited, as with "cmd &" at the end of
        # a script: the guest can run it between the two lookups above.
        parent = yield from plugins.OSI.get_proc(proc.ppid)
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
        self._latest[int(syscall.pid)] = (procname_val, argv_list)
        yield from plugins.portal_publish(self, "exec_event", Wrapper(event))

    @plugins.syscalls.syscall("on_sys_execve_enter")
    def on_execve(self, regs: PtRegsWrapper, proto: Any, syscall: int,
                  fname_ptr: int, argv_ptr: int, envp_ptr: int) -> Generator[Any, None, None]:
        """
        Callback for execve syscall. Delegates to shared handler.

        Returns
        -------
        None
        """
        yield from self._handle_exec_event(regs, proto, syscall, fname_ptr, argv_ptr, envp_ptr)

    @plugins.syscalls.syscall("on_sys_execveat_enter")
    def on_execveat(self, regs: PtRegsWrapper, proto: Any, syscall: int, dirfd: int,
                    fname_ptr: int, argv_ptr: int, envp_ptr: int, flags: int) -> Generator[Any, None, None]:
        """
        Callback for execveat syscall. Delegates to shared handler.

        Returns
        -------
        None
        """
        yield from self._handle_exec_event(regs, proto, syscall, fname_ptr, argv_ptr, envp_ptr, dirfd, flags)

    def _handle_exec_error(self, syscall: Any) -> Generator[Any, None, None]:
        """Publish ``exec_failed`` for a failed call whose ``exec_event`` was published."""
        latest = self._latest.pop(int(syscall.pid), None)
        if latest is None:
            return
        procname, argv = latest
        yield from plugins.portal_publish(self, "exec_failed", Wrapper({
            'procname': procname, 'argv': argv, 'retval': int(syscall.retval)}))

    @plugins.syscalls.syscall("on_sys_execve_return", retval_filter=ValueFilter.error(), read_only=True)
    def on_execve_error(self, regs: PtRegsWrapper, proto: Any, syscall: Any, *args: int) -> Generator[Any, None, None]:
        """Callback for an execve that failed."""
        yield from self._handle_exec_error(syscall)

    @plugins.syscalls.syscall("on_sys_execveat_return", retval_filter=ValueFilter.error(), read_only=True)
    def on_execveat_error(self, regs: PtRegsWrapper, proto: Any, syscall: Any,
                          *args: int) -> Generator[Any, None, None]:
        """Callback for an execveat that failed."""
        yield from self._handle_exec_error(syscall)
