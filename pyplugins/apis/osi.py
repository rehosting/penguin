"""
OSI Plugin (osi.py) for Penguin
===============================

This module provides the OSI plugin for the Penguin framework, enabling coroutine-based access to guest OS state via the hypervisor portal. It allows querying of process information, file descriptors, memory mappings, process handles, arguments, and environment variables. The plugin is designed for advanced analysis, automation, and plugin interoperability.

Features
--------

- Retrieve process arguments, environment variables, and process names.
- List open file descriptors and resolve their names.
- Query memory mappings and locate mappings by address.
- Fetch process handles and detailed process information.
- All methods are coroutine-based and return wrapper objects or lists for further inspection.

Example Usage
-------------

.. code-block:: python

    from penguin import plugins

    # Get process name
    procname = yield from plugins.OSI.get_proc_name(pid)

    # Get process arguments
    args = yield from plugins.OSI.get_args(pid)

    # Get environment variables
    env = yield from plugins.OSI.get_env(pid)

    # Get open file descriptors
    fds = yield from plugins.OSI.get_fds(pid)

    # Get memory mappings
    mappings = yield from plugins.OSI.get_mappings(pid)

Purpose
-------

The OSI plugin enables flexible, efficient, and scriptable access to guest OS state, supporting advanced analysis, automation, and plugin interoperability in the Penguin environment.
"""

from penguin import Plugin, plugins
from hyper.consts import HYPER_OP as hop
from hyper.portal import PortalCmd
from wrappers.generic import Wrapper
from wrappers.osi_wrap import MappingWrapper, MappingsWrapper
from typing import List, Dict, Any, Optional, Generator, Tuple

kffi = plugins.kffi
CONST_UNKNOWN_STR = "[???]"
AT_FDCWD = -100
# Payload bytes in one portal reply on a 4 KiB page (PAGE_SIZE minus the
# 24-byte region header). Only used until the portal has registered the real
# size; a smaller guess just costs an extra round trip, never data.
DEFAULT_PORTAL_CHUNK = 4096 - 24
# Upper bound on how much of an argv block get_args reads: MAX_ARG_STRLEN, the
# kernel's limit on a single argument.
ARGV_MAX_BYTES = 128 * 1024


class Argv(list):
    """A process's argv: a plain ``list`` of ``str`` plus ``truncated``.

    It compares, indexes and iterates exactly like a list, so existing callers
    are unaffected.
    """

    truncated: bool = False

    def __init__(self, args=(), truncated: bool = False):
        super().__init__(args)
        self.truncated = truncated

    @classmethod
    def parse(cls, raw: bytes, sep: bytes, truncated: bool = False) -> "Argv":
        """Split an argv block on ``sep`` without losing any argument.

        Exactly one trailing NUL is the block's terminator and is dropped;
        everything else is kept, so an empty argument (two adjacent
        separators) survives and no index moves. Each argument is decoded on
        its own, after the split, so decoding never chooses a boundary.
        """
        if not raw:
            return cls((), truncated)
        if raw.endswith(b"\0"):
            raw = raw[:-1]
        return cls((a.decode("latin-1") for a in raw.split(sep)), truncated)


def _bad_pid(pid: Optional[int]) -> bool:
    """
    True for a pid the portal cannot carry.

    The portal request header holds the pid as a u32, so a negative or larger
    value (for example a process-group id taken straight from kill(2)) cannot
    name a task. Packing it would raise inside the hypercall handler and end
    the run, so the lookups below return their not-found value instead.
    """
    return pid is not None and not 0 <= pid <= 0xFFFFFFFF


def decode_proc(proc_bytes: bytes, kffi, *, snapshot=False) -> Wrapper:
    """Wrap a local OSI_PROC payload without consulting guest memory."""
    if snapshot:
        # handle_op_osi_proc appends strnlen(comm, TASK_COMM_LEN) bytes
        # directly after the fixed struct, excluding the terminating NUL.
        size = kffi.sizeof("osi_proc")
        if not size <= len(proc_bytes) <= size + 16:
            raise ValueError("invalid exec process length")
    pb = kffi.from_buffer("osi_proc", proc_bytes)
    if snapshot and pb.name_offset != size:
        raise ValueError("invalid exec process name offset")
    wrap = Wrapper(pb)
    wrap.name = proc_bytes[pb.name_offset:].decode("latin-1")
    return wrap


class OSI(Plugin):
    """
    OSI Plugin
    ==========
    Provides coroutine-based methods for querying OS-level information (processes, FDs, mappings) from the guest via the hypervisor portal.

    Attributes
    ----------
    logger : object
        Logger for debug and error messages.
    """

    def get_cwd(self, pid: Optional[int] = None) -> Generator[Any, None, Optional[str]]:
        """
        Get the current working directory for a process.
        """
        return (yield from self.get_fd_name(AT_FDCWD, pid))

    def get_fd_name(
            self, fd: int, pid: Optional[int] = None) -> Generator[Any, None, Optional[str]]:
        """
        Get the filename for a specific file descriptor.

        Uses the efficient get_fds function to retrieve information for a specific file descriptor.

        Parameters
        ----------
        fd : int
            File descriptor number. Passing AT_FDCWD (-100) resolves the Current Working Directory.
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        str or None
            The file descriptor name, or None if not found.
        """
        self.logger.debug(f"get_fd_name called: fd={fd}")

        # Try using the get_fds functionality first (more efficient)
        # Only request the single FD we need
        fds = yield from self.get_fds(pid=pid, start_fd=fd, count=1)
        # osi_fd_entry.fd is a u64 holding a C int, so AT_FDCWD comes back as
        # 0xffffffffffffff9c; callers pass -100 or a 32-bit register value.
        # Compare as the driver does, in the low 32 bits.
        got = getattr(fds[0], 'fd', None) if fds else None
        if got is not None and (int(got) ^ int(fd)) & 0xFFFFFFFF == 0:
            fd_name = fds[0].name
            self.logger.debug(
                f"File descriptor name read successfully: {fd_name}")
            return fd_name
        return

    def get_args(self, pid: Optional[int] = None) -> Generator[Any, None, "Argv"]:
        """
        Get the argument list for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        Argv
            A ``list`` of argument strings (empty if the read failed), with a
            ``truncated`` attribute. Each argument is decoded as latin-1, so
            every guest byte maps to exactly one character and
            ``arg.encode("latin-1")`` gives the original bytes back.

        Notes
        -----
        With a driver that has ``HYPER_OP_READ_PROCARGV`` the argv block is
        read verbatim, in chunks, and split on its NUL separators: empty
        arguments, arguments containing whitespace and arguments containing
        control bytes all come back exactly, and an argv longer than one portal
        chunk is read in full (up to ``ARGV_MAX_BYTES``).

        An older driver only has ``HYPER_OP_READ_PROCARGS``, which replaces
        every separator with a space and returns at most one chunk. The list is
        then rebuilt by splitting on single spaces, which is exact unless an
        argument itself contains a space -- that information is gone before
        the host sees the bytes.

        ``truncated`` is True when the block was longer than what was read
        (the old op's one-chunk cap, ``ARGV_MAX_BYTES``, or a read that failed
        part way). The arguments before the last are still the guest's own,
        at their own indices; only the last one may be cut short. Nothing is
        ever dropped from the middle of the list.
        """
        self.logger.debug("read_process_args called")
        if _bad_pid(pid):
            self.logger.debug(f"get_args: pid {pid} out of range")
            return Argv()
        procargv = getattr(hop, "HYPER_OP_READ_PROCARGV", None)
        if procargv is not None:
            raw, truncated = yield from self._read_argv_block(procargv, pid)
            sep = b"\0"
        else:
            raw = yield PortalCmd(hop.HYPER_OP_READ_PROCARGS, pid=pid)
            if raw is None:
                return Argv()
            # The old op stops one byte short of a chunk (it keeps room for a
            # terminator), so a payload that long hit the cap. A block of
            # exactly that length is reported as truncated too; it cannot be
            # told apart.
            truncated = len(raw) >= self._portal_chunk() - 1
            sep = b" "
        return Argv.parse(raw, sep, truncated)

    def _portal_chunk(self) -> int:
        """Bytes of payload one portal reply can carry (the driver's CHUNK_SIZE)."""
        size = getattr(plugins.portal, "regions_size", None)
        return size if isinstance(size, int) and size > 0 else DEFAULT_PORTAL_CHUNK

    def _read_argv_block(self, op: int, pid: Optional[int]
                         ) -> Generator[Any, None, Tuple[Optional[bytes], bool]]:
        """Read [arg_start, arg_end) with HYPER_OP_READ_PROCARGV, chunk by chunk.

        Returns ``(block, truncated)``; ``block`` is None if the first read
        failed. A reply shorter than a full chunk ends the block, so the common
        case is one round trip.
        """
        chunk = self._portal_chunk()
        parts: List[bytes] = []
        offset = 0
        while True:
            data = yield PortalCmd(op, addr=offset, pid=pid)
            if data is None:
                if offset == 0:
                    return None, False
                # It failed part way (the process exited or rewrote its argv
                # area): keep what was read and say so.
                return b"".join(parts), True
            parts.append(data)
            offset += len(data)
            if len(data) < chunk:
                return b"".join(parts), False
            if offset >= ARGV_MAX_BYTES:
                return b"".join(parts), True

    def get_proc_name(self, pid: Optional[int] = None) -> Generator[Any, None, str]:
        """
        Get the process name (first argument) for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        str
            ``argv[0]``, or '[???]' if the read failed or ``argv[0]`` is empty.
        """
        self.logger.debug("get_process_name called")
        args = yield from self.get_args(pid)
        # An empty argv[0] (execve with argv[0] == "") is real but is no name.
        if args and args[0]:
            return args[0]
        return CONST_UNKNOWN_STR

    def get_env(self, pid: Optional[int] = None) -> Generator[Any, None, Dict[str, str]]:
        """
        Get the environment variables for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        Dict[str, str]
            Dictionary of environment variables (empty if not found).

        Notes
        -----
        Only the *first* ``=`` separates name from value. An unbounded
        ``split("=")`` used to be used here, which made this method raise
        ``ValueError`` on any entry whose value contains ``=`` --
        ``LS_COLORS=rs=0:di=01;34`` (present in nearly every interactive
        environment) or a base64 value ending in ``==``. An entry with no ``=``
        at all raised too. Both are legal contents of a guest's environ block,
        so neither may be an error: a nameless entry is skipped and everything
        else is kept verbatim.
        """
        self.logger.debug("get_process_env called")
        if _bad_pid(pid):
            self.logger.debug(f"get_env: pid {pid} out of range")
            return {}
        proc_env = yield PortalCmd(hop.HYPER_OP_READ_PROCENV, pid=pid)
        if not proc_env:
            return {}
        env: Dict[str, str] = {}
        skipped = 0
        for entry in proc_env.split(b"\0"):
            if not entry:
                continue
            name, sep, value = entry.decode("latin-1").partition("=")
            if not sep:
                # A bare name with no '='. putenv() can produce one, and the
                # kernel copies environ verbatim, so this is malformed-but-real
                # rather than impossible. Drop it; do not let it abort the walk.
                skipped += 1
                continue
            env[name] = value
        if skipped:
            self.logger.debug(
                f"Proc env: skipped {skipped} entr{'y' if skipped == 1 else 'ies'} "
                "with no '=' separator")
        self.logger.debug(f"Proc env read successfully: {env}")
        return env

    def get_proc(self, pid: Optional[int] = None) -> Generator[Any, None, Optional[Wrapper]]:
        """
        Get detailed process information for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        Wrapper or None
            Process information wrapper object, or None if not found.
        """
        if _bad_pid(pid):
            self.logger.debug(f"get_proc: pid {pid} out of range")
            return None
        proc_bytes = yield PortalCmd(hop.HYPER_OP_OSI_PROC, 0, 0, pid)
        if proc_bytes:
            return decode_proc(proc_bytes, kffi)

    def get_proc_exe(self, pid: Optional[int] = None) -> Generator[Any, None, Optional[str]]:
        """
        Get the full executable path for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        Wrapper or None
            Process information wrapper object, or None if not found.
        """
        if _bad_pid(pid):
            self.logger.debug(f"get_proc_exe: pid {pid} out of range")
            return CONST_UNKNOWN_STR
        exe_path_bytes = yield PortalCmd(hop.HYPER_OP_OSI_PROC_EXE, 0, 0, pid)
        if exe_path_bytes:
            return exe_path_bytes.decode('latin-1', errors='replace')
        return CONST_UNKNOWN_STR

    def get_mappings(self, pid: Optional[int] = None) -> Generator[Any, None, MappingsWrapper]:
        """
        Get memory mappings for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.

        Returns
        -------
        MappingsWrapper
            Wrapper containing all memory mappings (empty if not found).
        """
        if _bad_pid(pid):
            self.logger.debug(f"get_mappings: pid {pid} out of range")
            return MappingsWrapper([])
        skip = 0
        self.logger.debug(
            f"get_proc_mappings called for pid={pid}, skip={skip}")

        all_mappings = []
        current_skip = skip
        total_count = 0

        while True:
            # Send skip count in addr field, as per portal.c implementation
            self.logger.debug(f"Fetching mappings with skip={current_skip}")
            mappings_bytes = yield PortalCmd(hop.HYPER_OP_OSI_MAPPINGS, current_skip, 0, pid)

            if not mappings_bytes:
                self.logger.debug("No mapping data received")
                if not all_mappings:  # If this was our first request
                    return MappingsWrapper([])
                break

            orh_struct = kffi.from_buffer("osi_result_header", mappings_bytes)
            count = orh_struct.result_count
            total_count = orh_struct.total_count

            # Get the actual size of data returned from the kernel
            total_size = len(mappings_bytes)

            self.logger.debug(
                f"Received {count} mappings out of {total_count}, buffer size: {total_size}")

            # Skip the header (two 64-bit counts)
            offset = 16
            mappings = []
            t_size = kffi.sizeof("osi_module")

            # Verify expected module array size against buffer size
            expected_end = offset + (count * t_size)
            if expected_end > total_size:
                self.logger.warning(
                    f"Buffer too small for all mappings: need {expected_end}, got {total_size}. Adjusting count.")
                # Adjust count to fit available buffer
                adjusted_count = (total_size - offset) // t_size
                if adjusted_count < count:
                    count = adjusted_count
                    self.logger.warning(f"Adjusted mapping count to {count}")

            # Each mapping entry
            for i in range(count):
                # Ensure we have enough data
                if offset + t_size > total_size:
                    self.logger.error(
                        f"Buffer too short for mapping {i}: offset {offset}, len {total_size}")
                    break

                try:
                    # Create wrapper object for the mapping
                    b = kffi.from_buffer(
                        "osi_module", mappings_bytes, instance_offset_in_buffer=offset)
                    mapping = MappingWrapper(b)

                    # Check if name_offset is within bounds, and if the offset
                    # makes sense
                    if mapping.name_offset and mapping.name_offset < total_size:
                        try:
                            # Find null terminator - safely handle potential
                            # out-of-bounds access
                            end = mappings_bytes.find(
                                b'\0', mapping.name_offset)
                            if end != -1 and end < total_size:
                                name = mappings_bytes[mapping.name_offset:end].decode(
                                    'latin-1', errors='replace')
                                mapping.name = name
                            else:
                                # If no null terminator found or out of bounds,
                                # use a limited slice
                                max_name_len = total_size - mapping.name_offset
                                if max_name_len > 0:
                                    name = mappings_bytes[mapping.name_offset:mapping.name_offset + max_name_len].decode(
                                        'latin-1', errors='replace')
                                    mapping.name = name
                                else:
                                    mapping.name = "[unknown]"
                        except Exception as e:
                            self.logger.warning(
                                f"Error decoding name for mapping {i}: {e}")
                            mapping.name = "[invalid name]"
                    else:
                        mapping.name = "[unknown]"

                    mappings.append(mapping)
                    offset += t_size  # Size of struct osi_module
                except Exception as e:
                    self.logger.error(f"Error unpacking mapping {i}: {e}")
                    break

            all_mappings.extend(mappings)

            # If we received less mappings than requested or already have all
            # mappings, we're done
            if len(mappings) == 0 or len(all_mappings) >= total_count:
                break

            # Update skip for next request
            current_skip += len(mappings)
        ret_mappings = MappingsWrapper(all_mappings)

        self.logger.debug(f"Retrieved a total of {len(all_mappings)} mappings")
        return ret_mappings

    def get_proc_handles(self) -> Generator[Any, None, List[Wrapper]]:
        """
        Retrieve a list of process handles from the kernel.

        Returns
        -------
        List[Wrapper]
            List of process handle objects with properties: pid, taskd, start_time (empty if not found).
        """
        self.logger.debug("get_proc_handles called")

        # Fetch proc handles from the kernel
        proc_handles_bytes = yield PortalCmd(hop.HYPER_OP_OSI_PROC_HANDLES, 0, 0)

        if not proc_handles_bytes:
            self.logger.debug("No process handles data received")
            return []

        # Get the actual size of data returned from the kernel
        total_size = len(proc_handles_bytes)

        # Ensure we have enough data for the header
        if total_size < 16:
            self.logger.error(
                f"Buffer too small for header: {total_size} bytes")
            return []

        # Extract header information
        orh_struct = kffi.from_buffer("osi_result_header", proc_handles_bytes)
        count = orh_struct.result_count
        total_count = orh_struct.total_count

        self.logger.debug(
            f"Received {count} process handles out of {total_count}")

        # Validate count values
        if count > 10000:
            self.logger.warning(
                f"Unreasonably large handle count: {count}, capping at 1000")
            count = 1000

        # Skip the header
        offset = kffi.sizeof("osi_result_header")
        handles = []
        handle_type = "osi_proc_handle"
        handle_size = kffi.sizeof(handle_type)

        # Calculate how many handles can actually fit in the buffer
        max_possible_count = (total_size - offset) // handle_size
        safe_count = min(count, max_possible_count)

        if safe_count < count:
            self.logger.warning(
                f"Buffer can only fit {safe_count} handles out of reported {count}")
            count = safe_count

        # Process each handle
        for i in range(count):
            if offset + handle_size > total_size:
                self.logger.error(
                    f"Buffer too short for handle {i}: offset {offset}, len {total_size}")
                break

            try:
                # Create wrapper object for the handle
                handle = kffi.from_buffer(
                    "osi_proc_handle", proc_handles_bytes, instance_offset_in_buffer=offset)
                handle_wrapper = Wrapper(handle)
                handles.append(handle_wrapper)
                offset += handle_size
            except Exception as e:
                self.logger.error(f"Error unpacking handle {i}: {e}")
                break

        self.logger.debug(f"Retrieved {len(handles)} process handles")
        return handles

    def get_all_procs(self) -> Generator[Any, None, List[Wrapper]]:
        """
        Retrieve full ``osi_proc`` records for every user process in one
        kernel-side walk (``HYPER_OP_OSI_PROC_ALL``).

        This is the bulk equivalent of calling :meth:`get_proc` for each pid
        from :meth:`get_proc_handles`: the driver walks ``for_each_process``
        under ``rcu_read_lock`` and returns the whole set (paginated), so a
        process-tree snapshot costs ``ceil(N / procs-per-page)`` round-trips and
        is internally consistent rather than torn across N separate reads. Names
        come from ``task->comm`` (kernel memory only), so it is safe against
        exiting contexts. Kernel threads are omitted (they have no ``mm``).

        Returns
        -------
        List[Wrapper]
            One wrapper per process, each carrying the ``osi_proc`` fields
            (``pid``, ``ppid``, ``uid`` ...) plus a decoded ``.name`` (comm).
        """
        self.logger.debug("get_all_procs called")
        all_procs: List[Wrapper] = []
        skip = 0
        header_size = kffi.sizeof("osi_result_header")
        node_size = kffi.sizeof("osi_proc_node")

        while True:
            buf = yield PortalCmd(hop.HYPER_OP_OSI_PROC_ALL, skip, 0)
            if not buf or len(buf) < header_size:
                break

            orh = kffi.from_buffer("osi_result_header", buf)
            count = orh.result_count
            total_count = orh.total_count
            total_size = len(buf)

            offset = header_size
            page: List[Wrapper] = []
            for i in range(count):
                if offset + node_size > total_size:
                    self.logger.error(
                        f"get_all_procs: buffer short for node {i} at {offset}")
                    break
                nb = kffi.from_buffer(
                    "osi_proc_node", buf, instance_offset_in_buffer=offset)
                wrap = Wrapper(nb)
                # comm is inlined in the struct (fixed 16 bytes, NUL-padded).
                raw = bytes(nb.comm)
                wrap.name = raw.split(b'\0', 1)[0].decode('latin-1', errors='replace')
                page.append(wrap)
                offset += node_size

            all_procs.extend(page)
            # Stop when this page was empty or we've collected everything.
            if not page or len(all_procs) >= total_count:
                break
            skip += len(page)

        self.logger.debug(f"get_all_procs retrieved {len(all_procs)} procs")
        return all_procs

    def get_fds(self, pid: Optional[int] = None, start_fd: int = 0,
                count: Optional[int] = None) -> Generator[Any, None, List[Wrapper]]:
        """
        Retrieve file descriptors for a process.

        Parameters
        ----------
        pid : int, optional
            Process ID, or None for current process.
        start_fd : int, optional
            FD number to start listing from (default: 0).
        count : int, optional
            Maximum number of file descriptors to return (None for all).

        Returns
        -------
        List[Wrapper]
            List of file descriptor objects with fd and name properties (empty if not found).
        """
        if _bad_pid(pid):
            self.logger.debug(f"get_fds: pid {pid} out of range")
            return []
        # Ensure start_fd is an integer
        if start_fd is None:
            start_fd = 0

        # The driver reads start_fd as a C int and answers READ_FAIL for any
        # negative value other than AT_FDCWD. Callers routinely pass such
        # values -- syscalls_logger resolves every argument named "fd", and
        # mmap(fd=-1) or the portalcall magic fd arrive here as raw unsigned
        # register values -- so ask the guest only when it can answer.
        fd32 = int(start_fd) & 0xFFFFFFFF
        if fd32 >= 0x80000000 and fd32 - 0x100000000 != AT_FDCWD:
            return []

        self.logger.debug(
            f"get_fds called: start_fd={start_fd}, pid={pid}, count={count}")
        fds = []
        current_fd = start_fd
        while True:
            fds_bytes = yield PortalCmd(hop.HYPER_OP_READ_FDS, current_fd, 0, pid)

            if not fds_bytes:
                self.logger.debug("No file descriptors data received")
                # Return empty list only if we haven't fetched any FDs yet
                if not fds:
                    return []
                break

            # Get the actual size of data returned from the kernel
            total_size = len(fds_bytes)

            # Ensure we have enough data for the header
            if total_size < 16:
                self.logger.error(
                    f"Buffer too small for header: {total_size} bytes")
                return []

            # Make sure we're using the correct header structure format
            orh_struct = kffi.from_buffer("osi_result_header", fds_bytes)
            # In the kernel, these are LE64 values, need to access correctly
            batch_count = orh_struct.result_count
            total_count = orh_struct.total_count

            self.logger.debug(
                f"Raw header values: result_count={batch_count}, total_count={total_count}")

            self.logger.debug(
                f"Received {batch_count} file descriptors out of {total_count}")

            # Break if there are no FDs in this batch to avoid infinite loop
            if batch_count == 0:
                self.logger.debug(
                    "No file descriptors in this batch, breaking loop")
                break

            # Skip the header
            offset = kffi.sizeof("osi_result_header")
            fd_size = kffi.sizeof("osi_fd_entry")

            # Process each FD entry
            fds_before_batch = len(fds)
            for i in range(batch_count):
                if offset + fd_size > total_size:
                    self.logger.error(
                        f"Buffer too short for FD {i}: offset {offset}, len {total_size}")
                    break

                try:
                    # Create wrapper object for the FD
                    fd_entry = kffi.from_buffer(
                        "osi_fd_entry", fds_bytes, instance_offset_in_buffer=offset)
                    fd_wrapper = Wrapper(fd_entry)

                    # Extract the path name using name_offset
                    if fd_entry.name_offset and fd_entry.name_offset < total_size:
                        try:
                            # Find null terminator
                            end = fds_bytes.find(b'\0', fd_entry.name_offset)
                            if end != -1 and end < total_size:
                                name = fds_bytes[fd_entry.name_offset:end].decode(
                                    'latin-1', errors='replace')
                                fd_wrapper.name = name
                            else:
                                # Limited slice if no null terminator
                                max_name_len = min(
                                    256, total_size - fd_entry.name_offset)
                                if max_name_len > 0:
                                    name = fds_bytes[fd_entry.name_offset:fd_entry.name_offset + max_name_len].decode(
                                        'latin-1', errors='replace')
                                    fd_wrapper.name = name
                                else:
                                    fd_wrapper.name = "[unknown]"
                        except Exception as e:
                            self.logger.warning(
                                f"Error decoding name for FD {i}: {e}")
                            fd_wrapper.name = "[invalid name]"
                    else:
                        fd_wrapper.name = "[unknown]"

                    fds.append(fd_wrapper)
                    offset += fd_size
                except Exception as e:
                    self.logger.error(f"Error unpacking FD entry {i}: {e}")
                    break
            # Track how many FDs we've processed in this batch
            self.logger.debug(
                f"Retrieved {batch_count} file descriptors in this batch, total now: {len(fds)}")

            # Advance the cursor past the highest fd this batch actually
            # reported.
            #
            # `current_fd` is an fd *number* -- handle_op_read_fds resumes its
            # walk at `start_fd` and skips anything below it. It is NOT an
            # index, so advancing it by the batch count (as this used to do) is
            # only correct when the fd table is dense. For a sparse table --
            # any process that has closed fds, or holds stdio plus a block of
            # high fds -- the next request restarts inside the window just
            # read, so entries come back duplicated while the fds past the
            # batch are never requested at all.
            #
            # The driver walks fds in ascending order, so the last fd decoded
            # is the high-water mark and +1 is the exact resume point. (The
            # driver also reports where it stopped in `header.addr`, but
            # portal.py discards that for HYPER_RESP_READ_OK, and resuming one
            # past the last fd we saw needs no ABI change to get right.)
            batch_high = max((f.fd for f in fds[fds_before_batch:]), default=None)
            if batch_high is None:
                # The batch claimed entries but none decoded, so there is no
                # high-water mark and no safe way to advance. Stop rather than
                # re-request the same window forever.
                self.logger.error(
                    f"get_fds: batch of {batch_count} decoded no entries at "
                    f"start_fd={current_fd}; stopping to avoid re-reading it")
                break
            current_fd = batch_high + 1

            # Break if we've got all available FDs from kernel
            if len(fds) >= total_count:
                break

            # Break if we've fetched enough FDs based on count parameter
            if count is not None and len(fds) >= count:
                break

        # Protection against incorrect data in the list or count mismatch
        if count is not None and len(fds) > count:
            fds = fds[:count]

        # Just return the list of FDs
        return fds

    def get_mapping_by_addr(self, addr: int) -> Generator[Any, None, Optional[MappingWrapper]]:
        """
        Get the memory mapping containing a specific address.

        Parameters
        ----------
        addr : int
            Address to look up.

        Returns
        -------
        MappingWrapper or None
            Mapping containing the address, or None if not found.
        """
        self.logger.debug(f"get_mapping_by_addr called: addr={addr:#x}")
        maps = yield from self.get_mappings()
        if maps:
            mapping = maps.get_mapping_by_addr(addr)
            if mapping:
                self.logger.debug(
                    f"Mapping found: {mapping.name} at {mapping.start:#x} - {mapping.end:#x}")
                return mapping
            else:
                self.logger.debug(f"No mapping found for addr={addr:#x}")
