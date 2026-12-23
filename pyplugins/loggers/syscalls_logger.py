"""
Syscalls Logger Plugin
======================

This plugin records system call events to the penguin database. It parses Linux error codes from header files,
maps error numbers to names and explanations, and logs detailed syscall information including arguments,
return values, and process context.

Purpose
-------

- Monitors all system call return events and execve/execveat entries in the guest.
- Records syscall arguments, return values, and error codes with explanations.
- Enables later analysis of system call activity and process behavior.

Usage
-----

.. code-block:: python

    from pyplugins.loggers.syscalls_logger import PyPandaSysLog

    syscalls_logger = PyPandaSysLog(panda)
    # Syscall events will be logged automatically.

This plugin is loaded automatically as part of the penguin plugin system. It requires the syscalls, mem,
portal, and osi plugins to be active.

The plugin extracts relevant fields and stores them in the database using the Syscall event type.

Arguments
---------

- outdir: Output directory for the SQLite database file.
- procs: Optional list of process names to filter syscall logging. If not provided, all processes are logged.
- guest_rows: Have the guest driver build each row's strings (default True, when the driver can).
- verify_guest_rows: Testing: build every row on the host too and compare (syscall_rows_verify.txt;
  see ``_verify_row``).

Rows
----

Each row (``syscall`` table, with ``event``) holds:

- ``procname``: the process's argv[0] (``[none]`` if it has none); ``comm``: the kernel's task name.
- ``proc_id``: the process id (tgid); ``tid``: the thread id.
- ``time_ns``: the guest kernel's ``local_clock()``, in ns, when the hook ran: at the syscall's return,
  or at its entry for the syscalls logged on entry (execve, exit, ...). The clock of the kernel log's
  timestamps; guest time, not the host's.
- ``argN``/``argN_repr``: each argument's value and its rendering, ``name=0x<hex>`` plus, by type:
  fd ``(<path>)`` or ``([???])``; directory fd (``*dfd``, execveat's ``fd``) ``AT_FDCWD`` or ``0x<hex>``,
  then ``(<path>)`` or ``([???])`` unless its path argument is absolute; string ``("<string>")``; string array
  ``(['<s>', ...])``, at most 20 entries with ``...`` as a last entry when there are more; pointer
  ``(<type>)``; NULL pointers ``[NULL]``.
- ``retno``/``retno_repr``: the return value, and its errno name, or hex (unsigned below -4095,
  where the value is not an error).

Every guest string (procname, comm, paths, strings, array entries) is escaped the same way
(``escape_guest_str``): valid UTF-8 is kept, controls and backslash are escaped, and bytes that are not
valid UTF-8 become ``\\xNN``, so each quoted string is a valid Python string literal.

One row per call
----------------

Before 4.17 the kernel implements some syscalls by calling another one: ``sys_access()`` is a call to
``sys_faccessat()``. Both reach the hooks, the inner one first. Only the call the program made gets a
row (see ``NESTED_SYSCALLS`` and ``_add_row``).

Older drivers
-------------

``tgid``, ``time_ns``, ``comm`` and ``compat`` are ``syscall_event`` fields from the driver that
also builds rows (igloo_driver#132). With an older driver, which lacks them (checked once, from
the ISF's ``syscall_event``; see ``_init_event_fields``), each missing one falls back:

- ``tgid``: the thread id (``syscall_event.pid``), so ``proc_id`` equals ``tid``. Exact for a
  single-threaded process; OSI would give the real one, but at a portal round-trip per event.
- ``time_ns``: NULL (unknown), as in rows from loggers older than the column.
- ``comm``: NULL (unknown), for the same reason (OSI again costs a round-trip per event).
- ``compat``: False: argv/envp read with the native pointer size, as before ``compat`` existed.

Such a driver builds no guest rows either, so ``verify_guest_rows`` compares nothing.

"""

import re
import time
from typing import Dict, List, Optional, Tuple
from os.path import join
from pengutils.events import Syscall
from penguin import plugins, Plugin, PluginArgs
from penguin.utils import get_penguin_kernel_version
from pydantic import Field
import functools

ERRNO_REGEX = re.compile(
    r"#define\s*(?P<errname>E[A-Z0-9]*)\s*(?P<errcode>\d*)\s*/\*(?P<explanation>.*)\*/",
    re.MULTILINE
)


syscalls = plugins.syscalls

# argv/envp entries shown before the ", ..." marker (the driver's
# SYSCALL_LOG_STRV_MAX)
STRV_MAX = 20
# Return values from -MAX_ERRNO to -1 are errors; anything below is a value
# (an address, on a 32-bit guest) and is shown unsigned.
MAX_ERRNO = 4095
AT_FDCWD = 0xFFFFFF9C       # -100, as a 32-bit int
# syscalls.LOG_ROW_ALSO_HOOK: log_row took the row; run the hook function too
ALSO_HOOK = "also_hook"
# syscall_event fields newer than the first drivers penguin supports (see
# "Older drivers" above)
IDENT_FIELDS = ("tgid", "time_ns", "comm", "compat")
# verify_guest_rows: a time_ns may run ahead of the host's clock since the
# plugin started by this much (guest clock calibration, startup)
TIME_SLACK_NS = 60 * 10**9
# Syscalls that a kernel before 4.17 implements by calling another one. Not
# socketcall and ipc: their own arguments don't say what the call does.
NESTED_SYSCALLS = {
    "sys_access": "sys_faccessat", "sys_readlink": "sys_readlinkat", "sys_creat": "sys_open",
    "sys_mkdir": "sys_mkdirat", "sys_mknod": "sys_mknodat", "sys_link": "sys_linkat",
    "sys_symlink": "sys_symlinkat", "sys_rename": "sys_renameat2", "sys_renameat": "sys_renameat2",
    "sys_chmod": "sys_fchmodat", "sys_chown": "sys_fchownat", "sys_lchown": "sys_fchownat",
    "sys_chown16": "sys_chown", "sys_lchown16": "sys_lchown", "sys_fchown16": "sys_fchown",
    "sys_utimes": "sys_futimesat", "sys_oldumount": "sys_umount",
    "sys_dup2": "sys_dup3", "sys_pipe": "sys_pipe2", "sys_eventfd": "sys_eventfd2",
    "sys_signalfd": "sys_signalfd4", "sys_waitpid": "sys_wait4",
    "sys_accept": "sys_accept4", "sys_send": "sys_sendto", "sys_recv": "sys_recvfrom",
    "sys_mmap": "sys_mmap_pgoff", "sys_mips_mmap": "sys_mmap_pgoff", "sys_mips_mmap2": "sys_mmap_pgoff",
}


def is_dirfd_arg(protoname: str, argname: str) -> bool:
    """A directory fd of an *at syscall: dfd, olddfd, newdfd, from_dfd,
    to_dfd, ...; and execveat's, which is named fd."""
    return argname.endswith("dfd") or (argname == "fd" and "execveat" in protoname)


def is_nested(inner: dict, outer: dict) -> bool:
    """Whether the kernel made the call of row ``inner`` to carry out the one
    of row ``outer``, given that they are one thread's consecutive rows. The
    inner call gets all arguments of the outer one, in the same order, and
    more (faccessat's dfd). This tells a program's own dup3() apart from the
    dup2() after it, which doesn't call dup3() if both fds are the same."""
    if NESTED_SYSCALLS.get(outer["name"]) != inner["name"] or inner["retno"] != outer["retno"]:
        return False
    # 32 bits: the kernel narrows an int before it passes it on. Not the sixth
    # argument: only mmap() has one, an offset that the inner call gets in pages.
    given = iter([inner[f"arg{i}"] & 0xFFFFFFFF for i in range(6) if inner[f"arg{i}_repr"]])
    return all(outer[f"arg{i}"] & 0xFFFFFFFF in given for i in range(5) if outer[f"arg{i}_repr"])


def dirfd_path_args(protoname: str, names: List[str], types: List[str]) -> dict:
    """{dirfd index: index of the path it resolves} for each directory fd in
    a prototype: the first string argument after it (openat's filename,
    renameat's olddfd -> oldname and newdfd -> newname, symlinkat's newdfd ->
    newname, ...). A directory fd with no string after it maps to None."""
    out = {}
    for i, n in enumerate(names):
        if is_dirfd_arg(protoname, n):
            out[i] = next((j for j in range(i + 1, len(names))
                           if types[j] in ("const char *", "char *")), None)
    return out


def escape_guest_str(b: bytes, quote: str = "") -> str:
    """
    Render guest bytes for a row: valid UTF-8 is kept; C0 and C1 controls and
    DEL become ``\\t``, ``\\n``, ``\\r`` or ``\\xNN``; a backslash is doubled;
    ``quote`` (if given) gets a backslash; each byte that is not part of valid
    UTF-8 becomes ``\\xNN``. The result is the body of a valid Python string
    literal. The guest driver's put_esc() is the same function, so a guest-
    built row and a host-built one agree byte for byte.
    """
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        s = None
    if s is not None and s.isprintable() and "\\" not in s and not (quote and quote in s):
        return s
    out = []
    for ch in b.decode("utf-8", "surrogateescape"):
        o = ord(ch)
        if ch == "\\" or (quote and ch == quote):
            out.append("\\" + ch)
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif o < 0x20 or 0x7f <= o <= 0x9f:
            out.append(f"\\x{o:02x}")
        elif 0xdc80 <= o <= 0xdcff:      # a byte that is not valid UTF-8
            out.append(f"\\x{o - 0xdc00:02x}")
        else:
            out.append(ch)
    return "".join(out)


def quote_guest_str(b: bytes) -> str:
    """A string array element: escape_guest_str() in the quote Python's repr()
    would pick ('...' unless the string has ' and no ")."""
    q = '"' if b"'" in b and b'"' not in b else "'"
    return q + escape_guest_str(b, q) + q


class _ReturnRows:
    """Row logger for the return hook: like all_sys_ret, skips execve*, whose
    rows come from the enter hook."""

    def __init__(self, lg):
        self.lg = lg
        self.log_row_spec = lg.log_row_spec
        self.log_row_info = lg.log_row_info

    def log_row(self, info, args, retval, row, ident):
        if "execve" in info[0]:
            return True
        return self.lg.log_row(info, args, retval, row, ident)


class PyPandaSysLog(Plugin):
    """
    Plugin for logging system call events to the database.

    Hooks into system call return and execve/execveat entry events and records them as `Syscall` events.
    """

    class Args(PluginArgs):
        procs: Optional[List[str]] = Field(
            default=None, description="Process names to filter syscall logging to. If unset, all processes are logged."
        )
        guest_rows: bool = Field(
            default=True,
            description="Have the guest driver build each row's strings (one portal exit per "
                        "syscall) when it can; the host only inserts them.",
        )
        verify_guest_rows: bool = Field(
            default=False,
            description="Testing: build every row on the host as well and compare it with the "
                        "guest's (results in syscall_rows_verify.txt). Slower than either.",
        )

    # Names of the syscalls the guest's kernel also calls itself (see _add_row)
    inner_syscalls = frozenset()

    def __init__(self, panda) -> None:
        """
        Initialize the PyPandaSysLog plugin.

        - Sets up the output directory and database reference.
        - Loads error code mappings for the current architecture.
        - Registers hooks for syscall return and execve/execveat entry events, optionally filtered by process.

        **Parameters:**
        - `panda`: The PANDA instance.

        **Returns:** None
        """
        self.outdir = self.get_arg("outdir")
        self.DB = plugins.DB

        # PANDA/FFI Optimization
        self.ffi = panda.ffi
        self.cast = self.ffi.cast
        self.mem_read_str = plugins.mem.read_str
        self.mem_read_int = plugins.mem.read_int
        self.mem_read_ptr = plugins.mem.read_ptr
        # comm bytes -> escaped, for the guest-row path
        self._comm_cache = {}
        self.osi_get_fd = plugins.osi.get_fd_name
        self.cbs = []
        self._init_nested()

        self.ptr_size = plugins.mem.ptr_size
        self.word_mask = (1 << (8 * self.ptr_size)) - 1
        self._init_error_codes(panda)
        self._init_type_handlers()  # Pre-compile type logic
        self._init_event_fields()

        # Hook registration (Same as original)
        procs = self.get_arg("procs")
        self.monitor_enter_syscalls = [
            'execve', 'execveat', 'exit', 'exit_group', 'vfork', 'reboot', 'sigreturn', 'setcontext']
        args = {"procs": procs} if procs else {}
        self.verify_rows = self.get_arg_bool("verify_guest_rows")
        self.guest_rows = self.get_arg_bool("guest_rows", True) or self.verify_rows
        self._verify_init()
        self.enable(args)

    def enable(self, args={}):
        procs = args.get("procs", None)
        rows, ret_rows = {}, {}
        if self.guest_rows:
            # verify_guest_rows keeps the fast path: log_row parses each guest
            # row as in production, and returns ALSO_HOOK so handle_syscall
            # builds the same row on the host to compare.
            rows = {"log_row": self}
            ret_rows = {"log_row": _ReturnRows(self)}
        for proc in (procs or [None]):
            filt = {"comm_filter": proc} if proc else {}
            cb = syscalls.syscall("on_all_sys_return", read_only=True, **filt, **ret_rows)(
                self.all_sys_ret)
            self.cbs.append(cb)
            for sc in self.monitor_enter_syscalls:
                cb = syscalls.syscall(f"on_sys_{sc}_enter", read_only=True, **filt, **rows)(
                    self.sys_record_enter)
                self.cbs.append(cb)

    def disable(self):
        cbs = self.cbs
        self.cbs = []
        for cb in cbs:
            syscalls.unregister(cb)

    def _init_nested(self) -> None:
        self._held: Dict[int, dict] = {}    # tid -> row that may be a nested call's
        try:
            version = get_penguin_kernel_version(self.get_arg("conf") or {"core": {}})
        except ValueError:
            return      # unknown: rather two rows than a missing one
        if version < (4, 17):
            self.inner_syscalls = frozenset(NESTED_SYSCALLS.values())

    def _add_row(self, row: dict) -> None:
        """Log a row. One that may belong to a nested call waits for the
        thread's next row, which says whether it does: the outer call returns
        right after the inner one."""
        if self.inner_syscalls:
            tid = row["tid"]
            held = self._held.pop(tid, None)
            if held is not None and not is_nested(held, row):
                self.DB.add_event(Syscall, held)
            if row["name"] in self.inner_syscalls:
                self._held[tid] = row
                return
        self.DB.add_event(Syscall, row)

    def _init_type_handlers(self):
        """Define specialized handlers to avoid string matching in hot path"""

        # Helper to mark handlers: (function, is_generator)
        def handle_fd(argval):
            fd_name = yield from self.osi_get_fd(argval)
            if not fd_name:
                return f"{argval:#x}([???])"
            return f"{argval:#x}({escape_guest_str(fd_name.encode('latin-1'))})"

        def handle_dirfd(argval, pathval):
            """A directory fd: AT_FDCWD by name; its path only when the path
            argument is not absolute (NULL, empty or unreadable included: with
            AT_EMPTY_PATH the fd is the target). The guest's SYSCALL_LOG_DFD."""
            name = "AT_FDCWD" if argval & 0xFFFFFFFF == AT_FDCWD else f"{argval:#x}"
            if pathval:
                path = yield from self.mem_read_str(pathval)
                if (path or "")[:1] == "/":
                    return name
            fd_name = yield from self.osi_get_fd(argval)
            if not fd_name:
                return f"{name}([???])"
            return f"{name}({escape_guest_str(fd_name.encode('latin-1'))})"

        def handle_int(argval):
            return f"{argval:#x}"

        def handle_str(argval):
            if argval == 0:
                return "[NULL]"
            val = yield from self.mem_read_str(argval)
            return f'{argval:#x}("{escape_guest_str(val.encode("latin-1"), chr(34))}")'

        def handle_str_array(argval, compat):
            """compat: the event's syscall_event.compat (32-bit pointers)."""
            if argval == 0:
                return "[NULL]"
            strs, more = yield from self.read_strv(argval, compat)
            items = [quote_guest_str(s) for s in strs]
            if more:
                items.append("...")
            return f"{argval:#x}([{', '.join(items)}])"

        def handle_ptr(argval, type_name="ptr"):
            if argval == 0:
                return "[NULL]"
            return f"{argval:#x}({type_name})"

        # Map handlers to a tuple: (func, is_generator_flag)
        self.handlers = {
            'fd': (handle_fd, True),
            'dirfd': (handle_dirfd, True),
            'int': (handle_int, False),
            'str': (handle_str, True),
            'str_array': (handle_str_array, True),
            'ptr': (handle_ptr, False)
        }

        self.STRING_TYPES = frozenset({'const char *', 'char *'})
        self.PTR_TYPES = frozenset({
            'int *', 'unsigned int *', 'unsigned long *', 'uid_t *', 'gid_t *',
            'old_uid_t *', 'old_gid_t *', 'size_t *', 'off_t *', 'loff_t *',
            'u32 *', 'u64 *', 'timer_t *', 'aio_context_t *', 'unsigned *'
        })

        self.ROW_KINDS = {
            handle_fd: "SYSCALL_LOG_FD", handle_dirfd: "SYSCALL_LOG_DFD", handle_int: "SYSCALL_LOG_INT",
            handle_str: "SYSCALL_LOG_STR", handle_str_array: "SYSCALL_LOG_STRV",
            handle_ptr: "SYSCALL_LOG_PTR",
        }
        self.ARG_KEYS = tuple((f"arg{i}", f"arg{i}_repr") for i in range(6))

        # Pre-allocate the row template to avoid repeated dict growth/filling
        self.row_template = {
            "name": "", "procname": "?", "proc_id": 0, "tid": 0, "time_ns": 0, "comm": "",
            "retno": 0, "retno_repr": "0",
            "arg0": 0, "arg0_repr": "", "arg1": 0, "arg1_repr": "",
            "arg2": 0, "arg2_repr": "", "arg3": 0, "arg3_repr": "",
            "arg4": 0, "arg4_repr": "", "arg5": 0, "arg5_repr": ""
        }

    def _resolve_handler(self, ctype, name):
        """
        Returns: (handler_func, is_generator, extra_arg)
        """
        # directory fds (dfd, olddfd, ...) not paired with a path by
        # get_syscall_processors: plain fds
        if name == "fd" or name.endswith("dfd"):
            func, is_gen = self.handlers['fd']
            return func, is_gen, None

        if ctype in self.STRING_TYPES:
            func, is_gen = self.handlers['str']
            return func, is_gen, None

        if ctype == 'const char *const *':
            func, is_gen = self.handlers['str_array']
            return func, is_gen, None

        if '*' in ctype:
            display_type = "ptr"
            if 'struct' in ctype or 'union' in ctype:
                display_type = ctype.replace('const ', '').replace(' *', '')
            elif ctype in self.PTR_TYPES:
                display_type = "ptr"

            func, is_gen = self.handlers['ptr']
            return func, is_gen, display_type

        func, is_gen = self.handlers['int']
        return func, is_gen, None

    def _init_error_codes(self, panda):
        """
        Parses errno headers. Moved from global scope to init to speed up import time.
        """
        errno_resources = join(plugins.resources, "errno")

        # Helper to read file content
        def read_file(name):
            with open(join(errno_resources, name)) as f:
                return f.read()

        errno_base = read_file("errno-base.h")

        def parse_errors(content):
            mapping_name = {}
            mapping_expl = {}
            for match in ERRNO_REGEX.finditer(content):
                errname = match.group('errname').strip()
                errcode = int(match.group('errcode'))
                explanation = match.group('explanation').strip()
                mapping_name[errcode] = errname
                mapping_expl[errcode] = explanation
            return mapping_name, mapping_expl

        if panda.arch_name in ["mips", "mipsel"]:
            content = errno_base + "\n" + read_file("mips.h")
        else:
            content = errno_base + "\n" + read_file("generic.h")

        self.errcode_to_errname, self.errcode_to_explanation = parse_errors(
            content)
        # retval -> retno_repr, for the guest-row path
        self.retno_repr = {-code: f"{name}({self.errcode_to_explanation.get(code, '')})"
                           for code, name in self.errcode_to_errname.items()}

    def read_strv(self, addr, compat):
        """
        A NULL-terminated array of string pointers, as the guest reads it:
        at most STRV_MAX strings, stopping at the first NULL or unreadable
        slot; 32-bit pointers for a compat task. Returns (list of bytes,
        more), more being True when slot STRV_MAX is readable and not NULL.
        """
        size = 4 if compat else self.ptr_size
        read = self.mem_read_int if compat else self.mem_read_ptr
        strs = []
        for i in range(STRV_MAX + 1):
            p = yield from read(addr + i * size)
            if not p:
                break
            if i == STRV_MAX:
                return strs, True
            val = yield from self.mem_read_str(p)
            strs.append(val.encode("latin-1"))
        return strs, False

    def ret_repr(self, retval: int) -> str:
        """retno_repr for a retval that is not a known errno."""
        if retval < -MAX_ERRNO:
            return f"{retval & self.word_mask:#x}"
        return f"{retval:#x}"

    def comm_str(self, comm: bytes) -> str:
        c = self._comm_cache.get(comm)
        if c is None:
            c = escape_guest_str(comm.split(b"\0", 1)[0])
            if len(self._comm_cache) < 4096:
                self._comm_cache[comm] = c
        return c

    def cstr(self, x) -> str:
        if isinstance(x, str):
            return x
        return "" if x == self.ffi.NULL else self.ffi.string(x).decode()

    @functools.lru_cache(maxsize=256)
    def get_syscall_processors(self, proto):
        """
        Returns cached list of: (arg_name, handler_func, is_gen, extra_data);
        for a directory fd, extra_data is the index of its path argument
        (None if it has none) and is_gen is "dirfd"; for a string array,
        is_gen is "strv" (the handler takes the event's compat flag).
        """
        processors = []
        protoname = self.cstr(proto.name)
        names = [self.cstr(proto.names[i]) for i in range(proto.nargs)]
        types = [self.cstr(proto.types[i]) for i in range(proto.nargs)]
        dirfds = dirfd_path_args(protoname, names, types)

        for i in range(proto.nargs):
            ctype, argname = types[i], names[i]
            if i in dirfds:
                processors.append((argname, self.handlers['dirfd'][0], "dirfd", dirfds[i]))
                continue
            # Unpack the 3-item tuple from _resolve_handler
            handler, is_gen, extra = self._resolve_handler(ctype, argname)
            if handler is self.handlers['str_array'][0]:
                is_gen = "strv"
            processors.append((argname, handler, is_gen, extra))

        return protoname, processors

    # ---- guest-built rows (syscalls.syscall(log_row=self)) ----

    def log_row_spec(self, proto):
        """How the guest renders each argument: the same choices handle_syscall makes."""
        _, processors = self.get_syscall_processors(proto)
        spec = []
        for name, handler, is_gen, extra in processors:
            if is_gen == "dirfd":
                spec.append(("SYSCALL_LOG_DFD", f"{name}=", "", -1 if extra is None else extra))
                continue
            suf = f"({extra})" if extra else ""
            spec.append((self.ROW_KINDS.get(handler, "SYSCALL_LOG_UNSUPPORTED"), f"{name}=", suf))
        return spec

    def log_row_info(self, proto):
        protoname, processors = self.get_syscall_processors(proto)
        return protoname, len(processors)

    def _row_from_guest(self, info, args, retval, row: bytes, ident):
        """The dict handle_syscall would build, from a guest row and the
        event's (tgid, tid, time_ns, comm); None if the row has the wrong
        shape. Raises UnicodeDecodeError if it is not UTF-8."""
        protoname, nargs = info
        pieces = row.decode("utf-8").split("\0")
        if len(pieces) != nargs + 2:
            return None
        tgid, tid, time_ns, comm = ident
        d = {"name": protoname, "procname": pieces[0], "proc_id": tgid, "tid": tid,
             "time_ns": time_ns, "comm": self.comm_str(comm), "retno": retval,
             "retno_repr": self.retno_repr.get(retval) or pieces[-1]}
        keys = self.ARG_KEYS
        for i in range(6):
            k, kr = keys[i]
            if i < nargs:
                d[k] = args[i]
                d[kr] = pieces[i + 1]
            else:
                d[k] = 0
                d[kr] = ""
        return d

    def log_row(self, info, args, retval, row: bytes, ident):
        """Log a guest-built row. Returns False, logging nothing, for a row of
        the wrong shape; syscalls then hands the event to handle_syscall.
        With verify_guest_rows, keeps the decoded row for handle_syscall to
        compare and returns ALSO_HOOK."""
        if self.verify_rows:
            return self._verify_keep(info, args, retval, row, ident)
        d = self._row_from_guest(info, args, retval, row, ident)
        if d is None:
            return False
        self._add_row(d)
        return True

    # ---- verify_guest_rows ----
    #
    # Each event with a guest row takes the production fast path
    # (syscalls._row_event: the event and row unpacked straight from guest
    # memory, then log_row/_row_from_guest), and then handle_syscall, which
    # builds the row on the host from its own read of the event (kffi) and
    # its own rendering of every argument and procname. _verify_row compares
    # the two rows field by field. Independently of the event: tid and comm
    # against the kernel's (OSI_PROC on the current task); time_ns, which the
    # host cannot know, must be in the run window and not go backwards within
    # a thread.

    def _verify_init(self) -> None:
        self.verify_counts = {"match": 0, "mismatch": 0, "no_row": 0, "osi_checked": 0}
        self.verify_diffs: List[str] = []
        # (tid, time_ns) -> row from the guest's row, until handle_syscall runs
        self._verify_pending: Dict[Tuple[int, int], dict] = {}
        # tid -> time_ns of its last event
        self._verify_last_time: Dict[int, int] = {}
        self._verify_t0 = time.monotonic_ns()

    def _verify_keep(self, info, args, retval, row: bytes, ident):
        try:
            d = self._row_from_guest(info, args, retval, row, ident)
        except UnicodeDecodeError as e:
            d = {"row": f"not UTF-8: {e}"}
        if d is None:
            d = {"row": f"wrong number of pieces for {info!r}: {row!r}"}
        if len(self._verify_pending) > 4096:
            # events whose hook function never ran
            self._verify_pending.clear()
        self._verify_pending[(int(ident[1]), int(ident[2]))] = d
        return ALSO_HOOK

    def _verify_time(self, tid: int, t: int) -> Optional[str]:
        """None if time_ns t is plausible for thread tid, else why not."""
        last = self._verify_last_time.get(tid)
        if len(self._verify_last_time) > 65536:
            self._verify_last_time.clear()
        self._verify_last_time[tid] = t
        elapsed = time.monotonic_ns() - self._verify_t0
        window = elapsed + elapsed // 10 + TIME_SLACK_NS
        if not 0 < t <= window:
            return f"outside the run window (0, {window}]"
        if last is not None and t < last:
            return f"before this thread's previous event ({last})"
        return None

    def _verify_row(self, row_data: dict):
        """Compare the host's row with the guest's (see above). One of
        match, mismatch (any check failed) or no_row (no guest row, and the
        independent checks passed) per event."""
        tid = row_data["tid"]
        guest = self._verify_pending.pop((tid, row_data["time_ns"]), None)
        diff = {}
        why = self._verify_time(tid, row_data["time_ns"])
        if why:
            diff["time_ns"] = (row_data["time_ns"], why)
        proc = yield from plugins.osi.get_proc()
        if proc is not None:
            self.verify_counts["osi_checked"] += 1
            if int(proc.pid) != tid:
                diff["tid(osi)"] = (tid, int(proc.pid))
            comm = escape_guest_str(proc.name.encode("latin-1"))
            if comm != row_data["comm"]:
                diff["comm(osi)"] = (row_data["comm"], comm)
        if guest is not None and guest != row_data:
            diff.update({k: (row_data.get(k), guest.get(k))
                         for k in set(row_data) | set(guest) if row_data.get(k) != guest.get(k)})
        if diff:
            self.verify_counts["mismatch"] += 1
            if len(self.verify_diffs) < 200:
                src = "no guest row" if guest is None else "host, guest"
                self.verify_diffs.append(
                    f"{row_data['name']} {row_data['procname']!r} ({src}): {dict(sorted(diff.items()))!r}")
        elif guest is None:
            self.verify_counts["no_row"] += 1
        else:
            self.verify_counts["match"] += 1

    def _init_event_fields(self, fields=None) -> None:
        """Pick how handle_syscall reads tgid, time_ns, comm and compat from
        a syscall_event: directly when the driver's struct has them, else the
        fallbacks in "Older drivers" (module docstring). Decided once, from
        the ISF's syscall_event, so no event pays for the check. fields: the
        struct's field names (tests); None reads them from kffi."""
        if fields is None:
            ev_t = plugins.kffi.ffi.get_user_type("syscall_event")
            fields = ev_t.fields if ev_t else ()
        self.ident_missing = [f for f in IDENT_FIELDS if f not in fields]
        has = {f: f not in self.ident_missing for f in IDENT_FIELDS}
        self._has_compat = has["compat"]
        if self.ident_missing:
            self.logger.info("the guest driver's syscall_event lacks " + ", ".join(self.ident_missing)
                             + ": rows use fallbacks (proc_id = tid, time_ns/comm NULL)")
        if not self.ident_missing:
            self._ident = self._ident_full
            return

        def ident(syscall):
            """_ident_full for a driver without some of its fields."""
            tid = int(syscall.pid)
            return (int(syscall.tgid) if has["tgid"] else tid, tid,
                    int(syscall.time_ns) if has["time_ns"] else None,
                    bytes(syscall.comm) if has["comm"] else None)
        self._ident = ident

    @staticmethod
    def _ident_full(syscall):
        """(tgid, tid, time_ns, comm bytes) of a syscall_event, read through
        kffi (the fast path unpacks the same fields with struct)."""
        return (int(syscall.tgid), int(syscall.pid), int(syscall.time_ns), bytes(syscall.comm))

    def uninit(self) -> None:
        if self.inner_syscalls:
            for row in self._held.values():
                self.DB.add_event(Syscall, row)
            self._held.clear()
        if self.verify_rows:
            with open(join(self.outdir, "syscall_rows_verify.txt"), "w") as f:
                f.write(f"{self.verify_counts}\n")
                err = getattr(syscalls, "row_layout_error", None)
                if err:
                    # the driver has rows but this code can't read them: CI fails
                    f.write(f"error: guest log rows are off: {err}\n")
                elif not syscalls.log_rows_supported():
                    # a driver from before log rows: nothing was compared; CI skips
                    f.write("unsupported: the guest driver does not build log rows\n")
                f.write("\n".join(self.verify_diffs) + "\n")

    def sys_record_enter(self, regs, proto, syscall, *args) -> None:
        yield from self.handle_syscall(regs, proto, syscall)

    def all_sys_ret(self, regs, proto, syscall) -> None:
        """
        Callback for handling all syscall return events.

        **Parameters:**
        - `regs`: Register/context object.
        - `proto`: Syscall prototype.
        - `syscall`: Syscall object.

        Yields from `handle_syscall` to log the syscall event, except for execve.

        **Returns:** None
        """
        if "execve" not in self.cstr(proto.name):
            yield from self.handle_syscall(regs, proto, syscall)

    def handle_syscall(self, regs, proto, syscall) -> None:
        """
        Handle and log a syscall event.

        **Parameters:**
        - `regs`: Register/context object.
        - `proto`: Syscall prototype.
        - `syscall`: Syscall object.

        Extracts arguments, formats them, determines return value and error code,
        and logs the event to the database.

        **Returns:** None
        """
        # Localize lookups for speed
        cast = self.cast
        err_name_map = self.errcode_to_errname
        err_expl_map = self.errcode_to_explanation
        syscall_args = syscall.args

        # 1. Get cached processors
        protoname, processors = self.get_syscall_processors(proto)

        # 2. Fast Template Copy (Faster than creating new dict + filling blanks)
        row_data = self.row_template.copy()
        row_data["name"] = protoname
        tgid, tid, time_ns, comm = self._ident(syscall)
        row_data["proc_id"] = tgid
        row_data["tid"] = tid
        row_data["time_ns"] = time_ns
        row_data["comm"] = None if comm is None else self.comm_str(comm)
        compat = self._has_compat and bool(syscall.compat)

        # 3. Process Arguments (Hot Loop)
        raw_vals = [int(cast("target_ulong", syscall_args[i])) for i in range(len(processors))]
        for i, (name, handler, is_gen, extra) in enumerate(processors):
            raw_val = raw_vals[i]

            row_data[f"arg{i}"] = raw_val

            # Use pre-calculated flags to avoid isinstance() checks
            if is_gen == "dirfd":
                val_str = yield from handler(raw_val, None if extra is None else raw_vals[extra])
            elif is_gen == "strv":
                val_str = yield from handler(raw_val, compat)
            elif extra:
                val_str = handler(raw_val, extra)
            elif is_gen:
                val_str = yield from handler(raw_val)
            else:
                val_str = handler(raw_val)

            row_data[f"arg{i}_repr"] = f"{name}={val_str}"

        # 4. Handle Return Value
        retval = int(cast("target_long", syscall.retval))
        row_data["retno"] = retval

        # Error code lookup (Check negative retval)
        errnum = -retval
        if errnum in err_name_map:
            # Using get() on second map is safer and fast
            row_data["retno_repr"] = f"{err_name_map[errnum]}({err_expl_map.get(errnum, '')})"
        else:
            row_data["retno_repr"] = self.ret_repr(retval)

        # 5. Get Process Info (OSI)
        proc_args = yield from plugins.osi.get_args()
        if proc_args:
            row_data["procname"] = escape_guest_str(proc_args[0].encode("latin-1"))
        else:
            row_data["procname"] = "[none]"
        if self.verify_rows and not self.ident_missing:
            # (a driver without these fields builds no rows to compare)
            yield from self._verify_row(row_data)
        self._add_row(row_data)
