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
- guest_rows: Have the guest driver capture each row (default True, when the driver can).
- verify_guest_rows: Testing: build every row on the host too and compare (syscall_rows_verify.txt).
- timely: Notify the host immediately for each captured syscall row instead of batching
  notifications (default False). Applies only to this logger's hooks. Verification and
  live callbacks remain synchronous.
- ring: ``host`` (default) drains on host exits and a host timer; ``guest`` uses guest
  notifications and a guest timer (plus a host tick that only expires seq gaps). In both
  modes the host reads and acknowledges the per-CPU rings. ``off`` sends one exit per row.
- ring_size, ring_doorbell_pct, ring_timer_ms, ring_guest_timer_ms: ring tuning (see
  ``Syscalls.configure_log_ring``).
- ring_test_flags, ring_tick_us, ring_stats, ring_seqs: Testing (ring counters in log_ring.json,
  emitted rows in syscall_seq.tsv and filtered records in syscall_filtered.tsv
  (seq, tid, syscall name, reason; tab-separated, no header).
- ring_latency: Collect per-record timing in memory and write ring_latency.tsv at shutdown.

Rows
----

Each row (``syscall`` table, with ``event``) holds:

- ``procname``: the process's argv[0] (``[none]`` if it has none); ``comm``: the kernel's task name.
- ``proc_id``: the process id (tgid); ``tid``: the thread id.
- ``seq``: Global guest record sequence number, NULL for rows without a guest record.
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
from typing import Dict, List, Optional
from os.path import join
from pengutils.events import Syscall
from penguin import plugins, Plugin, PluginArgs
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
# syscall_event fields newer than the first drivers penguin supports (see
# "Older drivers" above)
IDENT_FIELDS = ("tgid", "time_ns", "comm", "compat")
# verify_guest_rows: a time_ns may run ahead of the host's clock since the
# plugin started by this much (guest clock calibration, startup)
TIME_SLACK_NS = 60 * 10**9


def is_dirfd_arg(protoname: str, argname: str) -> bool:
    """A directory fd of an *at syscall: dfd, olddfd, newdfd, from_dfd,
    to_dfd, ...; and execveat's, which is named fd."""
    return argname.endswith("dfd") or (argname == "fd" and "execveat" in protoname)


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


# record blob kinds (igloo_driver enum igloo_rec_blob)
B_PROCNAME, B_PROCNAME_NONE, B_COMM, B_STR, B_FD, B_FD_NONE, B_DFD_SKIP, B_STRV_ELEM, B_STRV_MORE = range(1, 10)
B_ARG_TASK = 0xFF


class _ReturnRows:
    """Row logger for the return hook: like all_sys_ret, skips execve*, whose
    rows come from the enter hook."""

    structured_rows = True

    def __init__(self, lg):
        self.lg = lg
        self.log_row_spec = lg.log_row_spec
        self.log_row_info = lg.log_row_info

    def log_record(self, info, rec, ret, flags, args, blobs):
        if "execve" in info[0]:
            if self.lg.ring_seqs:
                self.lg._trace_filtered_return(rec, info[0])
            return True
        return self.lg.log_record(info, rec, ret, flags, args, blobs)


class PyPandaSysLog(Plugin):
    """
    Plugin for logging system call events to the database.

    Hooks into system call return and execve/execveat entry events and records them as `Syscall` events.
    """

    structured_rows = True

    class Args(PluginArgs):
        procs: Optional[List[str]] = Field(
            default=None, description="Process names to filter syscall logging to. If unset, all processes are logged."
        )
        guest_rows: bool = Field(
            default=True,
            description="Have the guest driver capture structured records for the host to render.",
        )
        verify_guest_rows: bool = Field(
            default=False,
            description="Testing: build every row on the host as well and compare it with the "
                        "guest's (results in syscall_rows_verify.txt). Slower than either.",
        )
        timely: bool = Field(
            default=False, description="Notify the host immediately for each captured syscall row."
        )
        ring: str = Field(default="host", description="host, guest or off (see the module docs)")
        ring_size: int = Field(default=0, description="log ring bytes per CPU (0: the driver's 64 KiB)")
        ring_doorbell_pct: int = Field(default=0, description="ring fill that rings the doorbell (0: 75; >100: never)")
        ring_timer_ms: int = Field(
            default=50, gt=0,
            description="drain period in ms (positive): host timer (host mode) or guest timer and host "
                        "gap expiry tick (guest mode). It bounds how long a captured record can wait "
                        "in an idle guest, so it cannot be turned off")
        ring_guest_timer_ms: int = Field(default=0, description="host mode: also a guest timer that rings the doorbell")
        ring_test_flags: int = Field(default=0, description="testing: igloo_ring_test flags")
        ring_tick_us: int = Field(default=0, description="testing: TICK period")
        ring_stats: bool = Field(default=False, description="testing: ring counters in log_ring.json")
        ring_latency: bool = Field(default=False, description="testing: per-record timings in ring_latency.tsv")
        ring_seqs: bool = Field(default=False, description="testing: syscall_seq.tsv and syscall_filtered.tsv")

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
        self.ring_latency = self.get_arg_bool("ring_latency")
        self.ring_seqs = self.get_arg_bool("ring_seqs")
        self.ring_stats = self.get_arg_bool("ring_stats") or self.ring_seqs
        self.seq_rows: List[str] = []
        self.filtered_rows: List[str] = []
        if self.guest_rows:
            syscalls.configure_log_ring(
                mode=self.get_arg("ring") or "host", size=self.get_arg("ring_size"),
                doorbell_pct=self.get_arg("ring_doorbell_pct"),
                timer_ms=self.get_arg("ring_timer_ms"), guest_timer_ms=self.get_arg("ring_guest_timer_ms"),
                test_flags=self.get_arg("ring_test_flags"), tick_us=self.get_arg("ring_tick_us"),
                track_seqs=self.ring_seqs)
        self.enable(args)
        if self.guest_rows and self.ring_latency and syscalls.log_rows_supported():
            syscalls.log_ring.lat = []

    def enable(self, args={}):
        procs = args.get("procs", None)
        rows, ret_rows = {}, {}
        if self.guest_rows:
            from apis.delivery import observation_delivery

            rows = {"log_row": self, "log_row_fast": not self.verify_rows,
                    "delivery": observation_delivery(self.get_arg_bool("timely"))}
            ret_rows = {**rows, "log_row": _ReturnRows(self)}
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
            "name": "", "procname": "?", "proc_id": 0, "tid": 0, "time_ns": 0, "seq": None, "comm": "",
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

    # ---- guest-captured rows (syscalls.syscall(log_row=self)) ----

    def log_row_spec(self, proto):
        """What the guest captures for each argument: the same choices handle_syscall makes."""
        _, processors = self.get_syscall_processors(proto)
        spec = []
        for name, handler, is_gen, extra in processors:
            if is_gen == "dirfd":
                spec.append(("SYSCALL_LOG_DFD", -1 if extra is None else extra))
                continue
            spec.append((self.ROW_KINDS.get(handler, "SYSCALL_LOG_UNSUPPORTED"),))
        return spec

    def log_row_info(self, proto):
        return self.get_syscall_processors(proto)

    def render_record(self, info, rec, ret, flags, args, blobs):
        """The dict handle_syscall would build, from a log record."""
        protoname, processors = info
        mask = self.word_mask
        procname = "[none]"
        comm = b""
        by_arg = {}
        for arg, kind, data in blobs:
            if arg == B_ARG_TASK:
                if kind == B_PROCNAME:
                    procname = escape_guest_str(data)
                elif kind == B_COMM:
                    comm = data
            else:
                by_arg.setdefault(arg, []).append((kind, data))
        d = self.row_template.copy()
        d["name"] = protoname
        d["procname"] = procname
        d["proc_id"] = rec.tgid
        d["tid"] = rec.tid
        d["time_ns"] = rec.time_ns
        d["seq"] = rec.seq
        d["comm"] = self.comm_str(comm)
        kinds = self.ROW_KINDS
        keys = self.ARG_KEYS
        for i, (name, handler, is_gen, extra) in enumerate(processors):
            v = args[i] & mask
            k, kr = keys[i]
            d[k] = v
            bl = by_arg.get(i)
            if is_gen == "dirfd":
                nm = "AT_FDCWD" if v & 0xFFFFFFFF == AT_FDCWD else f"{v:#x}"
                bk, data = bl[0] if bl else (B_FD_NONE, b"")
                if bk == B_DFD_SKIP:
                    val = nm
                elif bk == B_FD:
                    val = f"{nm}({escape_guest_str(data)})"
                else:
                    val = f"{nm}([???])"
            else:
                kind = kinds.get(handler)
                if kind == "SYSCALL_LOG_FD":
                    if bl and bl[0][0] == B_FD:
                        val = f"{v:#x}({escape_guest_str(bl[0][1])})"
                    else:
                        val = f"{v:#x}([???])"
                elif kind == "SYSCALL_LOG_STR":
                    if v == 0:
                        val = "[NULL]"
                    else:
                        data = bl[0][1] if bl else b""
                        val = f'{v:#x}("{escape_guest_str(data, chr(34))}")'
                elif kind == "SYSCALL_LOG_STRV":
                    if v == 0:
                        val = "[NULL]"
                    else:
                        items = [quote_guest_str(data) for bk, data in (bl or ()) if bk == B_STRV_ELEM]
                        if bl and bl[-1][0] == B_STRV_MORE:
                            items.append("...")
                        val = f"{v:#x}([{', '.join(items)}])"
                elif extra:
                    val = handler(v, extra)
                else:
                    val = handler(v)
            d[kr] = f"{name}={val}"
        d["retno"] = ret
        d["retno_repr"] = self.retno_repr.get(ret) or self.ret_repr(ret)
        return d

    def log_record(self, info, rec, ret, flags, args, blobs) -> bool:
        """Log a guest-captured row."""
        d = self.render_record(info, rec, ret, flags, args, blobs)
        self.DB.add_event(Syscall, d)
        if self.ring_seqs:
            self.seq_rows.append(f"{rec.seq}\t{rec.tid}\t{d['name']}\t{d['procname']}\t"
                                 + "\t".join(d[kr] for _, kr in self.ARG_KEYS[:len(info[1])])
                                 + f"\t{d['retno_repr']}")
        return True

    def _trace_filtered_return(self, rec, name):
        self.filtered_rows.append(f"{rec.seq}\t{rec.tid}\t{name}\texecve_return\n")

    @staticmethod
    def _piggyback_bytes(syscall):
        lay = plugins.syscalls._row_layout
        if not lay or syscall.log_row_status != lay["ok"]:
            return None
        try:
            ptr = syscall.log_row
            return plugins.mem.read_bytes_panda(plugins.mem._get_cpu(), getattr(ptr, "address", ptr),
                                                syscall.log_row_len)
        except ValueError:
            return None

    def _verify_init(self) -> None:
        self.verify_counts = {"match": 0, "mismatch": 0, "no_row": 0, "osi_checked": 0}
        self.verify_diffs: List[str] = []
        # tid -> time_ns of its last event
        self._verify_last_time: Dict[int, int] = {}
        self._verify_t0 = time.monotonic_ns()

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

    def _verify_row(self, syscall, row_data):
        """Verify a synchronous piggyback via the production decoder and
        renderer, independently checking the live event's identity and time
        even when there was no guest record."""
        raw = self._piggyback_bytes(syscall)
        guest = None
        if raw is not None:
            try:
                from apis.log_ring import parse_records, decode_syscall
                rec, = parse_records(raw)
                row_data["seq"] = rec.seq  # only the record carries this
                hook, ret, name_id, flags, args, blobs = decode_syscall(rec)
                if hook != int(syscall.subscription_id):
                    raise ValueError(f"unexpected subscription {hook}")
                info = plugins.syscalls._row_info_by_id[name_id]
                if not isinstance(info, tuple):  # observer installed the spec first
                    info = self.log_row_info(info)
                guest = self.render_record(info, rec, ret, flags, args, blobs)
            except Exception as e:
                guest = {"row": repr(e)}
        tid = row_data["tid"]
        diff = {}
        why = self._verify_time(tid, row_data["time_ns"]) if row_data["time_ns"] is not None else None
        if why:
            diff["time_ns"] = (row_data["time_ns"], why)
        proc = yield from plugins.osi.get_proc()
        if proc is not None:
            self.verify_counts["osi_checked"] += 1
            if int(proc.pid) != tid:
                diff["tid(osi)"] = (tid, int(proc.pid))
            comm = escape_guest_str(proc.name.encode("latin-1"))
            if row_data["comm"] is not None and comm != row_data["comm"]:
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
        kffi (the structured record carries the same fields)."""
        return (int(syscall.tgid), int(syscall.pid), int(syscall.time_ns), bytes(syscall.comm))

    def uninit(self) -> None:
        if self.guest_rows and syscalls.log_rows_supported():
            # Only global shutdown drains the shared ring, before any uninit().
            ring = syscalls.log_ring
            if self.ring_latency:
                ring.write_latency(join(self.outdir, "ring_latency.tsv"))
            if self.ring_stats:
                ring.stats["declined"] = syscalls._row_declined_count
                ring.write_summary(join(self.outdir, "log_ring.json"))
            if self.ring_seqs:
                with open(join(self.outdir, "syscall_seq.tsv"), "w") as f:
                    f.write("\n".join(self.seq_rows) + "\n")
                with open(join(self.outdir, "syscall_filtered.tsv"), "w") as f:
                    f.writelines(self.filtered_rows)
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
        name = self.cstr(proto.name)
        if "execve" not in name:
            yield from self.handle_syscall(regs, proto, syscall)
        elif self.ring_seqs and self.guest_rows and syscalls.log_rows_supported():
            # Verification delivers a piggyback record here instead of to _ReturnRows.
            raw = self._piggyback_bytes(syscall)
            if raw is not None:
                from apis.log_ring import parse_records
                for rec in parse_records(raw):
                    self._trace_filtered_return(rec, name)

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
            yield from self._verify_row(syscall, row_data)
        self.DB.add_event(Syscall, row_data)
