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

"""

import re
from typing import List, Optional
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


class _ReturnRows:
    """Row logger for the return hook: like all_sys_ret, skips execve*, whose
    rows come from the enter hook."""

    def __init__(self, lg):
        self.lg = lg
        self.log_row_spec = lg.log_row_spec
        self.log_row_info = lg.log_row_info

    def log_row(self, info, args, retval, row):
        if "execve" in info[0]:
            return True
        return self.lg.log_row(info, args, retval, row)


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
        self.mem_read_ptr_list = plugins.mem.read_char_ptrlist
        self.osi_get_fd = plugins.osi.get_fd_name
        self.cbs = []

        self._init_error_codes(panda)
        self._init_type_handlers()  # Pre-compile type logic

        # Hook registration (Same as original)
        procs = self.get_arg("procs")
        self.monitor_enter_syscalls = [
            'execve', 'execveat', 'exit', 'exit_group', 'vfork', 'reboot', 'sigreturn', 'setcontext']
        args = {"procs": procs} if procs else {}
        self.verify_rows = self.get_arg_bool("verify_guest_rows")
        guest_rows = self.get_arg("guest_rows")
        self.guest_rows = guest_rows is None or bool(guest_rows) or self.verify_rows
        self._tuple_rows = None
        self.verify_counts = {"match": 0, "mismatch": 0, "no_row": 0}
        self.verify_diffs: List[str] = []
        self.enable(args)

    def enable(self, args={}):
        procs = args.get("procs", None)
        rows, ret_rows = {}, {}
        if self.guest_rows:
            rows = {"log_row": self, "log_row_fast": not self.verify_rows}
            ret_rows = {"log_row": _ReturnRows(self), "log_row_fast": not self.verify_rows}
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
            return f"{argval:#x}({fd_name or '[???]'})"

        def handle_int(argval):
            return f"{argval:#x}"

        def handle_str(argval):
            if argval == 0:
                return "[NULL]"
            val = yield from self.mem_read_str(argval)
            return f'{argval:#x}("{val}")'

        def handle_str_array(argval):
            if argval == 0:
                return "[NULL]"
            str_list = yield from self.mem_read_ptr_list(argval, 20)
            repr_str = ', '.join(repr(s) for s in str_list)
            return f"{argval:#x}([{repr_str}])"

        def handle_ptr(argval, type_name="ptr"):
            if argval == 0:
                return "[NULL]"
            return f"{argval:#x}({type_name})"

        # Map handlers to a tuple: (func, is_generator_flag)
        self.handlers = {
            'fd': (handle_fd, True),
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
            handle_fd: "SYSCALL_LOG_FD", handle_int: "SYSCALL_LOG_INT",
            handle_str: "SYSCALL_LOG_STR", handle_str_array: "SYSCALL_LOG_STRV",
            handle_ptr: "SYSCALL_LOG_PTR",
        }
        self.ARG_KEYS = tuple((f"arg{i}", f"arg{i}_repr") for i in range(6))

        # Pre-allocate the row template to avoid repeated dict growth/filling
        self.row_template = {
            "name": "", "procname": "?", "retno": 0, "retno_repr": "0",
            "arg0": 0, "arg0_repr": "", "arg1": 0, "arg1_repr": "",
            "arg2": 0, "arg2_repr": "", "arg3": 0, "arg3_repr": "",
            "arg4": 0, "arg4_repr": "", "arg5": 0, "arg5_repr": ""
        }

    def _resolve_handler(self, ctype, name):
        """
        Returns: (handler_func, is_generator, extra_arg)
        """
        if name == "fd":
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

    def cstr(self, x) -> str:
        if isinstance(x, str):
            return x
        return "" if x == self.ffi.NULL else self.ffi.string(x).decode()

    @functools.lru_cache(maxsize=256)
    def get_syscall_processors(self, proto):
        """
        Returns cached list of: (arg_name, handler_func, is_gen, extra_data)
        """
        processors = []
        protoname = self.cstr(proto.name)

        for i in range(proto.nargs):
            ctype = self.cstr(proto.types[i])
            argname = self.cstr(proto.names[i])
            # Unpack the 3-item tuple from _resolve_handler
            handler, is_gen, extra = self._resolve_handler(ctype, argname)
            processors.append((argname, handler, is_gen, extra))

        return protoname, processors

    # ---- guest-built rows (syscalls.syscall(log_row=self)) ----

    def log_row_spec(self, proto):
        """How the guest renders each argument: the same choices handle_syscall makes."""
        _, processors = self.get_syscall_processors(proto)
        spec = []
        for name, handler, _, extra in processors:
            suf = f"({extra})" if extra else ""
            spec.append((self.ROW_KINDS.get(handler, "SYSCALL_LOG_UNSUPPORTED"), f"{name}=", suf))
        return spec

    def log_row_info(self, proto):
        protoname, processors = self.get_syscall_processors(proto)
        return protoname, len(processors)

    def _row_from_guest(self, info, args, retval, row: bytes):
        protoname, nargs = info
        pieces = row.decode("latin-1").split("\0")
        if len(pieces) != nargs + 2:
            return None
        d = {"name": protoname, "procname": pieces[0], "retno": retval,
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

    ROW_COLUMNS = ["name", "retno", "retno_repr"] + [c for i in range(6) for c in (f"arg{i}", f"arg{i}_repr")]

    def log_row(self, info, args, retval, row: bytes) -> bool:
        """Log a guest-built row. Returns False, logging nothing, for a row of
        the wrong shape; syscalls then hands the event to handle_syscall."""
        if self._tuple_rows is None:
            cols = getattr(self.DB, "row_columns", lambda t: None)(Syscall)
            self._tuple_rows = cols == self.ROW_COLUMNS
        if self._tuple_rows:
            protoname, nargs = info
            pieces = row.decode("latin-1").split("\0")
            if len(pieces) == nargs + 2:
                vals = [protoname, retval, self.retno_repr.get(retval) or pieces[-1]]
                for i in range(6):
                    if i < nargs:
                        vals += (args[i], pieces[i + 1])
                    else:
                        vals += (0, "")
                self.DB.add_event_row(Syscall, pieces[0], 0, vals)
                return True
            return False
        d = self._row_from_guest(info, args, retval, row)
        if d is None:
            return False
        self.DB.add_event(Syscall, d)
        return True

    def _verify_row(self, syscall, proto, row_data) -> None:
        lay = plugins.syscalls._row_layout
        if not lay or syscall.log_row_status != lay["ok"]:
            self.verify_counts["no_row"] += 1
            return
        try:
            ptr = syscall.log_row
            row = plugins.mem.read_bytes_panda(plugins.mem._get_cpu(), getattr(ptr, "address", ptr),
                                               syscall.log_row_len)
        except ValueError:
            self.verify_counts["no_row"] += 1
            return
        args = tuple(int(self.cast("target_ulong", syscall.args[i])) for i in range(6))
        mine = self._row_from_guest(self.log_row_info(proto), args, row_data["retno"], row)
        want = {k: v for k, v in row_data.items() if k != "proc_id"}
        if mine == want:
            self.verify_counts["match"] += 1
            return
        self.verify_counts["mismatch"] += 1
        if len(self.verify_diffs) < 200:
            diff = {k: (want.get(k), (mine or {}).get(k)) for k in want if not mine or want.get(k) != mine.get(k)}
            self.verify_diffs.append(f"{row_data['name']} {row_data['procname']!r}: {diff!r}")

    def uninit(self) -> None:
        if self.verify_rows:
            with open(join(self.outdir, "syscall_rows_verify.txt"), "w") as f:
                f.write(f"{self.verify_counts}\n")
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

        # 3. Process Arguments (Hot Loop)
        for i, (name, handler, is_gen, extra) in enumerate(processors):
            # Casting overhead: assuming target_ulong fits in standard int logic
            raw_val = int(cast("target_ulong", syscall_args[i]))

            row_data[f"arg{i}"] = raw_val

            # Use pre-calculated flags to avoid isinstance() checks
            if extra:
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
            row_data["retno_repr"] = f"{retval:#x}"

        # 5. Get Process Info (OSI)
        proc_args = yield from plugins.osi.get_args()
        if proc_args:
            row_data["procname"] = proc_args[0]
        else:
            row_data["procname"] = "[none]"
        if self.verify_rows:
            self._verify_row(syscall, proto, row_data)
        self.DB.add_event(Syscall, row_data)
