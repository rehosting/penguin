"""Guest-built rows in the syscalls logger (pyplugins/loggers/syscalls_logger.py)
and their fast path in pyplugins/apis/syscalls.py.

With a driver that has ``syscall_hook.log_row``, the guest renders each row's
strings and the logger only splits and inserts them. These tests cover the
host half: the per-argument spec the logger sends to the guest (it must make
the same choices ``handle_syscall`` makes) and the decoding of a guest row
into the same dict ``handle_syscall`` would build. The guest half is checked
in a guest, against the host path, with ``verify_guest_rows``.
"""
import ast
import struct

import pytest
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGER = REPO_ROOT / "pyplugins" / "loggers" / "syscalls_logger.py"


class _Proto(SimpleNamespace):
    def __hash__(self):
        return id(self)


def _proto(name, args):
    return _Proto(name=name, nargs=len(args), types=[t for t, _ in args], names=[n for _, n in args])


def _module():
    lg = load_pyplugin(str(LOGGER), call_init=False).plugin
    return SimpleNamespace(**type(lg).__init__.__globals__)


def _logger(tmp_path):
    lp = load_pyplugin(str(LOGGER), outdir=tmp_path, call_init=False)
    lg = lp.plugin
    lg._init_type_handlers()
    lg.errcode_to_errname = {2: "ENOENT", 9: "EBADF"}
    lg.errcode_to_explanation = {2: "No such file or directory", 9: "Bad file number"}
    lg.retno_repr = {-c: f"{n}({lg.errcode_to_explanation[c]})" for c, n in lg.errcode_to_errname.items()}
    lg.word_mask = 0xFFFFFFFF
    lg._comm_cache = {}
    lg.verify_rows = False
    lg._verify_init()
    lg._init_event_fields(_NEW_EVENT + _OLD_EVENT)
    return lp, lg


# syscall_event fields: a driver from before log rows (v0.0.127) has _OLD_EVENT
_OLD_EVENT = ("args", "pc", "hook", "retval", "pid", "create_time", "argc", "skip_syscall", "syscall_name")
_NEW_EVENT = ("time_ns", "tgid", "comm", "compat", "log_row", "log_row_len", "log_row_status")


_IDENT = (41, 42, 123456789, b"sl_bench\0\0\0\0\0\0\0\0")


def test_spec_matches_handler_choice(tmp_path):
    _, lg = _logger(tmp_path)
    p = _proto("sys_newfstatat", [("int", "dfd"), ("const char *", "filename"),
                                  ("struct stat *", "statbuf"), ("int", "flag")])
    assert lg.log_row_spec(p) == [
        ("SYSCALL_LOG_DFD", "dfd=", "", 1),
        ("SYSCALL_LOG_STR", "filename=", ""),
        ("SYSCALL_LOG_PTR", "statbuf=", "(struct stat)"),
        ("SYSCALL_LOG_INT", "flag=", ""),
    ]
    p = _proto("sys_execve", [("const char *", "filename"), ("const char *const *", "argv"),
                              ("const char *const *", "envp")])
    assert [k for k, _, _ in lg.log_row_spec(p)] == ["SYSCALL_LOG_STR", "SYSCALL_LOG_STRV", "SYSCALL_LOG_STRV"]
    p = _proto("sys_read", [("unsigned int", "fd"), ("char *", "buf"), ("size_t", "count")])
    assert lg.log_row_spec(p)[0] == ("SYSCALL_LOG_FD", "fd=", "")
    assert lg.log_row_spec(_proto("sys_x", [("u32 *", "p")])) == [("SYSCALL_LOG_PTR", "p=", "(ptr)")]
    assert lg.log_row_info(p) == ("sys_read", 3)


def test_dfd_args_are_fds(tmp_path):
    _, lg = _logger(tmp_path)
    for n in ("dfd", "olddfd", "newdfd", "from_dfd", "to_dfd"):
        assert lg.log_row_spec(_proto("sys_x", [("int", n)]))[0] == ("SYSCALL_LOG_DFD", f"{n}=", "", -1)
    assert lg.log_row_spec(_proto("sys_x", [("int", "fd")]))[0][0] == "SYSCALL_LOG_FD"
    assert lg.log_row_spec(_proto("sys_x", [("int", "fdx")]))[0][0] == "SYSCALL_LOG_INT"


_S, _I, _P = "const char *", "int", "struct stat *"

# (name, [(type, argname)], {dirfd index: path index})
_AT_SYSCALLS = [
    ("sys_openat", [(_I, "dfd"), (_S, "filename"), (_I, "flags"), (_I, "mode")], {0: 1}),
    ("sys_openat2", [(_I, "dfd"), (_S, "filename"), ("struct open_how *", "how"), (_I, "usize")], {0: 1}),
    ("sys_mkdirat", [(_I, "dfd"), (_S, "pathname"), (_I, "mode")], {0: 1}),
    ("sys_unlinkat", [(_I, "dfd"), (_S, "pathname"), (_I, "flag")], {0: 1}),
    ("sys_renameat", [(_I, "olddfd"), (_S, "oldname"), (_I, "newdfd"), (_S, "newname")], {0: 1, 2: 3}),
    ("sys_renameat2", [(_I, "olddfd"), (_S, "oldname"), (_I, "newdfd"), (_S, "newname"),
                       (_I, "flags")], {0: 1, 2: 3}),
    ("sys_linkat", [(_I, "olddfd"), (_S, "oldname"), (_I, "newdfd"), (_S, "newname"),
                    (_I, "flags")], {0: 1, 2: 3}),
    ("sys_symlinkat", [(_S, "oldname"), (_I, "newdfd"), (_S, "newname")], {1: 2}),
    ("sys_fchmodat", [(_I, "dfd"), (_S, "filename"), (_I, "mode")], {0: 1}),
    ("sys_fchmodat2", [(_I, "dfd"), (_S, "filename"), (_I, "mode"), (_I, "flags")], {0: 1}),
    ("sys_fchownat", [(_I, "dfd"), (_S, "filename"), (_I, "user"), (_I, "group"), (_I, "flag")], {0: 1}),
    ("sys_faccessat", [(_I, "dfd"), (_S, "filename"), (_I, "mode")], {0: 1}),
    ("sys_faccessat2", [(_I, "dfd"), (_S, "filename"), (_I, "mode"), (_I, "flags")], {0: 1}),
    ("sys_newfstatat", [(_I, "dfd"), (_S, "filename"), (_P, "statbuf"), (_I, "flag")], {0: 1}),
    ("sys_fstatat64", [(_I, "dfd"), (_S, "filename"), ("struct stat64 *", "statbuf"), (_I, "flag")], {0: 1}),
    ("sys_statx", [(_I, "dfd"), (_S, "filename"), (_I, "flags"), (_I, "mask"),
                   ("struct statx *", "buffer")], {0: 1}),
    ("sys_utimensat", [(_I, "dfd"), (_S, "filename"), ("struct __kernel_timespec *", "utimes"),
                       (_I, "flags")], {0: 1}),
    ("sys_futimesat", [(_I, "dfd"), (_S, "filename"), ("struct timeval *", "utimes")], {0: 1}),
    ("sys_readlinkat", [(_I, "dfd"), (_S, "pathname"), ("char *", "buf"), (_I, "bufsiz")], {0: 1}),
    ("sys_mknodat", [(_I, "dfd"), (_S, "filename"), (_I, "mode"), (_I, "dev")], {0: 1}),
    ("sys_execveat", [(_I, "fd"), (_S, "filename"), ("const char *const *", "argv"),
                      ("const char *const *", "envp"), (_I, "flags")], {0: 1}),
    ("sys_open_tree", [(_I, "dfd"), (_S, "filename"), (_I, "flags")], {0: 1}),
    ("sys_move_mount", [(_I, "from_dfd"), (_S, "from_pathname"), (_I, "to_dfd"),
                        (_S, "to_pathname"), (_I, "flags")], {0: 1, 2: 3}),
    ("sys_name_to_handle_at", [(_I, "dfd"), (_S, "name"), ("struct file_handle *", "handle"),
                               ("void *", "mnt_id"), (_I, "flag")], {0: 1}),
    ("sys_fanotify_mark", [(_I, "fanotify_fd"), (_I, "flags"), (_I, "mask"), (_I, "dfd"),
                           (_S, "pathname")], {3: 4}),
    ("sys_mount_setattr", [(_I, "dfd"), (_S, "path"), (_I, "flags"),
                           ("struct mount_attr *", "uattr"), (_I, "usize")], {0: 1}),
    ("sys_fspick", [(_I, "dfd"), (_S, "path"), (_I, "flags")], {0: 1}),
    ("sys_setxattrat", [(_I, "dfd"), (_S, "pathname"), (_I, "at_flags"), (_S, "name"),
                        ("struct xattr_args *", "uargs"), (_I, "usize")], {0: 1}),
    # an fd with a string after it that is not a dirfd: not paired
    ("sys_fsetxattr", [(_I, "fd"), (_S, "name"), ("const void *", "value"), (_I, "size"),
                       (_I, "flags")], {}),
    ("sys_inotify_add_watch", [(_I, "fd"), (_S, "pathname"), (_I, "mask")], {}),
]


@pytest.mark.parametrize("name, args, pairs", _AT_SYSCALLS, ids=[a[0] for a in _AT_SYSCALLS])
def test_dirfd_pairs_with_its_path(tmp_path, name, args, pairs):
    mod = _module()
    names, types = [n for _, n in args], [t for t, _ in args]
    assert mod.dirfd_path_args(name, names, types) == pairs
    _, lg = _logger(tmp_path)
    spec = lg.log_row_spec(_proto(name, args))
    for i, (kind, pre, suf, *rest) in enumerate(spec):
        if i in pairs:
            assert (kind, rest) == ("SYSCALL_LOG_DFD", [pairs[i]])
        else:
            assert kind != "SYSCALL_LOG_DFD" and not rest


def _dirfd_logger(tmp_path, strs, fds):
    _, lg = _logger(tmp_path)
    lg.mem_read_str = _gen(lambda a: strs.get(a, ""))
    lg.osi_get_fd = _gen(lambda fd: fds.get(fd & 0xFFFFFFFF))
    return lg


@pytest.mark.parametrize("dfd, path, want", [
    (0xFFFFFF9C, 0x10, "AT_FDCWD"),                      # absolute: no lookup
    (0xFFFFFFFFFFFFFF9C, 0x10, "AT_FDCWD"),              # sign-extended on a 64-bit guest
    (0xFFFFFF9C, 0x20, "AT_FDCWD(/root)"),               # relative: the cwd
    (0xFFFFFF9C, 0x30, "AT_FDCWD(/root)"),               # empty (AT_EMPTY_PATH)
    (0xFFFFFF9C, 0, "AT_FDCWD(/root)"),                  # NULL
    (0xFFFFFF9C, 0x40, "AT_FDCWD(/root)"),               # unreadable
    (0xFFFFFF9C, None, "AT_FDCWD(/root)"),               # no path argument
    (3, 0x10, "0x3"),
    (3, 0x20, "0x3(/etc)"),
    (3, 0x30, "0x3(/etc)"),
    (3, 0, "0x3(/etc)"),
    (5, 0x20, "0x5([???])"),
    (0xFFFFFFF7, 0x20, "0xfffffff7([???])"),             # a bad fd
])
def test_dirfd_rendering(tmp_path, dfd, path, want):
    lg = _dirfd_logger(tmp_path, {0x10: "/etc/passwd", 0x20: "passwd", 0x30: ""},
                       {0xFFFFFF9C: "/root", 3: "/etc"})
    assert _run(lg.handlers["dirfd"][0](dfd, path)) == want


def test_dirfd_absolute_path_does_no_lookup(tmp_path):
    lg = _dirfd_logger(tmp_path, {0x10: "/etc/passwd"}, {})
    looked = []
    lg.osi_get_fd = _gen(lambda fd: looked.append(fd))
    assert _run(lg.handlers["dirfd"][0](3, 0x10)) == "0x3"
    assert looked == []


def test_handle_syscall_renders_dirfd_from_its_path_arg(tmp_path):
    """handle_syscall passes each dirfd its own path argument: renameat's
    olddfd gets oldname, newdfd gets newname."""
    lp, lg = _logger(tmp_path)
    strs, fds = {0x10: "/abs", 0x20: "rel"}, {0xFFFFFF9C: "/root", 3: "/etc"}
    lg.mem_read_str = _gen(lambda a: strs.get(a, ""))
    lg.osi_get_fd = _gen(lambda fd: fds.get(fd & 0xFFFFFFFF))
    lg.DB = _DB()
    lg.cast = lambda t, v: v
    lp.manager.osi = SimpleNamespace(get_args=_gen(lambda: ["mv"]))
    p = _proto("sys_renameat", [("int", "olddfd"), ("const char *", "oldname"),
                                ("int", "newdfd"), ("const char *", "newname")])
    sc = SimpleNamespace(args=[0xFFFFFF9C, 0x10, 3, 0x20, 0, 0], retval=0, tgid=1, pid=1, time_ns=0,
                         comm=b"mv\0", compat=0)
    lg.verify_rows = False
    _run(lg.handle_syscall(None, p, sc))
    (d,) = lg.DB.rows
    assert [d[f"arg{i}_repr"] for i in range(4)] == [
        "olddfd=AT_FDCWD", 'oldname=0x10("/abs")', "newdfd=0x3(/etc)", 'newname=0x20("rel")']


def test_guest_row_decodes_like_the_host_row(tmp_path):
    _, lg = _logger(tmp_path)
    row = "sl_bench\0fd=0x3(/tmp/é)\0buf=0x1000(\"hi\")\0count=0x40\0-0x2".encode()
    d = lg._row_from_guest(("sys_read", 3), (3, 0x1000, 0x40, 0, 0, 0), -2, row, _IDENT)
    assert d == {
        "name": "sys_read", "procname": "sl_bench", "retno": -2,
        "proc_id": 41, "tid": 42, "time_ns": 123456789, "comm": "sl_bench",
        "retno_repr": "ENOENT(No such file or directory)",
        "arg0": 3, "arg0_repr": "fd=0x3(/tmp/é)",
        "arg1": 0x1000, "arg1_repr": 'buf=0x1000("hi")',
        "arg2": 0x40, "arg2_repr": "count=0x40",
        "arg3": 0, "arg3_repr": "", "arg4": 0, "arg4_repr": "", "arg5": 0, "arg5_repr": "",
    }
    # the host-built row has the same keys
    assert set(d) == set(lg.row_template)
    # not an errno: the guest's hex stands
    d = lg._row_from_guest(("sys_read", 3), (3, 0, 0, 0, 0, 0), -0x1234, row[:-4] + b"-0x1234", _IDENT)
    assert d["retno_repr"] == "-0x1234"
    # wrong number of pieces: refused, not misaligned
    assert lg._row_from_guest(("sys_read", 3), (0,) * 6, 0, b"a\0b", _IDENT) is None


def test_guest_row_that_is_not_utf8_is_refused(tmp_path):
    """The guest escapes every string, so a row that is not UTF-8 is broken:
    log_row raises, and syscalls hands the event to the host path."""
    _, lg = _logger(tmp_path)
    lg.DB = _DB()
    with pytest.raises(UnicodeDecodeError):
        lg.log_row(("sys_read", 3), (0,) * 6, 0, b"p\xe9\0fd=0x3\0b=0x1\0c=0x1\0-0x2", _IDENT)
    assert lg.DB.rows == []


@pytest.mark.parametrize("raw, quote, want", [
    (b"plain /path", "", "plain /path"),
    (b"a\\b", "", "a\\\\b"),
    (b'say "hi"', '"', 'say \\"hi\\"'),
    (b'say "hi"', "", 'say "hi"'),
    (b"t\tn\nr\r\x01\x1b\x7f", "", "t\\tn\\nr\\r\\x01\\x1b\\x7f"),
    ("é/日本/🐧".encode(), '"', "é/日本/🐧"),
    (b"latin\xe9", "", "latin\\xe9"),               # not UTF-8: the byte
    (b"\xc2\x85", "", "\\x85"),                       # U+0085, a C1 control
    ("\u00ad\u2028".encode(), "", "\u00ad\u2028"),   # kept: only controls are escaped
    (b"\xed\xa0\x80", "", "\\xed\\xa0\\x80"),             # a surrogate is not UTF-8
    (b"\xe2\x82(", "", "\\xe2\\x82("),                  # truncated sequence
    (b"\xc0\xaf", "", "\\xc0\\xaf"),                     # overlong
    (b"\xf4\x90\x80\x80", "", "\\xf4\\x90\\x80\\x80"),       # past U+10FFFF
])
def test_escape_guest_str(raw, quote, want):
    mod = _module()
    assert mod.escape_guest_str(raw, quote) == want


def test_quoted_strings_are_python_literals():
    mod = _module()
    for raw in (b"ls", b"it's", b'a"b', b"both ' and \"", "日本\n".encode(), b"\\x41"):
        q = mod.quote_guest_str(raw)
        assert ast.literal_eval(q) == raw.decode()
    assert mod.quote_guest_str(b"it's") == '"it\'s"'
    assert mod.quote_guest_str(b"both ' and \"") == "'both \\' and \"'"
    # an undecodable byte reads back as the code point of the same value
    assert ast.literal_eval(mod.quote_guest_str(b"\xff")) == "\xff"


def _run(gen):
    try:
        while True:
            next(gen)
    except StopIteration as e:
        return e.value


def _gen(fn):
    def g(*a, **k):
        return fn(*a, **k)
        yield  # noqa: unreachable; makes this a generator
    return g


def _ygen(fn):
    """Like _gen, but yields once first (a portal round trip)."""
    def g(*a, **k):
        yield None
        return fn(*a, **k)
    return g


def _strv_logger(tmp_path, words, ptr_size, nptrs):
    """A logger whose mem has an array of nptrs pointers at 0x100, each to a
    string, 0 after them."""
    _, lg = _logger(tmp_path)
    lg.ptr_size = ptr_size
    strs = {0x1000 + i * 0x10: f"a{i}" for i in range(nptrs)}
    ptrs = {0x100 + i * words: 0x1000 + i * 0x10 for i in range(nptrs)}
    lg.mem_read_ptr = _gen(lambda a: ptrs.get(a, 0) if ptr_size == words else 0xdead)
    lg.mem_read_int = _gen(lambda a: ptrs.get(a, 0))
    lg.mem_read_str = _gen(lambda a: strs[a])
    return lg


def test_strv_marks_truncation(tmp_path):
    lg = _strv_logger(tmp_path, 8, 8, 21)
    strs, more = _run(lg.read_strv(0x100, False))
    assert len(strs) == 20 and more
    out = _run(lg.handlers["str_array"][0](0x100, False))
    assert out.endswith("'a19', ...])") and out.startswith("0x100(['a0', ")
    lg = _strv_logger(tmp_path, 8, 8, 20)
    strs, more = _run(lg.read_strv(0x100, False))
    assert len(strs) == 20 and not more
    assert _run(lg.handlers["str_array"][0](0x100, False)).endswith("'a19'])")


def test_strv_compat_reads_32bit_pointers(tmp_path):
    """A compat task on a 64-bit guest: argv holds 32-bit pointers."""
    lg = _strv_logger(tmp_path, 4, 8, 3)
    assert _run(lg.read_strv(0x100, True)) == ([b"a0", b"a1", b"a2"], False)
    assert _run(lg.handlers["str_array"][0](0x100, True)) == "0x100(['a0', 'a1', 'a2'])"


def test_handle_syscall_passes_each_events_compat(tmp_path):
    """compat comes from the event being rendered, not from shared state: a
    compat event's argv is read as 32-bit pointers, the next event's not,
    even when the two interleave across yields."""
    lp, lg = _logger(tmp_path)
    lg.ptr_size = 8
    strs = {0x50: "/bin/sh", 0x1000: "a0", 0x1010: "a1"}
    p32 = {0x100: 0x1000, 0x104: 0x1010}          # the compat event's argv
    p64 = {0x200: 0x1000, 0x208: 0x1010}          # the 64-bit event's
    lg.mem_read_int = _ygen(lambda a: p32.get(a, 0))
    lg.mem_read_ptr = _ygen(lambda a: p64.get(a, 0))
    lg.mem_read_str = _ygen(lambda a: strs[a])
    lg.DB = _DB()
    lg.cast = lambda t, v: v
    lp.manager.osi = SimpleNamespace(get_args=_gen(lambda: ["sh"]))
    p = _proto("sys_execve", [("const char *", "filename"), ("const char *const *", "argv"),
                              ("const char *const *", "envp")])

    def ev(compat, argv, t):
        return SimpleNamespace(args=[0x50, argv, 0, 0, 0, 0], retval=0, tgid=1, pid=1, time_ns=t,
                               comm=b"sh\0", compat=compat)
    a = lg.handle_syscall(None, p, ev(1, 0x100, 1))
    b = lg.handle_syscall(None, p, ev(0, 0x200, 2))
    next(a)          # the compat event, suspended reading its filename
    next(b)          # the 64-bit event starts meanwhile
    _run(a)
    _run(b)
    assert [d["arg1_repr"] for d in lg.DB.rows] == [
        "argv=0x100(['a0', 'a1'])", "argv=0x200(['a0', 'a1'])"]


def test_str_and_fd_args_are_escaped(tmp_path):
    _, lg = _logger(tmp_path)
    lg.mem_read_str = _gen(lambda a: 'x"y\n\xc3\xa9')      # latin-1 decoded, as mem returns it
    assert _run(lg.handlers["str"][0](0x10)) == '0x10("x\\"y\\né")'
    lg.osi_get_fd = _gen(lambda fd: "/tmp/\xe6\x97\xa5\x01" if fd == 3 else None)
    assert _run(lg.handlers["fd"][0](3)) == "0x3(/tmp/日\\x01)"
    assert _run(lg.handlers["fd"][0](4)) == "0x4([???])"


def test_ret_repr_unsigned_below_errno_range(tmp_path):
    _, lg = _logger(tmp_path)
    assert lg.ret_repr(-0x123) == "-0x123"          # an error code without a name
    assert lg.ret_repr(-0x1234) == "0xffffedcc"
    assert lg.ret_repr(-4095) == "-0xfff"
    assert lg.ret_repr(-4096) == "0xfffff000"
    assert lg.ret_repr(-0x7fe00000) == "0x80200000"      # a 32-bit mmap address
    lg.word_mask = (1 << 64) - 1
    assert lg.ret_repr(-4096) == "0xfffffffffffff000"
    assert lg.ret_repr(5) == "0x5"


def test_return_rows_skip_execve(tmp_path):
    _, lg = _logger(tmp_path)
    seen = []
    lg.log_row = lambda info, args, retval, row, ident: seen.append(info[0])
    rr = type(lg).__init__.__globals__["_ReturnRows"](lg)
    rr.log_row(("sys_execve", 3), (0,) * 6, 0, b"", _IDENT)
    rr.log_row(("sys_read", 3), (0,) * 6, 0, b"", _IDENT)
    assert seen == ["sys_read"]


class _DB:
    def __init__(self):
        self.rows = []

    def add_event(self, cls, d):
        self.rows.append(d)


def test_log_row_declines_a_malformed_row(tmp_path):
    """A row of the wrong shape is not logged, and log_row says so (False),
    so syscalls can use the host path."""
    _, lg = _logger(tmp_path)
    good = b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2"
    lg.DB = _DB()
    assert lg.log_row(("sys_read", 3), (3, 0x10, 1, 0, 0, 0), -2, b"p\0fd=0x3", _IDENT) is False
    assert lg.DB.rows == []
    assert lg.log_row(("sys_read", 3), (3, 0x10, 1, 0, 0, 0), -2, good, _IDENT) is True
    assert len(lg.DB.rows) == 1 and lg.DB.rows[0]["proc_id"] == 41
    rr = type(lg).__init__.__globals__["_ReturnRows"](lg)
    assert rr.log_row(("sys_read", 3), (0,) * 6, 0, b"x", _IDENT) is False
    assert rr.log_row(("sys_execve", 3), (0,) * 6, 0, b"x", _IDENT) is True


# --- syscalls._row_event: a declined or failing row takes the host path ----- #

_EV = struct.Struct("<QI16sQI6QqQIQ16s")
_EV_ADDR, _ROW_ADDR = 0x1000, 0x2000


class _Mem:
    def __init__(self, ev, row):
        self.data = {_EV_ADDR: ev, _ROW_ADDR: row}

    def read_bytes_panda(self, cpu, addr, size):
        return self.data[addr][:size]


class _Portal:
    _pending_interrupts = set()


class _Log:
    def __init__(self):
        self.msgs = []

    def warning(self, msg, *a, **k):
        self.msgs.append(msg)

    error = warning


def _row_syscalls(igloo_ko_isf, rl, name=b"sys_read"):
    from penguin.testing import load_module
    mod, mgr = load_module(str(REPO_ROOT / "pyplugins" / "apis" / "syscalls.py"), real_isf=igloo_ko_isf)
    s = mod.Syscalls.__new__(mod.Syscalls)
    s.logger = _Log()
    s.panda = SimpleNamespace(arch=SimpleNamespace(
        get_reg=lambda cpu, reg: 0,
        get_arg=lambda cpu, n, convention=None: _EV_ADDR,
        call_conventions={"syscall": ["r0"] * 6}))
    s._row_layout = {
        "ev": _EV, "size": _EV.size, "ok": 1, "conv": ["r0"] * 6,
        "idx": {"hook": 0, "log_row_status": 1, "syscall_name": 2, "log_row": 3,
                "log_row_len": 4, "args": 5, "retval": 11, "pid": 12, "tgid": 13,
                "time_ns": 14, "comm": 15},
    }
    s._row_fast = {0x77: rl}
    s._row_info = {b"sys_read": ("sys_read", 3)}
    s._row_declined_count = 0
    s._row_declined_names = set()
    s._ev_raw = None
    row = b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2"
    # syscall_name: NUL then stale bytes (as an unpadded strncpy leaves it)
    ev = _EV.pack(0x77, 1, name + b"\0\xaa\xbb", _ROW_ADDR, len(row), 3, 0x10, 1, 0, 0, 0, -2,
                  42, 41, 123456789, b"sl_bench")
    mgr.mem = _Mem(ev, row)
    mgr.portal = _Portal()
    return s


class _RL:
    def __init__(self, result):
        self.result, self.calls = result, []

    def log_row(self, info, args, retval, row, ident):
        self.calls.append((info, tuple(args), retval, row, ident))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_row_event_uses_a_good_row(igloo_ko_isf):
    rl = _RL(True)
    s = _row_syscalls(igloo_ko_isf, rl)
    assert s._row_event(0) is True
    assert s._ev_raw is None           # consumed: nothing passed on
    # the name is keyed up to its NUL, whatever follows it
    assert rl.calls == [(("sys_read", 3), (3, 0x10, 1, 0, 0, 0), -2,
                         b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2", _IDENT)]
    assert s._row_declined_count == 0


def test_row_event_declined_row_falls_back(igloo_ko_isf):
    s = _row_syscalls(igloo_ko_isf, _RL(False))
    assert s._row_event(0) is False and s._row_event(0) is False
    assert s._row_declined_count == 2
    assert len(s.logger.msgs) == 1     # warned once per name
    # the event read is handed to _syscall_event, not read again
    cpu, addr, raw = s._ev_raw
    assert (cpu, addr) == (0, _EV_ADDR) and _EV.unpack_from(raw)[0] == 0x77


def test_row_event_other_hooks_reuse_the_read(igloo_ko_isf):
    s = _row_syscalls(igloo_ko_isf, _RL(True))
    s._row_fast = {0x99: _RL(True)}    # an event for another plugin's hook
    assert s._row_event(0) is False
    assert s._ev_raw[:2] == (0, _EV_ADDR)


def test_row_event_failing_row_logger_falls_back(igloo_ko_isf):
    s = _row_syscalls(igloo_ko_isf, _RL(RuntimeError("boom")))
    assert s._row_event(0) is False
    assert s._row_declined_count == 1
    assert "boom" in s.logger.msgs[0]


# --- guest_rows is a bool argument (get_arg_bool) ---------------------------- #

@pytest.mark.parametrize("args, want", [
    ({}, True), ({"guest_rows": True}, True), ({"guest_rows": "false"}, False),
    ({"guest_rows": False}, False), ({"guest_rows": "false", "verify_guest_rows": "true"}, True),
])
def test_guest_rows_arg(tmp_path, monkeypatch, args, want):
    lp = load_pyplugin(str(LOGGER), args=args, outdir=tmp_path, call_init=False,
                       doubles={"mem": SimpleNamespace(read_str=None, read_int=None, read_ptr=None,
                                                       ptr_size=4)})
    lg = lp.plugin
    cls = type(lg)
    monkeypatch.setattr(cls, "_init_error_codes", lambda self, panda: None)
    monkeypatch.setattr(cls, "_init_event_fields", lambda self: None)
    seen = []
    monkeypatch.setattr(cls, "enable", lambda self, a: seen.append(self.guest_rows))
    cls.__init__(lg, SimpleNamespace(ffi=SimpleNamespace(cast=None)))
    assert lg.guest_rows is want and seen == [want]


# --- verify_guest_rows: the fast path's row against the host's --------------- #

def _verify_logger(tmp_path, osi_proc=None):
    lp, lg = _logger(tmp_path)
    lg.verify_rows = True
    lg._verify_init()
    lg._verify_t0 -= 10 * 10**9          # the run started 10 s ago
    lg.DB = _DB()
    lg.cast = lambda t, v: v
    lg.mem_read_str = _gen(lambda a: {0x1000: "hi"}.get(a, ""))
    lg.osi_get_fd = _gen(lambda fd: "/tmp/x" if fd == 3 else None)
    proc = osi_proc if osi_proc is not None else SimpleNamespace(pid=42, name="sl_bench")
    lp.manager.osi = SimpleNamespace(get_args=_gen(lambda: ["sl_bench"]),
                                     get_proc=_gen(lambda: proc))
    return lp, lg


_READ = _proto("sys_read", [("unsigned int", "fd"), ("char *", "buf"), ("size_t", "count")])
_READ_ROW = 'sl_bench\0fd=0x3(/tmp/x)\0buf=0x1000("hi")\0count=0x40\0-0x2'.encode()


def _sce(time_ns=123456789, comm=b"sl_bench\0\0\0\0\0\0\0\0", tid=42, args=(3, 0x1000, 0x40)):
    return SimpleNamespace(args=list(args) + [0] * (6 - len(args)), retval=-2, tgid=41, pid=tid,
                           time_ns=time_ns, comm=comm, compat=0)


def _event(lg, row=_READ_ROW, ident=_IDENT, sce=None, args=(3, 0x1000, 0x40, 0, 0, 0)):
    """One event as syscalls runs it under verify: the fast path's log_row,
    then (as it returns ALSO_HOOK) handle_syscall."""
    if row is not None:
        assert lg.log_row(("sys_read", 3), args, -2, row, ident) == "also_hook"
        assert lg.DB.rows == [] or len(lg.DB.rows) == lg._n_events
    _run(lg.handle_syscall(None, _READ, sce or _sce()))
    lg._n_events = len(lg.DB.rows)


def test_verify_takes_the_fast_path_and_matches(tmp_path):
    _, lg = _verify_logger(tmp_path)
    lg._n_events = 0
    _event(lg)
    assert lg.verify_counts == {"match": 1, "mismatch": 0, "no_row": 0, "osi_checked": 1}
    assert len(lg.DB.rows) == 1          # logged once, by the host path
    assert lg._verify_pending == {}


def test_verify_compares_every_field_of_the_guest_row(tmp_path):
    _, lg = _verify_logger(tmp_path)
    lg._n_events = 0
    # the fast path decoded tgid, comm and an argument differently from kffi
    _event(lg, ident=(40, 42, 123456789, b"sl_bencX\0"), args=(3, 0x1001, 0x40, 0, 0, 0))
    assert lg.verify_counts["mismatch"] == 1
    (d,) = lg.verify_diffs
    for k in ("proc_id", "comm", "arg1"):
        assert f"'{k}'" in d
    # a guest rendering that differs
    _event(lg, row=_READ_ROW.replace(b"/tmp/x", b"/tmp/y"), sce=_sce(time_ns=123456790),
           ident=(41, 42, 123456790, _IDENT[3]))
    assert lg.verify_counts["mismatch"] == 2 and "arg0_repr" in lg.verify_diffs[1]
    # a row that is not UTF-8 or has the wrong shape is a mismatch, not a fallback
    _event(lg, row=b"p\xe9\0a\0b\0c\0-0x2", sce=_sce(time_ns=123456791),
           ident=(41, 42, 123456791, _IDENT[3]))
    _event(lg, row=b"p\0a", sce=_sce(time_ns=123456792), ident=(41, 42, 123456792, _IDENT[3]))
    assert lg.verify_counts["mismatch"] == 4
    assert "not UTF-8" in lg.verify_diffs[2] and "wrong number of pieces" in lg.verify_diffs[3]


def test_verify_counts_events_without_a_guest_row(tmp_path):
    _, lg = _verify_logger(tmp_path)
    lg._n_events = 0
    _event(lg, row=None)
    assert lg.verify_counts == {"match": 0, "mismatch": 0, "no_row": 1, "osi_checked": 1}


def test_verify_checks_tid_and_comm_against_the_kernel(tmp_path):
    _, lg = _verify_logger(tmp_path, osi_proc=SimpleNamespace(pid=43, name="other"))
    lg._n_events = 0
    _event(lg, row=None)
    assert lg.verify_counts["mismatch"] == 1
    assert "tid(osi)" in lg.verify_diffs[0] and "comm(osi)" in lg.verify_diffs[0]


@pytest.mark.parametrize("times, bad", [
    ((5, 6, 6), None),
    ((6, 5), "before this thread's previous event"),
    ((0,), "outside the run window"),
    ((10**15,), "outside the run window"),
])
def test_verify_sanity_checks_time_ns(tmp_path, times, bad):
    _, lg = _verify_logger(tmp_path)
    lg._n_events = 0
    for t in times:
        _event(lg, sce=_sce(time_ns=t), ident=(41, 42, t, _IDENT[3]))
    if bad is None:
        assert lg.verify_counts["match"] == len(times)
    else:
        assert lg.verify_counts["mismatch"] == 1 and bad in lg.verify_diffs[0]


def test_verify_time_is_per_thread(tmp_path):
    _, lg = _verify_logger(tmp_path)
    assert lg._verify_time(1, 100) is None
    assert lg._verify_time(2, 50) is None      # another thread may be behind
    assert lg._verify_time(1, 99) is not None


def _uninit(tmp_path, lg, supported, error):
    lg.outdir = str(tmp_path)
    g = type(lg).__init__.__globals__
    old = g["syscalls"]
    g["syscalls"] = SimpleNamespace(row_layout_error=error, log_rows_supported=lambda: supported)
    try:
        lg.uninit()
    finally:
        g["syscalls"] = old
    return (tmp_path / "syscall_rows_verify.txt").read_text().splitlines()


def test_verify_file_says_why_rows_are_off(tmp_path):
    _, lg = _verify_logger(tmp_path)
    lines = _uninit(tmp_path, lg, True, None)
    assert ast.literal_eval(lines[0])["match"] == 0
    assert not [x for x in lines[1:] if x.startswith(("error", "unsupported"))]
    lines = _uninit(tmp_path, lg, False, None)
    assert lines[1].startswith("unsupported:")
    lines = _uninit(tmp_path, lg, False, "the driver ISF lacks syscall_log_spec.path_arg")
    assert lines[1] == "error: guest log rows are off: the driver ISF lacks syscall_log_spec.path_arg"


def test_row_event_also_hook_runs_the_hook_too(igloo_ko_isf):
    """log_row returning ALSO_HOOK: the event goes on to the hook function
    with the event read, and is not counted as declined."""
    rl = _RL("also_hook")
    s = _row_syscalls(igloo_ko_isf, rl)
    assert s._row_event(0) is False
    assert len(rl.calls) == 1
    assert s._row_declined_count == 0 and s.logger.msgs == []
    assert s._ev_raw[:2] == (0, _EV_ADDR)


# --- the driver's row layout: predates rows, or drifted ---------------------- #

class _FFI:
    def __init__(self, types, enums):
        self.types, self.enums = types, enums

    def get_user_type(self, name):
        f = self.types.get(name)
        return None if f is None else SimpleNamespace(fields=f)

    def get_enum(self, name):
        c = self.enums.get(name)
        return None if c is None else SimpleNamespace(constants=c)


_TYPES = {
    "syscall_hook": ["log_row"],
    "syscall_event": ["log_row", "log_row_len", "log_row_status", "tgid", "time_ns", "comm", "compat"],
    "syscall_log_spec": ["name", "nargs", "kinds", "path_arg", "pre", "suf"],
}
_ENUMS = {
    "syscall_log_row_status": {"SYSCALL_LOG_ROW_OK": 1, "SYSCALL_LOG_ROW_NOSPEC": 2},
    "syscall_log_kind": {k: i for i, k in enumerate(
        ("SYSCALL_LOG_INT", "SYSCALL_LOG_FD", "SYSCALL_LOG_STR", "SYSCALL_LOG_STRV", "SYSCALL_LOG_PTR",
         "SYSCALL_LOG_DFD", "SYSCALL_LOG_UNSUPPORTED"))},
}


def _layout_syscalls(igloo_ko_isf, monkeypatch, has_op, types, enums):
    from penguin.testing import load_module
    mod, mgr = load_module(str(REPO_ROOT / "pyplugins" / "apis" / "syscalls.py"), real_isf=igloo_ko_isf)
    monkeypatch.setattr(mod, "hop", SimpleNamespace(HYPER_OP_SYSCALL_LOG_SPEC=0x99) if has_op
                        else SimpleNamespace())
    mgr.kffi = SimpleNamespace(ffi=_FFI(types, enums))
    s = mod.Syscalls.__new__(mod.Syscalls)
    s.logger = _Log()
    s._row_layout = None
    s.row_layout_error = None
    return s


def test_driver_from_before_rows_is_not_an_error(igloo_ko_isf, monkeypatch):
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, False, {"syscall_event": ["tgid"]}, {})
    assert s.log_rows_supported() is False
    assert s.row_layout_error is None and s.logger.msgs == []


@pytest.mark.parametrize("has_op, drop, want", [
    (True, ("syscall_log_spec", "path_arg"), "syscall_log_spec.path_arg"),
    (True, ("syscall_event", "time_ns"), "syscall_event.time_ns"),
    (True, ("syscall_hook", "log_row"), "syscall_hook.log_row"),
    (True, ("syscall_log_kind", "SYSCALL_LOG_DFD"), "SYSCALL_LOG_DFD"),
    (True, ("syscall_log_row_status", None), "enum syscall_log_row_status"),
    (False, None, "struct syscall_log_spec but no HYPER_OP_SYSCALL_LOG_SPEC"),
])
def test_driver_with_rows_in_another_layout_is_an_error(igloo_ko_isf, monkeypatch, has_op, drop, want):
    types = {k: list(v) for k, v in _TYPES.items()}
    enums = {k: dict(v) for k, v in _ENUMS.items()}
    if drop:
        where, what = drop
        if where in types:
            types[where].remove(what)
        elif what is None:
            del enums[where]
        else:
            del enums[where][what]
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, has_op, types, enums)
    assert s.log_rows_supported() is False
    assert want in s.row_layout_error
    assert len(s.logger.msgs) == 1 and want in s.logger.msgs[0]


def test_op_without_the_spec_type_is_an_error(igloo_ko_isf, monkeypatch):
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, True, {}, {})
    assert s.log_rows_supported() is False
    assert "HYPER_OP_SYSCALL_LOG_SPEC but no struct syscall_log_spec" in s.row_layout_error


def test_layout_exception_is_an_error(igloo_ko_isf, monkeypatch):
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, True, _TYPES, _ENUMS)

    def boom(*a, **k):
        raise KeyError("syscall_event")
    s._compute_row_layout = boom
    assert s.log_rows_supported() is False
    assert "KeyError" in s.row_layout_error and s.logger.msgs


# --- _send_row_spec: a refused spec leaves that name on the host path -------- #

class _Hop:
    """hyper.consts.HYPER_OP (immutable) plus the values of a newer driver."""
    def __init__(self, orig, **extra):
        self._orig = orig
        self.__dict__.update(extra)

    def __getattr__(self, name):
        return getattr(self._orig, name)


def _spec_syscalls(igloo_ko_isf, monkeypatch):
    from collections import defaultdict
    s = _row_syscalls(igloo_ko_isf, _RL(True))
    g = type(s)._send_row_spec.__globals__
    monkeypatch.setitem(g, "hop", _Hop(g["hop"], HYPER_OP_SYSCALL_LOG_SPEC=0x7123))
    s._row_info = {}
    s._row_spec_tries = defaultdict(int)
    s._row_spec_rejected = set()
    s._row_layout.update({
        "kinds": _ENUMS["syscall_log_kind"], "spec_size": 64 + 4 + 24 + 24 + 6 * 8 + 6 * 8,
        "spec_off": {"name": 0, "nargs": 64, "kinds": 68, "path_arg": 92, "pre": 116, "suf": 164},
        "name_len": 64, "pre_max": 8, "suf_max": 8, "e": "<",
    })
    return s


class _SpecRL:
    def log_row_spec(self, proto):
        return [("SYSCALL_LOG_FD", "fd=", "")]

    def log_row_info(self, proto):
        return ("sys_read", 1)


def _send(s, reply, name=b"sys_read"):
    g = s._send_row_spec(SimpleNamespace(syscall_name=name + b"\0\0"), None, _SpecRL())
    try:
        cmd = next(g)
    except StopIteration:
        return None
    with pytest.raises(StopIteration):
        g.send(reply)
    return cmd


def test_spec_accepted_is_kept(igloo_ko_isf, monkeypatch):
    s = _spec_syscalls(igloo_ko_isf, monkeypatch)
    assert _send(s, True) is not None
    assert s._row_info == {b"sys_read": ("sys_read", 1)} and s.logger.msgs == []


def test_spec_refused_is_not_kept_and_warns_once(igloo_ko_isf, monkeypatch):
    s = _spec_syscalls(igloo_ko_isf, monkeypatch)
    assert _send(s, False) is not None
    assert s._row_info == {}
    assert len(s.logger.msgs) == 1 and "'sys_read'" in s.logger.msgs[0]
    assert _send(s, False) is not None           # tried once more
    assert _send(s, True) is None                # then left to the host path
    assert s._row_info == {} and len(s.logger.msgs) == 1
    assert _send(s, False, b"sys_write") is not None
    assert len(s.logger.msgs) == 2


def test_portal_sends_the_spec_reply(tmp_path, igloo_ko_isf, monkeypatch):
    """The portal hands HYPER_OP_SYSCALL_LOG_SPEC's WRITE_OK / WRITE_FAIL to
    the handler as True / False, as it does for HYPER_OP_WRITE."""
    from test_portal_wouldblock import _env, _issue, _answer
    env = _env(tmp_path, igloo_ko_isf, False)
    p, mem, arch, hop, PortalCmd = env
    g = type(p)._report_failure.__globals__
    monkeypatch.setitem(g, "hop", _Hop(hop, HYPER_OP_SYSCALL_LOG_SPEC=0x7123))
    for resp, want in ((hop.HYPER_RESP_WRITE_OK, True), (hop.HYPER_RESP_WRITE_FAIL, False)):
        got = []

        def spec():
            got.append((yield PortalCmd(0x7123, size=4, data=b"abcd")))
        _answer(env, _issue(env, spec), resp)
        assert got == [want]
    # other ops answered WRITE_OK still get None
    got = []

    def other():
        got.append((yield PortalCmd(hop.HYPER_OP_OSI_PROC_EXE)))
    _answer(env, _issue(env, other), hop.HYPER_RESP_WRITE_OK)
    assert got == [None]


# --- a driver from before log rows: syscall_event without the new fields ---- #

class _OldEvent(SimpleNamespace):
    """A v0.0.127 syscall_event through kffi: reading a field it lacks
    raises, as kffi does."""

    def __getattr__(self, name):
        raise AttributeError(f"'syscall_event' has no attribute '{name}'")


def _old_sce(args, pid=7):
    return _OldEvent(args=list(args) + [0] * (6 - len(args)), retval=-2, pid=pid)


@pytest.mark.parametrize("verify", [False, True])
def test_old_driver_rows_fall_back(tmp_path, verify):
    """No tgid, time_ns, comm or compat: proc_id is the thread id, time_ns
    and comm are NULL, argv is read with native pointers, and verify (which
    has no guest rows to compare) counts nothing."""
    lp, lg = _logger(tmp_path)
    lg._init_event_fields(_OLD_EVENT)
    assert lg.ident_missing == ["tgid", "time_ns", "comm", "compat"]
    lg.verify_rows = verify
    lg.ptr_size = 8
    strs = {0x50: "/bin/sh", 0x1000: "a0"}
    lg.mem_read_ptr = _ygen(lambda a: {0x200: 0x1000}.get(a, 0))
    lg.mem_read_int = _ygen(lambda a: pytest.fail("compat read without compat"))
    lg.mem_read_str = _ygen(lambda a: strs[a])
    lg.DB = _DB()
    lg.cast = lambda t, v: v
    lp.manager.osi = SimpleNamespace(get_args=_gen(lambda: ["sh"]),
                                     get_proc=_gen(lambda: pytest.fail("verify on an old driver")))
    p = _proto("sys_execve", [("const char *", "filename"), ("const char *const *", "argv")])
    _run(lg.handle_syscall(None, p, _old_sce([0x50, 0x200])))
    (d,) = lg.DB.rows
    assert (d["proc_id"], d["tid"], d["time_ns"], d["comm"]) == (7, 7, None, None)
    assert d["arg1_repr"] == "argv=0x200(['a0'])"
    assert set(d) == set(lg.row_template)
    assert lg.verify_counts == {"match": 0, "mismatch": 0, "no_row": 0, "osi_checked": 0}


def test_old_driver_some_fields(tmp_path):
    """Each field falls back on its own: a driver with tgid and comm only."""
    _, lg = _logger(tmp_path)
    lg._init_event_fields(_OLD_EVENT + ("tgid", "comm"))
    assert lg.ident_missing == ["time_ns", "compat"]
    sc = _OldEvent(pid=7, tgid=5, comm=b"sh\0")
    assert lg._ident(sc) == (5, 7, None, b"sh\0")


def test_event_fields_come_from_the_isf(tmp_path):
    """Read once from kffi's syscall_event; a new driver reads them all."""
    lp, lg = _logger(tmp_path)
    lp.manager.kffi = SimpleNamespace(ffi=SimpleNamespace(
        get_user_type=lambda n: SimpleNamespace(fields={f: None for f in _OLD_EVENT})))
    lg._init_event_fields()
    assert lg.ident_missing == list(_module().IDENT_FIELDS)
    lg._init_event_fields(_OLD_EVENT + _NEW_EVENT)
    assert lg.ident_missing == [] and lg._has_compat
    sc = SimpleNamespace(tgid=5, pid=7, time_ns=9, comm=b"x\0")
    assert lg._ident(sc) == (5, 7, 9, b"x\0")


# --- one row per call: syscalls the kernel implements with another one ------- #

def _nested_logger(tmp_path, kernel):
    _, lg = _logger(tmp_path)
    lg.DB = _DB()
    core = {"kernel": f"/igloo_static/kernels/{kernel}/zImage.armel"} if kernel else {}
    lg.get_arg = {"conf": {"core": core}}.get
    lg._init_nested()

    def call(name, *args, ret=-2, tid=42):
        row = b"\0".join([b"p", *(b"a=%x" % a for a in args), b"-0x2"])
        assert lg.log_row((name, len(args)), (*args, *[0] * (6 - len(args))), ret, row,
                          (tid, tid, 0, b"p\0")) is True
    return lg, call, lambda: [d["name"] for d in lg.DB.rows]


CWD = 0xFFFFFF9C


@pytest.mark.parametrize("outer, inner", [
    (("sys_access", 0xBEEF, 4), ("sys_faccessat", CWD, 0xBEEF, 4)),
    (("sys_readlink", 0xBEEF, 0x100, 64), ("sys_readlinkat", CWD, 0xBEEF, 0x100, 64)),
    (("sys_creat", 0xBEEF, 0o644), ("sys_open", 0xBEEF, 0o1101, 0o644)),
    (("sys_rename", 0xBEEF, 0xF00D), ("sys_renameat2", CWD, 0xBEEF, CWD, 0xF00D, 0)),
    (("sys_mmap", 0, 0x1000, 1, 2, 3, 0x4000), ("sys_mmap_pgoff", 0, 0x1000, 1, 2, 3, 4)),
    # an int that a 64-bit kernel narrowed on the way
    (("sys_access", 0xBEEF, 0xABCD_00000004), ("sys_faccessat", 0xFFFFFFFF_00000000 + CWD, 0xBEEF, 4)),
])
def test_a_nested_syscall_gets_no_row(tmp_path, outer, inner):
    lg, call, names = _nested_logger(tmp_path, "4.10")
    call(*inner)
    call(*outer)
    assert names() == [outer[0]]
    assert lg._held == {}


def test_nested_twice(tmp_path):
    lg, call, names = _nested_logger(tmp_path, "4.10")
    call("sys_fchownat", CWD, 0xBEEF, 1, 1, 0, ret=0)
    call("sys_chown", 0xBEEF, 1, 1, ret=0)
    call("sys_chown16", 0xBEEF, 1, 1, ret=0)
    assert names() == ["sys_chown16"] and lg._held == {}


def test_newer_kernels_and_unknown_ones_log_every_row(tmp_path):
    for kernel in ("4.17", "6.13", None):
        lg, call, names = _nested_logger(tmp_path, kernel)
        call("sys_faccessat", CWD, 0xBEEF, 4)
        assert names() == ["sys_faccessat"]      # and at once
        call("sys_access", 0xBEEF, 4)
        assert names() == ["sys_faccessat", "sys_access"]


def test_the_programs_own_calls_keep_their_rows(tmp_path):
    lg, call, names = _nested_logger(tmp_path, "4.10")
    call("sys_faccessat", CWD, 0xBEEF, 4)        # the program's
    call("sys_faccessat", CWD, 0xBEEF, 4)        # access()'s
    call("sys_faccessat", 3, 0xF00D, 0, tid=43)  # another thread's, in between
    call("sys_access", 0xBEEF, 4)
    assert names() == ["sys_faccessat", "sys_access"]
    call("sys_dup3", 1, 5, 0, ret=5)
    call("sys_dup2", 5, 5, ret=5)                # no change: the kernel doesn't call dup3
    call("sys_read", 5, 0x100, 1, ret=1)
    assert names()[2:] == ["sys_dup3", "sys_dup2", "sys_read"]
    call("sys_open", 0xF00D, 0, 0, ret=7)
    lg.uninit()                                  # the run ends: nothing may be lost
    assert sorted(names()[5:]) == ["sys_faccessat", "sys_open"]
    assert lg.DB.rows[-2]["tid"] == 43
