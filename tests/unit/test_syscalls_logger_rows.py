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
    lg._compat = False
    lg._comm_cache = {}
    return lp, lg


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
    lg._compat = False
    out = _run(lg.handlers["str_array"][0](0x100))
    assert out.endswith("'a19', ...])") and out.startswith("0x100(['a0', ")
    lg = _strv_logger(tmp_path, 8, 8, 20)
    strs, more = _run(lg.read_strv(0x100, False))
    assert len(strs) == 20 and not more
    assert _run(lg.handlers["str_array"][0](0x100)).endswith("'a19'])")


def test_strv_compat_reads_32bit_pointers(tmp_path):
    """A compat task on a 64-bit guest: argv holds 32-bit pointers."""
    lg = _strv_logger(tmp_path, 4, 8, 3)
    assert _run(lg.read_strv(0x100, True)) == ([b"a0", b"a1", b"a2"], False)
    lg._compat = True
    assert _run(lg.handlers["str_array"][0](0x100)) == "0x100(['a0', 'a1', 'a2'])"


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
