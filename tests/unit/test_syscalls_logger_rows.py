"""Syscall capture specs, binary guest records and host-side row rendering."""
import ast
import runpy
import struct
import sys
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_module, load_pyplugin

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
    lg.verify_rows = False
    lg._verify_init()
    lg._init_event_fields(_NEW_EVENT + _OLD_EVENT)
    lg._comm_cache = {}
    lg.ring_seqs = False
    return lp, lg


# syscall_event fields: a driver from before log rows (v0.0.127) has _OLD_EVENT
_OLD_EVENT = ("args", "pc", "hook", "retval", "pid", "create_time", "argc", "skip_syscall", "syscall_name")
_NEW_EVENT = ("time_ns", "tgid", "comm", "compat", "log_row", "log_row_len", "log_row_status")


_REC = SimpleNamespace(tgid=41, tid=42, time_ns=123456789, seq=2**40)
_READ = _proto("sys_read", [("unsigned int", "fd"), ("char *", "buf"), ("size_t", "count")])


def test_spec_matches_handler_choice(tmp_path):
    _, lg = _logger(tmp_path)
    p = _proto("sys_newfstatat", [("int", "dfd"), ("const char *", "filename"),
                                  ("struct stat *", "statbuf"), ("int", "flag")])
    assert lg.log_row_spec(p) == [
        ("SYSCALL_LOG_DFD", 1),
        ("SYSCALL_LOG_STR",),
        ("SYSCALL_LOG_PTR",),
        ("SYSCALL_LOG_INT",),
    ]
    p = _proto("sys_execve", [("const char *", "filename"), ("const char *const *", "argv"),
                              ("const char *const *", "envp")])
    assert [k for k, in lg.log_row_spec(p)] == ["SYSCALL_LOG_STR", "SYSCALL_LOG_STRV", "SYSCALL_LOG_STRV"]
    p = _proto("sys_read", [("unsigned int", "fd"), ("char *", "buf"), ("size_t", "count")])
    assert lg.log_row_spec(p)[0] == ("SYSCALL_LOG_FD",)
    assert lg.log_row_spec(_proto("sys_x", [("u32 *", "p")])) == [("SYSCALL_LOG_PTR",)]
    assert lg.log_row_info(p) == lg.get_syscall_processors(p)


def test_dfd_args_are_fds(tmp_path):
    _, lg = _logger(tmp_path)
    for n in ("dfd", "olddfd", "newdfd", "from_dfd", "to_dfd"):
        assert lg.log_row_spec(_proto("sys_x", [("int", n)]))[0] == ("SYSCALL_LOG_DFD", -1)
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
    for i, (kind, *rest) in enumerate(spec):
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
    assert d["seq"] is None
    assert [d[f"arg{i}_repr"] for i in range(4)] == [
        "olddfd=AT_FDCWD", 'oldname=0x10("/abs")', "newdfd=0x3(/etc)", 'newname=0x20("rel")']


def test_guest_row_decodes_like_the_host_row(tmp_path):
    _, lg = _logger(tmp_path)
    mod = _module()
    blobs = [(mod.B_ARG_TASK, mod.B_PROCNAME, b"sl_bench"), (mod.B_ARG_TASK, mod.B_COMM, b"sl_bench"),
             (0, mod.B_FD, "/tmp/é".encode()), (1, mod.B_STR, b"hi")]
    lg.DB = _DB()
    assert lg.log_record(lg.log_row_info(_READ), _REC, -2, 0, (3, 0x1000, 0x40), blobs)
    (d,) = lg.DB.rows
    assert d == {
        "name": "sys_read", "procname": "sl_bench", "retno": -2,
        "proc_id": 41, "tid": 42, "time_ns": 123456789, "seq": 2**40, "comm": "sl_bench",
        "retno_repr": "ENOENT(No such file or directory)",
        "arg0": 3, "arg0_repr": "fd=0x3(/tmp/é)",
        "arg1": 0x1000, "arg1_repr": 'buf=0x1000("hi")',
        "arg2": 0x40, "arg2_repr": "count=0x40",
        "arg3": 0, "arg3_repr": "", "arg4": 0, "arg4_repr": "", "arg5": 0, "arg5_repr": "",
    }
    # the host-built row has the same keys
    assert set(d) == set(lg.row_template)


def test_guest_record_escapes_raw_bytes_and_marks_truncated_strv(tmp_path):
    _, lg = _logger(tmp_path)
    mod = _module()
    p = _proto("sys_execve", [("const char *", "filename"), ("const char *const *", "argv")])
    blobs = [(mod.B_ARG_TASK, mod.B_PROCNAME, b"p\xe9"), (1, mod.B_STRV_ELEM, b"ls"),
             (1, mod.B_STRV_ELEM, b"\xff"), (1, mod.B_STRV_MORE, b"")]
    d = lg.render_record(lg.log_row_info(p), _REC, -0x1234, 0, (0, 0x10), blobs)
    assert d["procname"] == r"p\xe9"
    assert d["arg0_repr"] == "filename=[NULL]"
    assert d["arg1_repr"] == r"argv=0x10(['ls', '\xff', ...])"
    assert d["retno_repr"] == "0xffffedcc"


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
    lg.DB = _DB()
    rr = _module()._ReturnRows(lg)
    assert rr.log_record(lg.log_row_info(_proto("sys_execve", [])), _REC, 0, 0, (), [])
    assert rr.log_record(lg.log_row_info(_READ), _REC, 0, 0, (3, 0, 0), [])
    assert [d["name"] for d in lg.DB.rows] == ["sys_read"]


class _DB:
    def __init__(self):
        self.rows = []

    def add_event(self, cls, d):
        self.rows.append(d)


@pytest.fixture
def ring_module(igloo_ko_isf):
    log_ring, _ = load_module(str(REPO_ROOT / "pyplugins" / "apis" / "log_ring.py"), real_isf=igloo_ko_isf)
    return log_ring


def _raw_record(ring):
    body = ring.SYSCALL_FIXED.pack(0x77, -2, 1, 3, 0, 1)
    body += struct.pack("<3QBBH4s", 3, 0x10, 1, 0, _module().B_FD, 4, b"/tmp")
    return ring.HDR.pack(ring.REC_MAGIC_VER, ring.REC_SYSCALL, ring.HDR_LEN + len(body),
                         _REC.seq, _REC.time_ns, _REC.tgid, _REC.tid) + body


@pytest.fixture
def dispatcher(ring_module, tmp_path, igloo_ko_isf):
    _, lg = _logger(tmp_path)
    lg.DB = _DB()
    mod, _ = load_module(str(REPO_ROOT / "pyplugins" / "apis" / "syscalls.py"), real_isf=igloo_ko_isf)
    s = mod.Syscalls.__new__(mod.Syscalls)
    s.warnings = []
    s.logger = SimpleNamespace(warning=s.warnings.append)
    s._row_loggers = {0x77: lg}
    s._row_info_by_id = {1: lg.log_row_info(_READ)}
    s._row_declined_count = 0
    s._row_declined_names = set()
    return s, lg, ring_module.parse_records(_raw_record(ring_module))


def test_record_dispatch(dispatcher):
    s, lg, records = dispatcher
    s._on_syscall_records(records)
    (d,) = lg.DB.rows
    assert (d["name"], d["arg0_repr"], d["retno"]) == ("sys_read", "fd=0x3(/tmp)", -2)
    assert (d["seq"], d["time_ns"]) == (_REC.seq, _REC.time_ns)
    assert s._row_declined_count == 0


@pytest.mark.parametrize("failure", ["unknown hook", "unknown name", "declined", "exception"])
def test_record_dispatch_counts_declines_and_warns_once(dispatcher, failure):
    s, lg, records = dispatcher
    if failure == "unknown hook":
        s._row_loggers.clear()
    elif failure == "unknown name":
        s._row_info_by_id.clear()
    elif failure == "declined":
        lg.log_record = lambda *args: False
    else:
        def fail(*args):
            raise RuntimeError("boom")
        lg.log_record = fail
    s._on_syscall_records(records * 2)
    assert not lg.DB.rows
    assert s._row_declined_count == 2
    assert len(s.warnings) == 1
    if failure == "exception":
        assert "boom" in s.warnings[0]


def test_verify_uses_piggyback_seq(ring_module, tmp_path):
    lp, lg = _logger(tmp_path)
    raw = _raw_record(ring_module)
    lp.manager.mem = SimpleNamespace(_get_cpu=lambda: 0, read_bytes_panda=lambda *args: raw)
    lp.manager.syscalls = SimpleNamespace(_row_layout={"ok": 1}, _row_info_by_id={1: lg.log_row_info(_READ)})
    lp.manager.osi = SimpleNamespace(get_proc=_gen(lambda: SimpleNamespace(pid=42, name="")))
    lg._verify_init()
    sc = SimpleNamespace(log_row_status=1, log_row=0x1000, log_row_len=len(raw))
    host = lg.render_record(lg.log_row_info(_READ), _REC, -2, 0, (3, 0x10, 1), [(0, _module().B_FD, b"/tmp")])
    host["seq"] = None
    sc.subscription_id = 0x77
    _run(lg._verify_row(sc, host))
    assert lg.verify_counts["match"] == 1
    assert host["seq"] == _REC.seq
    assert lg.verify_counts["osi_checked"] == 1
    host["arg0"] = 4
    _run(lg._verify_row(sc, host))
    assert "arg0" in lg.verify_diffs[-1]
    sc.log_row_status = 0
    _run(lg._verify_row(sc, host))
    assert lg.verify_counts["no_row"] == 1
    host.update(tid=99, comm="bad", time_ns=0)
    _run(lg._verify_row(sc, host))
    assert lg.verify_counts["mismatch"] == 2
    assert all(k in lg.verify_diffs[-1] for k in ("tid(osi)", "comm(osi)", "time_ns"))
    assert lg._verify_time(42, _REC.time_ns - 1) is not None
    assert lg._verify_time(43, 1) is None
    assert lg._verify_time(43, 10**18) is not None


def _init_logger(tmp_path, api, **args):
    lp = load_pyplugin(str(LOGGER), outdir=tmp_path, args=args, call_init=False)
    lg = lp.plugin
    type(lg).__init__.__globals__["syscalls"] = api
    lp.manager.mem = SimpleNamespace(ptr_size=8, read_str=None, read_int=None, read_ptr=None)
    lp.manager.osi = SimpleNamespace(get_fd_name=None)
    lp.manager.kffi = SimpleNamespace(ffi=SimpleNamespace(
        get_user_type=lambda n: SimpleNamespace(fields=_OLD_EVENT + _NEW_EVENT)))
    lg._init_error_codes = lambda panda: None
    # Load the pure helper without apis.__init__, which requires driver enums.
    delivery = SimpleNamespace(**runpy.run_path(str(REPO_ROOT / "pyplugins" / "apis" / "delivery.py")))
    with patch.dict(sys.modules, {"apis.delivery": delivery}):
        lg.__init__(SimpleNamespace(ffi=SimpleNamespace(cast=None)))
    return lg


def test_shared_losses_before_and_after_individual_logger_unload(ring_module, igloo_ko_isf, tmp_path):
    from pengutils.events import LogDrop

    mod, mgr = load_module(str(REPO_ROOT / "pyplugins" / "apis" / "syscalls.py"), real_isf=igloo_ko_isf)
    api = mod.Syscalls.__new__(mod.Syscalls)
    api._ring, api._ring_cfg = None, {}
    api.panda, api.logger = None, None
    mgr.mem = SimpleNamespace(endian_format="<")
    mgr.hypercall = Mock()
    mgr.DB = Mock()
    with patch.object(mod, "iconsts", Mock()), patch.dict(sys.modules, {"apis.log_ring": ring_module}):
        ring = api.log_ring
    ring.final_drain = Mock()
    ring.on_loss("ring_full", 0, 2)  # e.g. exec-only logging
    api.log_rows_supported = lambda: True
    api.syscall = lambda *a, **kw: lambda cb: cb
    lg = _init_logger(tmp_path, api)
    lg.uninit()
    ring.final_drain.assert_not_called()
    ring.on_loss("ring_full", 1, 3)
    ring.loss("unparsable_bytes", 1, 40)  # host-side: persisted too, and counted
    assert [call.args for call in mgr.DB.add_event.call_args_list] == [
        (LogDrop, {"procname": "[log ring]", "proc_id": 0, "source": "log_ring", "cpu": cpu, "count": count,
                   "reason": reason})
        for reason, cpu, count in [("ring_full", 0, 2), ("ring_full", 1, 3), ("unparsable_bytes", 1, 40)]
    ]
    assert ring.stats["lost_unparsable_bytes"] == 40
    api.drain_before_unload()
    ring.final_drain.assert_called_once_with()


@pytest.mark.parametrize("enabled", [True, False])
def test_latency_opt_in_includes_final_drain(ring_module, tmp_path, enabled):
    ring = ring_module.LogRing(None, None, "<")

    def drain():
        if ring.lat is not None:
            ring.lat.append((1, 1, 42, 123, 0, 456, 789, "final"))

    api = SimpleNamespace(log_ring=ring, log_rows_supported=lambda: True,
                          configure_log_ring=lambda **kw: None, drain_before_unload=drain,
                          syscall=lambda *a, **kw: lambda cb: cb)
    lg = _init_logger(tmp_path, api, ring_latency=enabled)
    assert ring.lat == ([] if enabled else None)
    api.drain_before_unload()
    lg.uninit()
    path = tmp_path / "ring_latency.tsv"
    if enabled:
        assert path.read_text() == "1\t1\t42\t123\t0\t456\t789\tfinal\n"
    else:
        assert not path.exists()


@pytest.mark.parametrize("args, delivery, mode", [
    ({}, "ring", "host"),
    ({"timely": True, "ring": "guest"}, "ring+flush", "guest"),
    ({"ring": "off"}, "ring", "off"),
    ({"timely": True, "verify_guest_rows": True}, "ring+flush", "host"),
])
def test_timely_applies_only_to_logger_hooks(tmp_path, args, delivery, mode):
    calls = []

    def register(name, **kw):
        calls.append((name, kw))
        return lambda cb: cb

    api = SimpleNamespace(log_ring=SimpleNamespace(), log_rows_supported=lambda: True,
                          configure_log_ring=lambda **kw: calls.append(("configure", kw)), syscall=register)
    lg = _init_logger(tmp_path, api, **args)
    name, cfg = calls[0]
    assert (name, cfg["mode"]) == ("configure", mode)
    assert "delivery" not in cfg
    assert len(calls) == 2 + len(lg.monitor_enter_syscalls)
    for _, hook in calls[1:]:
        assert hook["delivery"] == delivery
        assert hook["read_only"]
        assert hook["log_row_fast"] is not lg.verify_rows


def test_timely_leaves_live_hooks_alone(tmp_path):
    hooks = []

    def register(name, **kw):
        hooks.append(kw)
        return lambda cb: cb

    lg = _init_logger(tmp_path, SimpleNamespace(syscall=register), guest_rows=False, timely=True)
    assert len(hooks) == 1 + len(lg.monitor_enter_syscalls)
    assert all(hook == {"read_only": True} for hook in hooks)


def test_timely_validation(tmp_path):
    _, lg = _logger(tmp_path)
    assert lg.Args().timely is False
    with pytest.raises(ValidationError):
        lg.Args(timely="ring")
    with pytest.raises(ValidationError):
        lg.Args(delivery="ring")


@pytest.mark.parametrize("enabled, names", [(False, ["sys_execve"]), (True, []),
                                            (True, ["sys_execve", "sys_execveat"])])
def test_filtered_trace(tmp_path, enabled, names):
    ring = SimpleNamespace(stats={}, write_summary=lambda path: None)
    api = SimpleNamespace(log_ring=ring, log_rows_supported=lambda: True, _row_declined_count=0,
                          configure_log_ring=lambda **kw: None,
                          syscall=lambda *a, **kw: lambda cb: cb)
    lg = _init_logger(tmp_path, api, ring_seqs=enabled)
    rr = _module()._ReturnRows(lg)
    for i, name in enumerate(names):
        rec = SimpleNamespace(seq=2**40+i, tid=42)
        assert rr.log_record((name, []), rec, 0, 0, (), [])
    lg.uninit()
    path = tmp_path / "syscall_filtered.tsv"
    assert not lg.seq_rows
    if enabled:
        assert path.read_text() == "".join(f"{2**40+i}\t42\t{name}\texecve_return\n"
                                           for i, name in enumerate(names))
    else:
        assert not lg.filtered_rows and not path.exists()


def test_filtered_piggyback_ignores_host_only_return(ring_module, tmp_path):
    lp, lg = _logger(tmp_path)
    raw = _raw_record(ring_module)
    lp.manager.mem = SimpleNamespace(_get_cpu=lambda: 0, read_bytes_panda=lambda *args: raw)
    api = SimpleNamespace(_row_layout={"ok": 1}, log_rows_supported=lambda: True)
    lp.manager.syscalls = api
    type(lg).__init__.__globals__["syscalls"] = api
    lg.ring_seqs = lg.guest_rows = lg.verify_rows = True
    lg.filtered_rows = []
    for status in (0, 1):
        sc = SimpleNamespace(log_row_status=status, log_row=0x1000, log_row_len=len(raw))
        _run(lg.all_sys_ret(None, _proto("sys_execve", []), sc))
    assert lg.filtered_rows == [f"{_REC.seq}\t42\tsys_execve\texecve_return\n"]


@pytest.mark.parametrize("args, want", [
    ({}, True), ({"guest_rows": True}, True), ({"guest_rows": "false"}, False),
    ({"guest_rows": False}, False), ({"guest_rows": "false", "verify_guest_rows": "true"}, True),
])
def test_guest_rows_arg(tmp_path, args, want):
    assert _init_logger(tmp_path, Mock(), **args).guest_rows is want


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
    _, lg = _logger(tmp_path)
    lg.verify_rows = True
    lg.guest_rows = False
    lg._verify_init()
    lines = _uninit(tmp_path, lg, True, None)
    assert ast.literal_eval(lines[0])["match"] == 0
    assert not [x for x in lines[1:] if x.startswith(("error", "unsupported"))]
    lines = _uninit(tmp_path, lg, False, None)
    assert lines[1].startswith("unsupported:")
    lines = _uninit(tmp_path, lg, False, "the driver ISF lacks syscall_log_spec.path_arg")
    assert lines[1] == "error: guest log rows are off: the driver ISF lacks syscall_log_spec.path_arg"


class _Log:
    def __init__(self):
        self.msgs = []

    def warning(self, msg, *a, **k):
        self.msgs.append(msg)

    error = warning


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
    "syscall_hook": ["log_row", "read_only"],
    "syscall_event": ["log_row", "log_row_len", "log_row_status", "tgid", "time_ns", "comm", "compat"],
    "syscall_log_spec": ["name", "nargs", "kinds", "path_arg", "name_id"],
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
    monkeypatch.setattr(mod, "iconsts", SimpleNamespace(IGLOO_HYP_LOG_RECORDS=1, IGLOO_HYP_RING_DOORBELL=2))
    mgr.kffi = SimpleNamespace(ffi=_FFI(types, enums))
    s = mod.Syscalls.__new__(mod.Syscalls)
    s.logger = _Log()
    s._snapshot_enabled = False
    s._row_layout = None
    s.row_layout_error = None
    return s


def test_driver_from_before_rows_is_not_an_error(igloo_ko_isf, monkeypatch):
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, False, {"syscall_event": ["tgid"]}, {})
    assert s.log_rows_supported() is False
    assert s.row_layout_error is None and s.logger.msgs == []


def test_pre_structured_driver_uses_live_callbacks(igloo_ko_isf, monkeypatch):
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, True, {"syscall_log_spec": ["pre", "suf"]}, {})
    monkeypatch.setitem(type(s)._compute_row_layout.__globals__, "iconsts", SimpleNamespace())
    assert not s.log_rows_supported() and s.row_layout_error is None


@pytest.mark.parametrize("has_op, drop, want", [
    (True, ("syscall_log_spec", "name_id"), "syscall_log_spec.name_id"),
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
    s = _layout_syscalls(igloo_ko_isf, monkeypatch, True, _TYPES, _ENUMS)
    g = type(s)._send_row_spec.__globals__
    monkeypatch.setitem(g, "hop", _Hop(g["hop"], HYPER_OP_SYSCALL_LOG_SPEC=0x7123))
    s._row_info_by_id = {}
    s._row_name_id = {}
    s._next_row_name_id = 1
    s._ring_sent = True
    s._row_spec_tries = defaultdict(int)
    s._row_spec_rejected = set()
    s._row_layout = {
        "kinds": _ENUMS["syscall_log_kind"], "spec_size": 120,
        "spec_off": {"name": 0, "nargs": 64, "name_id": 68, "kinds": 72, "path_arg": 96},
        "name_len": 64, "e": "<",
    }
    return s


class _SpecRL:
    def log_row_spec(self, proto):
        return [("SYSCALL_LOG_FD",)]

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
    assert s._row_info_by_id == {1: ("sys_read", 1)} and s._row_name_id == {b"sys_read": 1} and s.logger.msgs == []


def test_spec_refused_is_not_kept_and_warns_once(igloo_ko_isf, monkeypatch):
    s = _spec_syscalls(igloo_ko_isf, monkeypatch)
    assert _send(s, False) is not None
    assert not s._row_info_by_id and not s._row_name_id
    assert len(s.logger.msgs) == 1 and "'sys_read'" in s.logger.msgs[0]
    assert _send(s, False) is not None           # tried once more
    assert _send(s, True) is None                # then left to the host path
    assert not s._row_info_by_id and not s._row_name_id and len(s.logger.msgs) == 1
    assert _send(s, False, b"sys_write") is not None
    assert len(s.logger.msgs) == 2


def test_refused_spec_does_not_recycle_another_names_id(igloo_ko_isf, monkeypatch):
    s = _spec_syscalls(igloo_ko_isf, monkeypatch)
    pending = s._send_row_spec(SimpleNamespace(syscall_name=b"sys_read"), None, _SpecRL())
    next(pending)
    assert 1 in s._row_info_by_id  # available before the acknowledgement
    _send(s, True, b"sys_write")
    with pytest.raises(StopIteration):
        pending.send(False)
    _send(s, True)
    assert s._row_name_id == {b"sys_write": 2, b"sys_read": 3}
    assert set(s._row_info_by_id) == {2, 3}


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
    assert (d["proc_id"], d["tid"], d["time_ns"], d["comm"], d["seq"]) == (7, 7, None, None, None)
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
