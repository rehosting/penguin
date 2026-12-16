"""Guest-built rows in the syscalls logger (pyplugins/loggers/syscalls_logger.py)
and their fast path in pyplugins/apis/syscalls.py.

With a driver that has ``syscall_hook.log_row``, the guest renders each row's
strings and the logger only splits and inserts them. These tests cover the
host half: the per-argument spec the logger sends to the guest (it must make
the same choices ``handle_syscall`` makes) and the decoding of a guest row
into the same dict ``handle_syscall`` would build. The guest half is checked
in a guest, against the host path, with ``verify_guest_rows``.
"""
import struct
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


def _logger(tmp_path):
    lp = load_pyplugin(str(LOGGER), outdir=tmp_path, call_init=False)
    lg = lp.plugin
    lg._init_type_handlers()
    lg.errcode_to_errname = {2: "ENOENT", 9: "EBADF"}
    lg.errcode_to_explanation = {2: "No such file or directory", 9: "Bad file number"}
    lg.retno_repr = {-c: f"{n}({lg.errcode_to_explanation[c]})" for c, n in lg.errcode_to_errname.items()}
    return lp, lg


def test_spec_matches_handler_choice(tmp_path):
    _, lg = _logger(tmp_path)
    p = _proto("sys_newfstatat", [("int", "dfd"), ("const char *", "filename"),
                                  ("struct stat *", "statbuf"), ("int", "flag")])
    assert lg.log_row_spec(p) == [
        ("SYSCALL_LOG_INT", "dfd=", ""),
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


def test_guest_row_decodes_like_the_host_row(tmp_path):
    _, lg = _logger(tmp_path)
    row = b"sl_bench\0fd=0x3(/tmp/a\xe9)\0buf=0x1000(\"hi\")\0count=0x40\0-0x2"
    d = lg._row_from_guest(("sys_read", 3), (3, 0x1000, 0x40, 0, 0, 0), -2, row)
    assert d == {
        "name": "sys_read", "procname": "sl_bench", "retno": -2,
        "retno_repr": "ENOENT(No such file or directory)",
        "arg0": 3, "arg0_repr": "fd=0x3(/tmp/a\xe9)",
        "arg1": 0x1000, "arg1_repr": 'buf=0x1000("hi")',
        "arg2": 0x40, "arg2_repr": "count=0x40",
        "arg3": 0, "arg3_repr": "", "arg4": 0, "arg4_repr": "", "arg5": 0, "arg5_repr": "",
    }
    # not an errno: the guest's hex stands
    d = lg._row_from_guest(("sys_read", 3), (3, 0, 0, 0, 0, 0), -0x1234, row[:-4] + b"-0x1234")
    assert d["retno_repr"] == "-0x1234"
    # wrong number of pieces: refused, not misaligned
    assert lg._row_from_guest(("sys_read", 3), (0,) * 6, 0, b"a\0b") is None


def test_return_rows_skip_execve(tmp_path):
    _, lg = _logger(tmp_path)
    seen = []
    lg.log_row = lambda info, args, retval, row: seen.append(info[0])
    rr = type(lg).__init__.__globals__["_ReturnRows"](lg)
    rr.log_row(("sys_execve", 3), (0,) * 6, 0, b"")
    rr.log_row(("sys_read", 3), (0,) * 6, 0, b"")
    assert seen == ["sys_read"]


class _DB:
    def __init__(self, cols):
        self.cols, self.rows = cols, []

    def row_columns(self, cls):
        return self.cols

    def add_event_row(self, cls, procname, proc_id, vals):
        self.rows.append((procname, tuple(vals)))

    def add_event(self, cls, d):
        self.rows.append(d)


def test_log_row_declines_a_malformed_row(tmp_path):
    """A row of the wrong shape is not logged, and log_row says so (False), on
    both the tuple-row and the dict path, so syscalls can use the host path."""
    _, lg = _logger(tmp_path)
    good = b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2"
    for cols in (lg.ROW_COLUMNS, None):
        lg.DB, lg._tuple_rows = _DB(cols), None
        assert lg.log_row(("sys_read", 3), (3, 0x10, 1, 0, 0, 0), -2, b"p\0fd=0x3") is False
        assert lg.DB.rows == []
        assert lg.log_row(("sys_read", 3), (3, 0x10, 1, 0, 0, 0), -2, good) is True
        assert len(lg.DB.rows) == 1
    rr = type(lg).__init__.__globals__["_ReturnRows"](lg)
    assert rr.log_row(("sys_read", 3), (0,) * 6, 0, b"x") is False
    assert rr.log_row(("sys_execve", 3), (0,) * 6, 0, b"x") is True


# --- syscalls._row_event: a declined or failing row takes the host path ----- #

_EV = struct.Struct("<QI16sQI6Qq")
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
                "log_row_len": 4, "args": 5, "retval": 11},
    }
    s._row_fast = {0x77: rl}
    s._row_info = {b"sys_read": ("sys_read", 3)}
    s._row_declined_count = 0
    s._row_declined_names = set()
    s._ev_raw = None
    row = b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2"
    # syscall_name: NUL then stale bytes (as an unpadded strncpy leaves it)
    ev = _EV.pack(0x77, 1, name + b"\0\xaa\xbb", _ROW_ADDR, len(row), 3, 0x10, 1, 0, 0, 0, -2)
    mgr.mem = _Mem(ev, row)
    mgr.portal = _Portal()
    return s


class _RL:
    def __init__(self, result):
        self.result, self.calls = result, []

    def log_row(self, info, args, retval, row):
        self.calls.append((info, tuple(args), retval, row))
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
                         b"p\0fd=0x3\0buf=0x10\0count=0x1\0-0x2")]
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
