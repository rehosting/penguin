"""Guest-built rows in the syscalls logger (pyplugins/loggers/syscalls_logger.py).

With a driver that has ``syscall_hook.log_row``, the guest renders each row's
strings and the logger only splits and inserts them. These tests cover the
host half: the per-argument spec the logger sends to the guest (it must make
the same choices ``handle_syscall`` makes) and the decoding of a guest row
into the same dict ``handle_syscall`` would build. The guest half is checked
in a guest, against the host path, with ``verify_guest_rows``.
"""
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
