"""HookLogger's action strings (pyplugins/analysis/hooklogger.py), driven with
fake registers and memory: what each documented form logs, and when."""
import types
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin

HOOKLOGGER = Path(__file__).resolve().parents[2] / "pyplugins" / "analysis" / "hooklogger.py"


class Mem:
    strings = {}

    def read_str(self, addr):
        return self.strings[addr]
        yield


class Osi:
    def get_fd_name(self, fd):
        return {3: "/etc/passwd"}.get(fd)
        yield


class Uprobes:
    def uprobe(self, **kwargs):
        def decorator(func):
            self.handler = func
            self.kwargs = kwargs
            func._original_func = func   # as on the real plugin's handle
            return func
        return decorator


class Regs:
    def __init__(self, args=(), retval=0, sp=0x1000):
        self.args, self.retval, self.sp = args, retval, sp

    def get_args_portal(self, count, convention=None):
        return list(self.args[:count])
        yield

    def get_retval(self):
        return self.retval

    def get_sp(self):
        return self.sp


@pytest.fixture(params=[32, 64])
def hl(request, tmp_path):
    Mem.strings = {}
    up = Uprobes()
    lp = load_pyplugin(str(HOOKLOGGER), outdir=tmp_path,
                       doubles={"mem": Mem(), "osi": Osi(), "uprobes": up}, call_init=False)
    p = lp.plugin
    p.panda.__dict__["bits"] = request.param
    type(p).__init__(p)
    p.up, p.lp = up, lp
    p.log = lambda: (tmp_path / "log").read_text().splitlines() if (tmp_path / "log").exists() else []
    return p


def syscall(hl, args, retval, after=None, tid=7):
    """One system call: the enter hook, then the return hook."""
    for phase in ("on_enter", "on_return"):
        for hook in list(hl.lp.manager.syscall_hooks):
            if hook[phase]:
                drive(hook["handler"](None, None, types.SimpleNamespace(pid=tid, retval=retval), *args))
        if phase == "on_enter" and after:
            Mem.strings.update(after)


@pytest.mark.parametrize("action", [
    "print %fd, %s:out, %d = %d",
    "print(%fd, %s:out, %d) = %d",
    "sys_read(%fd, %s:out, %d) = %d",
    "print sys_read(%fd, %s:out, %d) = (%d)",
])
def test_syscall_with_output_buffer_and_return_value(hl, action):
    hl.register_syscall("sys_read", action, logfile="log")
    Mem.strings = {0x100: "old"}
    syscall(hl, (3, 0x100, 64), 5, after={0x100: "hello"})
    assert hl.log() == ['syscall:sys_read(3(/etc/passwd), "hello", 64) = 5']


def test_syscall_error_is_negative(hl):
    hl.register_syscall("sys_open", "print %s = %d", logfile="log")
    Mem.strings = {0x100: "/nope"}
    syscall(hl, (0x100, 0), -2)
    assert hl.log() == ['syscall:sys_open("/nope") = -2']


def test_syscall_entry_only_action_logs_once_at_entry(hl):
    hl.register_syscall("sys_open", "print %s", logfile="log")
    Mem.strings = {0x100: "/etc/passwd"}
    syscall(hl, (0x100, 0), 3, after={0x100: "changed"})
    assert hl.log() == ['syscall:sys_open("/etc/passwd")']


def test_syscall_threads_do_not_mix(hl):
    hl.register_syscall("sys_close", "print %d = %d", logfile="log")
    enter, ret = [h["handler"] for h in hl.lp.manager.syscall_hooks]
    for handler, tid, retval in ((enter, 1, 0), (enter, 2, 0), (ret, 1, 10), (ret, 2, 20)):
        drive(handler(None, None, types.SimpleNamespace(pid=tid, retval=retval), tid))
    assert hl.log() == ["syscall:sys_close(1) = 10", "syscall:sys_close(2) = 20"]


@pytest.mark.parametrize("action", ["print(%fd, %d) = %d", "connect(%fd, %d) = %d", "print %fd, %d = %d"])
def test_uprobe_forms(hl, action):
    hl.register_uprobe("/lib/libc.so", "connect", action, logfile="log")
    drive(hl.up.handler(Regs((3, 0xffffffff)), is_enter=True, tgid_pid=1))
    drive(hl.up.handler(Regs(retval=0xfffffff0), is_enter=False, tgid_pid=1))
    assert hl.log() == ["libc.so:connect(3(/etc/passwd), -1) = -16"]


def test_integer_widths(hl):
    values = {"%d": "-10000", "%u": "4294957296", "%i": "-10000"}
    for fmt, want in values.items():
        assert drive(hl._format_value(fmt, 0xffffd8f0)) == want
    if hl.arch_bits == 64:
        assert drive(hl._format_value("%d", 0xffffffffffffd8f0)) == "-10000"
        assert drive(hl._format_value("%ld", 0x1_0000_0000)) == "4294967296"
        assert drive(hl._format_value("%lx", 0x1_0000_0000)) == "100000000"
    assert drive(hl._format_value("%ld", hl.ptr_mask)) == "-1"
    assert drive(hl._format_value("%lu", hl.ptr_mask)) == str(hl.ptr_mask)


def test_a_string_can_not_look_like_another_call(hl):
    hl.register_uprobe("/bin/a", "check", "print %s, %d", logfile="log")
    Mem.strings = {0x100: 'x", 7)\na:check("admin', 0x200: "caf\u00e9 \\n\x1b[2J\u2028"}
    drive(hl.up.handler(Regs((0x100, 1)), is_enter=True, tgid_pid=1))
    drive(hl.up.handler(Regs((0x200, 2)), is_enter=True, tgid_pid=1))
    assert hl.log() == [r'a:check("x\", 7)\na:check(\"admin", 1)',
                        'a:check("caf\u00e9 ' + r'\\n\x1b[2J\u2028", 2)']


def test_a_syscall_the_kernel_does_not_have_is_refused(hl):
    def check_name(name):
        raise ValueError("no system call")
    hl.lp.manager.syscalls.check_name = check_name
    with pytest.raises(ValueError, match="no system call"):
        hl.register_syscall("sys_bogus", "print %d")
    assert hl.list_hooks() == []


def test_nested_calls_with_missing_returns(hl):
    # The kernel reports the returns of at most 64 nested calls, so the ones
    # below that have an entry and no return.
    hl.register_uprobe("/bin/a", "rec", "print %d = %d", logfile="log")
    word = hl.arch_bits // 8
    for depth in range(5):
        drive(hl.up.handler(Regs((depth,), sp=0x1000 - 32 * depth), is_enter=True, tgid_pid=1))
    for depth in (1, 0):
        # x86 pops the return address, the others do not
        sp = 0x1000 - 32 * depth + (word if depth else 0)
        drive(hl.up.handler(Regs(retval=100 + depth, sp=sp), is_enter=False, tgid_pid=1))
    assert hl.log() == ["a:rec(1) = 101", "a:rec(0) = 100"]


@pytest.mark.parametrize("action", ["print %q", "sys_read(%fd, buf)", "print %d %d", "foo.bar"])
def test_unreadable_action_is_refused(hl, action):
    with pytest.raises(ValueError, match="hooklogger.md"):
        hl.register_syscall("sys_read", action)
    with pytest.raises(ValueError, match="hooklogger.md"):
        hl.register_uprobe("/bin/a", "f", action)
    assert hl.list_hooks() == []


@pytest.mark.parametrize("action,want", [
    ("break", (True, [], None)),
    ("bp print %d", (True, ["%d"], None)),
    ("break print f(%d) = %x", (True, ["%d"], ["%x"])),
    ("print", (False, [], None)),
    ("print_config(%s)", (False, ["%s"], None)),
    ("f() = %d", (False, [], ["%d"])),
    ("print %x64:out, %proc", (False, ["%x64:out", "%proc"], None)),
])
def test_grammar(hl, action, want):
    assert hl._parse_action(action) == want
