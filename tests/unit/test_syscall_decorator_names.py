"""The names ``syscalls.syscall()`` accepts and the hook each one registers."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_module

SYSCALLS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "syscalls.py"


@pytest.fixture
def register(igloo_ko_isf):
    """register(name, **kw) -> (hook config, warnings)"""
    mod, _mgr = load_module(str(SYSCALLS), real_isf=igloo_ko_isf)
    inst = mod.Syscalls.__new__(mod.Syscalls)
    inst._pending_hooks = []
    warnings = []
    inst.logger = SimpleNamespace(warning=warnings.append)

    def _register(*args, **kwargs):
        inst.syscall(*args, **kwargs)(lambda *a: None)
        return inst._pending_hooks[-1][0], warnings
    return _register


@pytest.mark.parametrize("args, kwargs, enter, ret", [
    (("all",), {}, True, None),
    (("all",), {"on_return": True}, None, True),
    (("all",), {"on_enter": True, "on_return": True}, True, True),
    (("on_all_sys_enter",), {}, True, False),
    (("on_all_sys_return",), {}, False, True),
])
def test_every_syscall(register, args, kwargs, enter, ret):
    hook, warnings = register(*args, **kwargs)
    assert hook["on_all"] is True and hook["name"] == ""
    assert bool(hook["on_enter"]) == bool(enter) and bool(hook["on_return"]) == bool(ret)
    assert warnings == []


@pytest.mark.parametrize("name, expected", [
    ("sys_open", "sys_open"),
    ("on_sys_execve_enter", "execve"),
    ("on_sys_rt_sigaction_return", "rt_sigaction"),
])
def test_one_syscall(register, name, expected):
    hook, warnings = register(name)
    assert hook["name"] == expected and not hook["on_all"]
    assert warnings == []


@pytest.mark.parametrize("args", [(), ("unknown",), ("on_unknown_sys_enter",)])
def test_a_hook_that_names_no_syscall_warns(register, args):
    _hook, warnings = register(*args)
    assert len(warnings) == 1 and "will never run" in warnings[0]
