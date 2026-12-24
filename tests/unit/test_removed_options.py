"""Options that never worked are refused, with the supported form named."""
from pathlib import Path

import pytest
from pydantic import ValidationError

from penguin.penguin_config import structure
from penguin.testing import load_module

SYSCALLS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "syscalls.py"


def test_syscall_all_is_refused(igloo_ko_isf):
    mod, _mgr = load_module(str(SYSCALLS), real_isf=igloo_ko_isf)
    inst = mod.Syscalls.__new__(mod.Syscalls)
    inst._pending_hooks = []
    with pytest.raises(ValueError, match="on_all_sys_enter"):
        inst.syscall("all", on_return=True)
    for name, enter in (("on_all_sys_enter", True), ("on_all_sys_return", False)):
        inst.syscall(name)(lambda *a: None)
        hook = inst._pending_hooks[-1][0]
        assert hook["on_all"] and hook["on_enter"] is enter and hook["on_return"] is not enter


def test_file_snapshot_backend_is_refused():
    with pytest.raises(ValidationError, match="snapshot.backend\n.*should be 'internal'"):
        structure.Core(version=2, snapshot={"backend": "file", "save_at": "manual"})
    # Existing projects, and configs saved with a snapshot, may name it.
    core = structure.Core(version=2, snapshot={"backend": "internal", "save_at": "manual"})
    assert core.snapshot.backend == "internal"
