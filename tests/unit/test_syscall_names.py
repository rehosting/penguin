"""Syscalls.check_name: which names a hook can never fire for."""
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

SYSCALLS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "syscalls.py"


@pytest.fixture
def syscalls(tmp_path, igloo_ko_isf):
    p = load_pyplugin(str(SYSCALLS), outdir=tmp_path, real_isf=igloo_ko_isf, call_init=False).plugin
    p._syscall_info_table = dict.fromkeys(["open", "openat", "mips_mmap2", "newuname", "llseek", "select", "stat64"])
    return p


@pytest.mark.parametrize("name", ["open", "sys_open", "_sys_openat", "_llseek", "compat_sys_select", "arm64_sys_openat",
                                  "all", "unknown", "", "on_sys_bogus_enter"])
def test_names_that_pass(syscalls, name):
    syscalls.check_name(name)


@pytest.mark.parametrize("name, similar", [
    ("sys_mmap2", "sys_mips_mmap2"), ("uname", "sys_newuname"), ("stat", "sys_stat64"),
    ("_newselect", "sys_select"), ("opneat", "sys_openat")])
def test_similar_names_are_listed(syscalls, name, similar):
    with pytest.raises(ValueError, match=f"no system call '{name}'.*Similar: .*{similar}"):
        syscalls.check_name(name)


def test_nothing_similar(syscalls):
    with pytest.raises(ValueError, match="'zzz'[.]$"):
        syscalls.check_name("zzz")


def test_any_name_passes_before_the_guest_has_booted(syscalls):
    syscalls._syscall_info_table = {}
    syscalls.check_name("zzz")
