"""Backtraces from a uprobe at the start of a function (pyplugins/apis/unwind.py)."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import drive, load_pyplugin

pytest.importorskip("capstone")

UNWIND = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "unwind.py"
BASE = 0x400000
SYMBOLS = {"before": 0x100, "probed": 0x200, "direct": 0x300, "after": 0x340, "outer": 0x400}
WORD = 8


class Memory:
    def __init__(self, words):
        self.words = words

    def read_bytes(self, addr, size):
        return b"".join(self.words.get(a, 0).to_bytes(WORD, "little")
                        for a in range(addr, addr + size, WORD))
        yield


class Regs:
    REG_NAMES = ["fp"]

    def __init__(self, pc, ret):
        self.pc, self.ret = pc, ret

    def get_pc(self):
        return self.pc

    def get_sp(self):
        return 0x7000

    def get_register(self, name):
        return 0x7010 if name == "fp" else None

    def get_retaddr_portal(self):
        return self.ret
        yield


def unwind(tmp_path, pc, ret):
    def get_mappings():
        return [SimpleNamespace(name="/bin/prog", base=BASE, size=0x1000, exec=True, offset=0, inode=1)]
        yield

    # The frame pointer is the caller's: its frame returns to outer
    mem = Memory({0x7010: 0x7020, 0x7018: BASE + 0x410})
    lp = load_pyplugin(
        str(UNWIND), outdir=tmp_path, args={"conf": {"core": {"arch": "aarch64"}}},
        doubles={
            "mem": mem,
            "osi": SimpleNamespace(get_mappings=get_mappings),
            "symbols": SimpleNamespace(load_symbols=lambda path: SYMBOLS),
            "static_fs": SimpleNamespace(open=lambda path: None),
        })
    return [(f["symbol"], f["repr"].rpartition("+")[2]) for f in drive(lp.plugin.unwind(Regs(pc, ret)))]


def test_function_entry_names_the_function_and_its_caller(tmp_path):
    frames = unwind(tmp_path, BASE + 0x200, BASE + 0x310)
    assert frames[:3] == [("probed", "0x0"), ("direct", "0x10"), ("outer", "0x10")]


def test_call_at_the_end_of_a_function(tmp_path):
    # e.g. a call to abort(): the return address is the next function's start
    frames = unwind(tmp_path, BASE + 0x200, BASE + 0x340)
    assert frames[:2] == [("probed", "0x0"), ("direct", "0x40")]


def test_inside_a_function_the_return_register_is_not_used(tmp_path):
    frames = unwind(tmp_path, BASE + 0x208, BASE + 0x310)
    assert [f[0] for f in frames[:2]] == ["probed", "outer"]
