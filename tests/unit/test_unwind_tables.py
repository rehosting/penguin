"""Backtraces with a file's own unwind tables (pyplugins/apis/unwind.py)."""
import importlib.util
import io
import re
import struct
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from penguin.testing import drive, load_pyplugin

UNWIND = Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "unwind.py"
PROG = "/bin/prog"
INDEX, FRAMES = 0x400200, 0x400300
# The code is at 0x1000 in the file and loads at 0x402000.
CODE, CODE_ADDR = 0x1000, 0x402000
RBP, RSP, RA = 6, 7, 16


def def_cfa(reg, offset):
    return bytes([0x0C, reg, offset])


def saved(reg, words):
    return bytes([0x80 | reg, words])   # at CFA - 8 * words


UNDEFINED_RA = bytes([0x07, RA])
# Function: its unwind rules. The CFA is the stack pointer before the call.
FUNCTIONS = {
    "leaf": def_cfa(RSP, 8),
    "mid": def_cfa(RSP, 0x40) + saved(RBP, 2),
    "outer": def_cfa(RBP, 16) + saved(RBP, 2),
    "start": UNDEFINED_RA,
}
ADDR = {name: CODE_ADDR + 0x100 * i for i, name in enumerate(FUNCTIONS)}


def elf(functions, sections):
    """An x86-64 program, with .eh_frame and its index."""
    def record(body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<I", len(body)) + body

    frames = record(struct.pack("<IB3s", 0, 1, b"zR\0") + bytes([1, 0x78, RA, 1, 0x1B]) + def_cfa(RSP, 8) + saved(RA, 1))
    table = b""
    for name, rules in functions.items():
        at = FRAMES + len(frames)
        table += struct.pack("<ii", ADDR[name] - INDEX, at - INDEX)
        frames += record(struct.pack("<IiIB", at + 4 - FRAMES, ADDR[name] - (at + 8), 0x100, 0) + rules)
    index = b"\x01\x1b\x03\x3b" + struct.pack("<iI", FRAMES - INDEX - 4, len(functions)) + table

    out = bytearray(0x1400)
    out[0x200:0x200 + len(index)] = index
    out[0x300:0x300 + len(frames)] = frames
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    out[0:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0, 64, 0x800 if sections else 0,
                            0, 64, 56, 3, 64, 3 if sections else 0, 2 if sections else 0)
    for i, (kind, perm, offset, addr, size) in enumerate((
            (1, 4, 0, 0x400000, 0x900), (1, 5, CODE, CODE_ADDR, 0x400), (0x6474E550, 4, 0x200, INDEX, len(index)))):
        struct.pack_into("<IIQQQQQQ", out, 64 + 56 * i, kind, perm, offset, addr, addr, size, size, 8)
    if sections:
        names = b"\0.eh_frame\0.shstrtab\0"
        out[0x700:0x700 + len(names)] = names
        struct.pack_into("<IIQQQQIIQQ", out, 0x840, 1, 1, 2, FRAMES, 0x300, len(frames), 0, 0, 8, 0)
        struct.pack_into("<IIQQQQIIQQ", out, 0x880, 11, 3, 0, 0, 0x700, len(names), 0, 0, 1, 0)
    return bytes(out)


@pytest.fixture(autouse=True)
def capstone(monkeypatch):
    """The unwinder can't be loaded without capstone; these tests need only its names."""
    if importlib.util.find_spec("capstone") is None:
        module = ModuleType("capstone")
        for const in set(re.findall(r"\bCS_[A-Z0-9_]+", UNWIND.read_text())):
            setattr(module, const, 0)
        for name in ("", ".arm", ".arm64", ".mips", ".ppc", ".x86", ".riscv"):
            monkeypatch.setitem(sys.modules, "capstone" + name, module)


class Memory:
    def __init__(self, words):
        self.words = words

    def read_bytes(self, addr, size):
        return b"".join(self.words.get(a, 0).to_bytes(8, "little") for a in range(addr, addr + size, 8))
        yield


class Regs:
    REG_NAMES = ["rbp"]

    def get_pc(self):
        return ADDR["leaf"] + 4

    def get_sp(self):
        return 0x7000

    def get_register(self, name):
        return {"rbp": 0x1111, "rsp": 0x7000}.get(name)


# leaf's caller is mid, which saved outer's rbp. outer's frame is found
# through that rbp only.
STACK = {
    0x7000: ADDR["mid"] + 0x10,      # leaf's return address; mid's stack pointer is 0x7008
    0x7008 + 0x30: 0x7100,           # rbp, saved by mid
    0x7008 + 0x38: ADDR["outer"] + 0x100,   # outer ends with this call
    0x7100: 0x2222, 0x7108: ADDR["start"] + 0x10,
}


def unwind(tmp_path, data):
    def get_mappings():
        return [SimpleNamespace(name=PROG, base=0x400000, size=0x1000, exec=False, offset=0, inode=1),
                SimpleNamespace(name=PROG, base=CODE_ADDR, size=0x1000, exec=True, offset=CODE, inode=1)]
        yield

    lp = load_pyplugin(
        str(UNWIND), outdir=tmp_path, args={"conf": {"core": {"arch": "x86_64"}}},
        doubles={
            "mem": Memory(STACK),
            "osi": SimpleNamespace(get_mappings=get_mappings),
            "symbols": SimpleNamespace(load_symbols=lambda path: {n: a - CODE_ADDR + CODE for n, a in ADDR.items()}),
            "static_fs": SimpleNamespace(open=lambda path: io.BytesIO(data)),
        })
    warnings = []
    lp.plugin.logger.warning = warnings.append

    def guess(sp, *args):
        return (ADDR["outer"] + 0x10, sp + 0x20) if sp < 0x7020 else None
        yield
    lp.plugin._unwind_frame_heuristic = guess
    return [drive(lp.plugin.unwind(Regs())) for _ in range(2)][-1], warnings


@pytest.mark.parametrize("sections", [True, False])
def test_callers_come_from_the_tables(tmp_path, sections):
    frames, warnings = unwind(tmp_path, elf(FUNCTIONS, sections))
    assert [f["symbol"] for f in frames] == ["leaf", "mid", "outer", "start"]
    assert [f["method"] for f in frames] == ["dwarf"] * 4
    assert not any(f["guessed"] for f in frames)
    assert warnings == []


@pytest.mark.parametrize("sections", [True, False])
def test_function_without_a_table_is_guessed(tmp_path, sections):
    frames, warnings = unwind(tmp_path, elf({"mid": FUNCTIONS["mid"]}, sections))
    assert [(f["symbol"], f["guessed"]) for f in frames[:2]] == [("leaf", False), ("outer", True)]
    assert frames[1]["repr"].endswith(" (guessed)")
    assert warnings == []


@pytest.mark.parametrize("sections", [True, False])
def test_broken_tables_are_reported_once(tmp_path, sections):
    unknown = {"leaf": b"\x3f", "mid": b"\x3f", "outer": b"\x3f"}   # no such instruction
    frames, warnings = unwind(tmp_path, elf(unknown, sections))
    assert [f["symbol"] for f in frames[:2]] == ["leaf", "outer"]
    assert len(warnings) == 1 and PROG in warnings[0]
