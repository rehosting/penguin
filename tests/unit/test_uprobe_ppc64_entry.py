"""Where a uprobe on a PowerPC64 function goes (Symbols.probe_offset)."""
import importlib.util
import io
import struct
import sys
import types
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

APIS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis"
PPC64, PPC, MIPS, X86_64 = 21, 20, 8, 62
FUNC, OBJECT = 0x12, 0x11   # global

# The file: code at 0x1000 loads at 0x11000, data at 0x2000 loads at 0x32000.
CODE, CODE_ADDR, DATA, DATA_ADDR = 0x1000, 0x11000, 0x2000, 0x32000


def elf(symbols, machine=PPC64, flags=2, order=">", sections=True, data=()):
    """An ELF64 library. symbols: (name, address, st_other[, type])."""
    out = bytearray(0x2200)

    def put(offset, fmt, *values):
        struct.pack_into(order + fmt, out, offset, *values)

    strtab = b"\0"
    put(0x200 + 24 * 0, "IBBHQQ", 0, 0, 0, 0, 0, 0)
    for i, (name, addr, other, *kind) in enumerate(symbols, 1):
        put(0x200 + 24 * i, "IBBHQQ", len(strtab), kind[0] if kind else FUNC, other, 1, addr, 16)
        strtab += name.encode() + b"\0"
    count = len(symbols) + 1
    out[0x400:0x400 + len(strtab)] = strtab
    put(0x600, "IIII", 1, count, 0, 0)          # DT_HASH: its length is the symbol count
    put(0x700, "12Q", 5, 0x400, 6, 0x200, 4, 0x600, 10, len(strtab), 11, 24, 0, 0)
    for i, value in enumerate(data):
        put(DATA + 8 * i, "Q", value)

    ident = b"\x7fELF" + bytes([2, 1 if order == "<" else 2, 1]) + bytes(9)
    put(0, "16sHHIQQQIHHHHHH", ident, 3, machine, 1, 0, 64, 0x800 if sections else 0,
        flags, 64, 56, 4, 64, 3 if sections else 0, 0)
    for i, (kind, perm, offset, addr, size) in enumerate((
            (1, 4, 0, 0, 0x900), (1, 5, CODE, CODE_ADDR, 0x1000),
            (1, 6, DATA, DATA_ADDR, 0x200), (2, 4, 0x700, 0x700, 96))):
        put(64 + 56 * i, "IIQQQQQQ", kind, perm, offset, addr, addr, size, size, 8)
    if sections:
        put(0x840, "IIQQQQIIQQ", 0, 2, 0, 0, 0x200, 24 * count, 2, 1, 8, 24)
        put(0x880, "IIQQQQIIQQ", 0, 3, 0, 0, 0x400, len(strtab), 0, 0, 1, 0)
    return bytes(out)


@pytest.fixture
def symbols(tmp_path, monkeypatch):
    if importlib.util.find_spec("cxxfilt") is None:
        monkeypatch.setitem(sys.modules, "cxxfilt", types.ModuleType("cxxfilt"))
    fs = types.SimpleNamespace(files={}, _fs=None)
    fs.open = lambda path: io.BytesIO(fs.files[path]) if path in fs.files else None
    lp = load_pyplugin(str(APIS / "symbols.py"), outdir=tmp_path,
                       args={"proj_dir": str(tmp_path)}, doubles={"static_fs": fs})
    lp.plugin.files = fs.files
    lp.plugin._symbols_cache, lp.plugin._symbols_loaded = {}, True
    return lp.plugin


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("sections", [True, False])
@pytest.mark.parametrize("bits,distance", [
    (0, 0), (1, 0), (2, 4), (3, 8), (4, 16), (5, 32), (6, 64), (7, 0)])
def test_elfv2_local_entry(symbols, order, sections, bits, distance):
    # The low bits are the symbol's visibility
    symbols.files["/lib/a.so"] = elf(
        [("work", CODE_ADDR + 0x100, bits << 5 | 3)], order=order, sections=sections)
    assert symbols.probe_offset("/lib/a.so", "work", CODE + 0x100) == CODE + 0x100 + distance


@pytest.mark.parametrize("machine", [PPC, MIPS, X86_64])
def test_other_architectures_are_unchanged(symbols, machine):
    symbols.files["/lib/a.so"] = elf([("work", CODE_ADDR, 3 << 5)], machine=machine)
    assert symbols.probe_offset("/lib/a.so", "work", CODE) == CODE


def test_offset_from_the_static_analysis(symbols):
    # LibrarySymbols stores the address. It stays the symbol's own.
    symbols.files["/lib/a.so"] = elf([("work", CODE_ADDR, 3 << 5)])
    symbols._symbols_cache["/lib/a.so"] = {"work": CODE_ADDR}
    for _ in range(2):
        path, offset = symbols.lookup("/lib/a.so", "work")
        assert symbols.probe_offset(path, "work", offset) == CODE + 8
    assert symbols._symbols_cache["/lib/a.so"] == {"work": CODE_ADDR}


def test_same_name_twice(symbols):
    symbols.files["/lib/a.so"] = elf(
        [("work", CODE_ADDR, 0), ("work", CODE_ADDR + 0x100, 3 << 5)])
    assert symbols.probe_offset("/lib/a.so", "work", CODE) == CODE
    assert symbols.probe_offset("/lib/a.so", "work", CODE + 0x100) == CODE + 0x108


@pytest.mark.parametrize("flags", [0, 1])
@pytest.mark.parametrize("stored", [DATA + 24, DATA_ADDR + 24])
def test_elfv1_descriptor(symbols, flags, stored):
    symbols.files["/lib/a.so"] = elf(
        [("work", DATA_ADDR + 24, 0), ("code", CODE_ADDR + 4, 0), ("table", DATA_ADDR, 0, OBJECT)],
        flags=flags, data=(1, 2, 3, CODE_ADDR + 0x40))
    assert symbols.probe_offset("/lib/a.so", "work", stored) == CODE + 0x40
    assert symbols.probe_offset("/lib/a.so", "code", CODE + 4) == CODE + 4
    assert symbols.probe_offset("/lib/a.so", "table", DATA) == DATA


@pytest.mark.parametrize("target", [0, DATA_ADDR, 0x999999])
def test_elfv1_descriptor_without_code(symbols, target):
    symbols.files["/lib/a.so"] = elf([("work", DATA_ADDR, 0)], flags=1, data=(target,))
    assert symbols.probe_offset("/lib/a.so", "work", DATA) is None


def test_unreadable_files_keep_the_symbol(symbols):
    symbols.files["/bin/script"] = b"#!/bin/sh\n"
    symbols.files["/lib/cut.so"] = elf([("work", CODE_ADDR, 3 << 5)])[:100]
    for path in ("/bin/script", "/lib/cut.so", "/missing"):
        assert symbols.probe_offset(path, "work", CODE) == CODE


class FakeSymbols:
    """'work' has a second entry point; 'lost' has a broken descriptor."""

    def lookup(self, path, symbol):
        return path, 0x100

    def find_all(self, symbol):
        return [("/lib/a.so", 0x100), ("/lib/broken.so", 0x200)]

    def probe_offset(self, path, symbol, offset):
        return None if symbol == "lost" or "broken" in path else offset + 8


@pytest.fixture
def uprobes(tmp_path, igloo_ko_isf):
    lp = load_pyplugin(str(APIS / "uprobes.py"), outdir=tmp_path,
                       args={"conf": {"core": {"arch": "powerpc64"}}},
                       real_isf=igloo_ko_isf, doubles={
                           "symbols": FakeSymbols(),
                           "static_fs": types.SimpleNamespace(get_size=lambda path: 0x1000)})
    lp.plugin.errors = []
    lp.plugin.logger.error = lp.plugin.errors.append
    return lp.plugin


@pytest.mark.parametrize("path,symbol,placed,errors", [
    ("/lib/a.so", "work", [0x108], 0),
    (None, "work", [0x108], 1),
    ("/lib/a.so", 0x100, [0x100], 0),    # an offset is used as given
    ("/lib/a.so", "lost", [], 1),
])
def test_probe_placement(uprobes, path, symbol, placed, errors):
    uprobes.uprobe(path, symbol)(lambda regs: None)
    assert [config["offset"] for config, _ in uprobes._pending_uprobes] == placed
    assert len(uprobes.errors) == errors
    assert all("descriptor" in e for e in uprobes.errors)
