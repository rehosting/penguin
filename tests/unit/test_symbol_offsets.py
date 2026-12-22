"""The static analysis stores symbol addresses; uprobes need file offsets
(pyplugins/apis/symbols.py), and so does the unwinder (pyplugins/apis/unwind.py)."""
import importlib.util
import io
import json
import lzma
import re
import struct
import sys
import types
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin

APIS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis"
LIB, PROG, FLAT = "/lib/a.so", "/bin/prog", "/lib/flat.so"


def elf(offset, addr, kind=3):
    """An ELF64 file with no sections: its code is at offset and loads at addr."""
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, kind, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, offset, addr, addr, 0x3000, 0x3000, 0x1000)
    return (header + load).ljust(offset + 0x3000, b"\0")


# In LIB the address of "work" is the file offset of "decoy".
STORED = {
    LIB: {"work": 0x2000, "decoy": 0x3000, "absolute": 0x999999},
    FLAT: {"flat": 0x1010},
    "/lib/gone.so": {"gone": 0x10},
    "/lib/broken.so": {"broken": 0x10},
}


@pytest.fixture
def symbols(tmp_path, monkeypatch):
    if importlib.util.find_spec("cxxfilt") is None:
        monkeypatch.setitem(sys.modules, "cxxfilt", types.ModuleType("cxxfilt"))
    if importlib.util.find_spec("ujson") is None:
        monkeypatch.setitem(sys.modules, "ujson", json)
    (tmp_path / "static").mkdir()
    with lzma.open(tmp_path / "static" / "LibrarySymbols.json.xz", "wt") as f:
        json.dump({"nvram": {}, "symbols": STORED}, f)
    files = {LIB: elf(0x1000, 0x2000), FLAT: elf(0x1000, 0x1000), "/lib/broken.so": b"\x7fELF"}
    opened = []

    def open_file(path):
        opened.append(path)
        return io.BytesIO(files[path]) if path in files else None

    fs = types.SimpleNamespace(open=open_file, exists=files.__contains__, _fs=None,
                               _resolve_path=lambda path: (path if path in files else None, None))
    lp = load_pyplugin(str(APIS / "symbols.py"), outdir=tmp_path,
                       args={"proj_dir": str(tmp_path)}, doubles={"static_fs": fs})
    lp.plugin.opened = opened
    return lp.plugin


def test_every_lookup_gives_the_file_offset(symbols):
    # Twice: a converted number is not converted again, although it is
    # also a valid address in the same file ("decoy" is at 0x2000).
    for _ in range(2):
        assert symbols.lookup(LIB, "work") == (LIB, 0x1000)
        assert symbols.lookup(LIB, "decoy") == (LIB, 0x2000)
        assert symbols.lookup("a.so", "work") == (LIB, 0x1000)
        assert symbols.find_all("work") == [(LIB, 0x1000)]
        assert symbols.get_offset(LIB, "work") == 0x1000
        assert symbols.load_symbols(LIB) == {"work": 0x1000, "decoy": 0x2000}
        assert symbols.lookup(FLAT, "flat") == (FLAT, 0x1010)


def test_resolve_offset(symbols):
    assert symbols.resolve_offset(LIB, 0x1004) == ("work", 4)
    assert symbols.resolve_offset(LIB, 0x2004) == ("decoy", 4)


def test_offsets_found_at_run_time_stay(symbols):
    symbols._load_symbols_db()
    for path in (LIB, PROG):
        symbols._update_cache(path, {"work": 0x2000})
        assert symbols.lookup(path, "work") == (path, 0x2000)


def test_only_files_with_the_symbol_are_read(symbols):
    symbols.find_all("flat")
    assert set(symbols.opened) == {FLAT}


def test_unreadable_file_gives_no_offset(symbols):
    assert symbols.find_all("broken") == []
    # Not in the guest: nothing to convert, and nothing to probe
    assert symbols.find_all("gone") == [("/lib/gone.so", 0x10)]


@pytest.mark.parametrize("path,base", [(LIB, 0x7F0000000000), (PROG, 0x400000)])
def test_unwinder_names_functions_by_file_offset(tmp_path, monkeypatch, path, base):
    # The unwinder can't be loaded without capstone; this test needs only its names.
    capstone = types.ModuleType("capstone")
    for const in set(re.findall(r"\bCS_[A-Z0-9_]+", (APIS / "unwind.py").read_text())):
        setattr(capstone, const, 0)
    for module in ("", ".arm", ".arm64", ".mips", ".ppc", ".x86", ".riscv"):
        monkeypatch.setitem(sys.modules, "capstone" + module, capstone)

    def mapping(base, offset, inode=1, name=path):
        return types.SimpleNamespace(base=base, size=0x1000, offset=offset, inode=inode, name=name, exec=True)

    # The code loads 0x1000 further from the base than it is in the file
    maps = [mapping(base, 0), mapping(base + 0x2000, 0x1000), mapping(base + 0x3000, 0x2000),
            mapping(base + 0x4000, 0, inode=0, name="")]

    def get_mappings():
        return maps
        yield

    symbols = types.SimpleNamespace(load_symbols=lambda p: {"first": 0, "work": 0x1010, "decoy": 0x2010})
    lp = load_pyplugin(
        str(APIS / "unwind.py"), outdir=tmp_path, args={"conf": {"core": {"arch": "x86_64"}}},
        doubles={"symbols": symbols, "osi": types.SimpleNamespace(get_mappings=get_mappings),
                 "static_fs": types.SimpleNamespace(open=lambda p: None)})
    lp.plugin._unwind_frame_heuristic = lambda *a: iter(())

    def name(ip):
        regs = types.SimpleNamespace(get_pc=lambda: ip, get_sp=lambda: 0x1000, REG_NAMES=(),
                                     get_register=lambda r: None, get_retaddr_portal=lambda: iter(()))
        return drive(lp.plugin.unwind(regs))[0]["repr"]

    assert name(base + 0x2010) == f"{path}!work+0x0"
    assert name(base + 0x2018) == f"{path}!work+0x8"
    assert name(base + 0x3018) == f"{path}!decoy+0x8"
    assert name(base + 0x4018) == f"{base + 0x4018:#x}"   # anonymous
