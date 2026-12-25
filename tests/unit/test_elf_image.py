"""Exported symbols of libraries without section headers, which nm can fail to read."""

import io
import logging
import os
import random
import struct
import types

import pytest
from elftools.elf.elffile import ELFFile

from penguin import stubs
from penguin.arch import arch_filter
from penguin.elf_image import ElfImage, ElfImageError
from penguin.init_plugin import InitContext
from penguin.plugin_manager import _import_plugin_classes

INIT = os.path.join(os.path.dirname(__file__), "../../pyplugins/init")
BASE = 0x10000          # address of the data segment: not its place in the file
NAMES = ["puts", "nvram_get", "nvram_set", "router_defaults"]       # puts is only used, not defined
KINDS = [(bits, end) for bits in (32, 64) for end in "<>"]


def library(bits=32, end="<", count="hash", machine=8, flags=0, bad_dynamic_offset=False):
    """A shared library with program headers only."""
    word, size = ("Q", 8) if bits == 64 else ("I", 4)
    def pack(fmt, *values): return struct.pack(end + fmt, *values)
    head = 64 + 3 * 56 if bits == 64 else 52 + 3 * 32
    names, offsets = b"\0", []
    for n in NAMES:
        offsets.append(len(names))
        names += n.encode() + b"\0"
    text = b"lan_ipaddr\0" + b"192.168.1.1\0" + b"wan_proto\0" + b"dhcp\0"
    at = {}
    body = b""

    def put(name, data):
        nonlocal body
        body += b"\0" * (-(head + len(body)) % 8)
        at[name] = head + len(body)
        body += data
    put("names", names)
    put("text", text)
    values = [0, 0x100, 0x104, BASE]
    table = b"\0" * (24 if bits == 64 else 16)
    for off, value, name in zip(offsets, values, NAMES):
        info, section = 0x10 | (1 if value == BASE else 2), 7 if value else 0
        table += pack("IBBHQQ", off, info, 0, section, value, 4) if bits == 64 else pack("IIIBBH", off, value, 4, info, 0, section)
    put("symbols", table)
    put("hash", pack("8I", 1, 5, 1, 0, 0, 0, 0, 0))
    # one bloom word, two buckets, chains for symbols 2 to 4: the second bucket starts at 3
    put("gnu", pack("4I", 2, 2, 1, 0) + pack(word, 0) + pack("5I", 2, 3, 11, 20, 31))
    first = len(body)
    row = lambda k, v: pack(f"3{word}", at["text"] + text.index(k), at["text"] + text.index(v), 0)    # noqa: E731
    data = row(b"lan_", b"192") + row(b"wan_", b"dhcp") + b"\0" * 3 * size
    tags = [(5, at["names"]), (6, at["symbols"]), (10, len(names))]
    tags += {"hash": [(4, at["hash"])], "gnu": [(0x6ffffef5, at["gnu"])], "mips": [(0x70000011, 5)], None: []}[count]
    dynamic = BASE + len(data)
    data += b"".join(pack(f"2{word}", *t) for t in tags + [(0, 0)])
    segments = [(1, 0, 0, head + first), (1, head + first, BASE, len(data)),
                (2, 0xb6 if bad_dynamic_offset else head + first + len(data) - 16, dynamic, 0 if bad_dynamic_offset else 16)]
    ident = b"\x7fELF" + bytes([bits // 32, 1 if end == "<" else 2, 1]) + bytes(9)
    out = ident + pack(f"HHI3{word}IHHHHHH", 3, machine, 1, 0, 64 if bits == 64 else 52, 0, flags,
                       64 if bits == 64 else 52, 56 if bits == 64 else 32, 3, 0, 0, 0)
    for kind, offset, vaddr, length in segments:
        out += pack("IIQQQQQQ", kind, 6, offset, vaddr, vaddr, length, length, 8) if bits == 64 else \
            pack("8I", kind, offset, vaddr, vaddr, length, length, 6, 4)
    return out + body + data


@pytest.mark.parametrize("bits,end", KINDS)
@pytest.mark.parametrize("count", ["hash", "gnu", "mips"])
@pytest.mark.parametrize("bad_dynamic_offset", [False, True])
def test_symbols(bits, end, count, bad_dynamic_offset):
    image = ElfImage(library(bits, end, count, bad_dynamic_offset=bad_dynamic_offset))
    assert {s.name: s.value for s in image.symbols()} == {"nvram_get": 0x100, "nvram_set": 0x104, "router_defaults": BASE}
    assert [s.name for s in image.symbols(undefined=True)] == NAMES


def test_unknown_number_of_symbols():
    for data in (library(count=None), library(count="mips", machine=40)):      # the MIPS tag means nothing on ARM
        with pytest.raises(ElfImageError, match="number of symbols"):
            ElfImage(data).symbols()


def test_damaged_files_end_in_one_kind_of_error():
    rng = random.Random(1)
    for bits, end in KINDS:
        for count in ("hash", "gnu", "mips"):
            good = library(bits, end, count)
            for i in range(400):
                data = bytearray(good[:rng.randrange(len(good))] if i % 2 else good)
                for _ in range(rng.randrange(1, 6)):
                    if data:
                        data[rng.randrange(len(data))] = rng.choice((0, 1, 0x7f, 0xff))
                try:
                    ElfImage(bytes(data)).symbols()
                except ElfImageError:
                    pass


def analyze(tmp_path, data, arch="mipsel"):
    root = tmp_path / "fs"
    (root / "usr/lib").mkdir(parents=True)
    (root / "usr/lib/libnvram.so").write_bytes(data)
    ids = types.SimpleNamespace(ArchId=types.SimpleNamespace(arch=arch))
    cls = dict(_import_plugin_classes(os.path.join(INIT, "library_symbols.py")))["LibrarySymbols"]
    cls = type("LibrarySymbols", (cls,), {"plugins": ids})
    plugin = cls.__new__(cls)
    plugin.ctx = InitContext(fs_archive=root / "none", extracted_fs=root, proj_dir=root,
                             static_dir=root / "s", patch_dir=root / "p")
    return plugin.library_info


@pytest.mark.parametrize("bits,end,arch", [(32, "<", "mipsel"), (32, ">", "mipseb"), (64, "<", "mips64el"), (64, ">", "mips64eb")])
def test_init_finds_functions_and_default_values(tmp_path, bits, end, arch):
    info = analyze(tmp_path, library(bits, end, bad_dynamic_offset=True), arch)
    assert set(info["symbols"]["/usr/lib/libnvram.so"]) == {"nvram_get", "nvram_set", "router_defaults"}
    assert info["nvram"]["/usr/lib/libnvram.so"] == {"lan_ipaddr": "192.168.1.1", "wan_proto": "dhcp"}


def test_init_names_a_library_it_cannot_read(tmp_path, caplog, monkeypatch):
    # Penguin's loggers don't propagate, so caplog must listen on this one itself.
    monkeypatch.setattr(logging.getLogger("penguin.init.library_symbols"), "handlers", [caplog.handler])
    good = library()
    info = analyze(tmp_path, good[:len(good) - 40])
    assert info["symbols"]["/usr/lib/libnvram.so"] == {}
    assert "libnvram.so exports" in caplog.text and "not intercepted" in caplog.text


def test_stubs():
    data = library()
    assert stubs._exported_symbols(io.BytesIO(data)) == {"nvram_get", "nvram_set", "router_defaults"}
    assert stubs._symbol_file_offset(io.BytesIO(data), "nvram_set") == 0x104
    for call in (lambda f: stubs._exported_symbols(f), lambda f: stubs._symbol_file_offset(f, "nvram_get")):
        with pytest.raises(stubs.StubError, match="stripped"):
            call(io.BytesIO(library(count=None)))


@pytest.mark.parametrize("flags,abi", [(0x5000400, "hard_float"), (0x5000200, "soft_float"), (0x5000000, "soft_float"),
                                       (0x602, "soft_float")])  # before EABI, 0x400 has another meaning
def test_arm_float_abi_without_sections(flags, abi):
    assert arch_filter(ELFFile(io.BytesIO(library(machine=40, flags=flags)))).abi == abi
