"""Firmware whose loader ignores LD_PRELOAD: telling, and making programs load lib_inject themselves."""

import io
import os
import struct
import tarfile
import types

import pytest

from penguin.elf_image import ElfImage
from penguin.init_plugin import InitContext
from penguin.loader_preload import CannotEdit, ignores_preload, links, plan
from penguin.plugin_manager import _import_plugin_classes

INIT = os.path.join(os.path.dirname(__file__), "../../pyplugins/init/lib_inject.py")
KINDS = [(bits, end) for bits in (32, 64) for end in "<>"]
LOADER = "/lib/ld-uClibc.so.0"
STATIC = {"/lib/lib_inject.so": {"type": "symlink", "target": "/igloo/lib_inject_o32.so"},
          "/igloo/dylibs/lib_inject.so": {"type": "symlink", "target": "/igloo/lib_inject_o32.so"}}


def elf(tags, strings, symbols=(), bits=32, end="<", interp=None, spare=4, bad_offset=False, extra=b""):
    """A file with one segment. `tags`: (tag, value), where a str value is a name."""
    word, size = ("Q", 8) if bits == 64 else ("I", 4)
    def pack(fmt, *values): return struct.pack(end + fmt, *values)
    count = 3 if interp else 2
    head = 64 + count * 56 if bits == 64 else 52 + count * 32
    table = b"\0" + b"".join(s.encode() + b"\0" for s in list(strings) + list(symbols))
    def name(s): return table.index(b"\0" + s.encode() + b"\0") + 1
    body, at = b"", {}
    for key, data in (("strings", table), ("interp", (interp or "").encode() + b"\0"), ("extra", extra), ("symbols", None), ("hash", None)):
        body += b"\0" * (-(head + len(body)) % 8)
        at[key] = head + len(body)
        if key == "symbols":
            data = b"\0" * (24 if bits == 64 else 16)
            for s in symbols:
                data += pack("IBBHQQ", name(s), 0x11, 0, 1, 64, 4) if bits == 64 else pack("IIIBBH", name(s), 64, 4, 0x11, 0, 1)
        elif key == "hash":
            data = pack("2I", 1, len(symbols) + 1)
        body += data
    body += b"\0" * (-(head + len(body)) % 8)
    dynamic = head + len(body)
    entries = [(t, name(v) if isinstance(v, str) else v) for t, v in tags]
    entries += [(4, at["hash"]), (5, at["strings"]), (6, at["symbols"]), (10, len(table))] + [(0, 0)] * spare
    data = b"".join(pack(f"2{word}", *e) for e in entries)
    total = dynamic + len(data)
    segments = [(1, 0, 0, total), (2, dynamic + (8 if bad_offset else 0), dynamic, len(data))]
    if interp:
        segments.append((3, at["interp"], at["interp"], len(interp) + 1))
    out = b"\x7fELF" + bytes([bits // 32, 1 if end == "<" else 2, 1]) + bytes(9)
    out += pack(f"HHI3{word}IHHHHHH", 2, 8, 1, 0, 64 if bits == 64 else 52, 0, 0, 64 if bits == 64 else 52, 56 if bits == 64 else 32, count, 0, 0, 0)
    for kind, offset, addr, length in segments:
        out += pack("IIQQQQQQ", kind, 6, offset, addr, addr, length, length, 8) if bits == 64 else pack("8I", kind, offset, addr, addr, length, length, 6, 4)
    return out + body + data


def loader(preload, readable=True, **kw):
    text = b"LD_PRELOAD\0LD_LIBRARY_PATH\0" + (b"LD_PRELOAD\0" if preload else b"")
    data = elf([(14, "ld-uClibc.so.0")], ["ld-uClibc.so.0"], ["_dl_debug"] + ["_dl_preload"] * preload, extra=text, **kw)
    return data if readable else data[:-60]


def program(needed=("libfoo.so", "libc.so.0"), after=(), **kw):
    kw.setdefault("interp", LOADER)
    return elf([(1, n) for n in needed] + list(after), needed, **kw)


def archive(tmp_path, files):
    path = tmp_path / "fs.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo("./" + name)
            mode, data = content if isinstance(content, tuple) else (0o755, content)
            info.mode = mode
            if isinstance(data, str):
                info.type, info.linkname = tarfile.SYMTYPE, data
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return path


def firmware(tmp_path, files, preload=False, **kw):
    return archive(tmp_path, {"lib/ld-uClibc.so.0": "ld-uClibc-1.so", "lib/ld-uClibc-1.so": loader(preload, **kw), **files})


def apply(data, edits):
    out = bytearray(data)
    for e in edits:
        old, new = bytes.fromhex(e["expect"]), bytes.fromhex(e["hex_bytes"])
        assert len(old) == len(new) and out[e["file_offset"]:][:len(old)] == old
        out[e["file_offset"]:e["file_offset"] + len(new)] = new
    return bytes(out)


def dynamic(data):
    """The dynamic section in order, up to its end."""
    image = ElfImage(data)
    segment = next(s for s in image.segments if s.type == 2)
    size = 16 if image.is_64 else 8
    raw = [struct.unpack_from(f"{image.end}2{image.word}", data, segment.vaddr + i) for i in range(0, segment.filesz, size)]
    raw = raw[:raw.index((0, 0))]
    names = [image.string(image.dynamic()[5] + v) for t, v in raw if t == 1]
    return names, raw, segment.vaddr, size


def test_loader_kinds():
    assert ignores_preload(loader(False)) and not ignores_preload(loader(True))
    # One sign alone, or a file that can't be read, is no reason to say anything
    assert not ignores_preload(elf([], [], ["_dl_preload"], extra=b"LD_PRELOAD\0"))
    assert not ignores_preload(loader(False) + b"LD_PRELOAD\0")
    assert not ignores_preload(loader(False, readable=False)[:200])
    assert not ignores_preload(b"#!/bin/sh")


@pytest.mark.parametrize("bits,end", KINDS)
@pytest.mark.parametrize("after", [(), ((15, 1), (0x70000035, 0x5000))])
def test_library_comes_first(tmp_path, bits, end, after):
    old = program(after=after, bits=bits, end=end)
    result = plan(firmware(tmp_path, {"bin/app": old}), STATIC)
    assert result.names == ["c.so.0"] and not result.untouched
    new = apply(old, result.patches["/bin/app"])
    names, raw, base, size = dynamic(new)
    before = dynamic(old)[1]
    assert names == ["c.so.0", "libfoo.so", "libc.so.0"] and len(raw) == len(before) + 1

    def meaning(entries):       # DT_MIPS_RLD_MAP_REL counts from its own place
        return sorted((t, v + base + i * size if t == 0x70000035 else v) for i, (t, v) in enumerate(entries) if t != 1)
    assert meaning(raw) == meaning(before)


def test_moved_relative_entry(tmp_path):
    old = program(after=((0x70000035, 0x5000),))
    new = apply(old, plan(firmware(tmp_path, {"bin/app": old}), STATIC).patches["/bin/app"])

    def target(data):
        _, raw, base, size = dynamic(data)
        return next(base + i * size + v for i, (t, v) in enumerate(raw) if t == 0x70000035)
    assert target(new) == target(old)


def test_programs_left_alone(tmp_path):
    files = {
        "bin/full": program(spare=1), "bin/shrunk": program(bad_offset=True), "bin/setuid": (0o4755, program()),
        "bin/nolibc": program(needed=("libfoo.so",)), "bin/listed": program(), "bin/replaced": program(),
        "bin/other": program(interp="/lib/ld-musl-mips.so.1"), "lib/libfoo.so": elf([(14, "libfoo.so")], ["libfoo.so"], interp=LOADER),
        "bin/static": elf([], []), "bin/script": b"#!/bin/sh\n", "bin/link": "app", "bin/app": program(),
    }
    static = {**STATIC, "/bin/replaced": {"type": "host_file"}, "/bin/app": {"type": "binary_patch"}}
    result = plan(firmware(tmp_path, files), static, ["/bin/listed"])
    assert list(result.patches) == ["/bin/app"]
    assert {k: v.split()[0:3] for k, v in result.untouched.items()} == {
        "/bin/full": ["no", "room", "in"], "/bin/shrunk": ["its", "header", "gives"], "/bin/setuid": ["setuid", "or", "setgid"],
        "/bin/nolibc": ["it", "doesn't", "name"], "/bin/listed": ["listed", "in", "lib_inject.link_programs_except"],
        "/bin/replaced": ["static_files", "replaces", "it"]}


def test_nothing_to_do_when_the_loader_supports_it(tmp_path):
    assert plan(firmware(tmp_path, {"bin/app": program()}, preload=True), STATIC) == ({}, [], {})


def test_links(tmp_path):
    assert links(STATIC, ["c.so.0"]) == {"/lib/c.so.0": STATIC["/lib/lib_inject.so"]}
    with pytest.raises(CannotEdit, match="already has /lib/c.so.0"):
        plan(firmware(tmp_path, {"bin/app": program(), "lib/c.so.0": b"x"}), STATIC)


@pytest.mark.parametrize("preload", [False, True])
def test_init_says_so(tmp_path, monkeypatch, preload):
    root = tmp_path / "fs"
    (root / "lib").mkdir(parents=True)
    (root / "lib/ld-uClibc-1.so").write_bytes(loader(preload))
    (root / "lib/ld-uClibc.so.0").symlink_to("ld-uClibc-1.so")
    cls = dict(_import_plugin_classes(INIT))["LibInjectSymlinks"]
    inst = object.__new__(type("LibInjectSymlinks", (cls,), {"plugins": types.SimpleNamespace()}))
    said = []
    monkeypatch.setitem(cls.patch.__globals__, "logger", types.SimpleNamespace(warning=said.append))
    inst.patch(InitContext(fs_archive=root, extracted_fs=root, proj_dir=root, static_dir=root, patch_dir=root))
    assert len(said) == (not preload) and all("/lib/ld-uClibc-1.so ignores LD_PRELOAD" in s for s in said)
