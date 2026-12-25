"""
Firmware whose loader ignores LD_PRELOAD.

``lib_inject`` reaches programs through ``LD_PRELOAD``. In uClibc that is a build
option, and some firmware was built without it. :func:`ignores_preload` tells.

:func:`plan` is the way around it: name the injected library as the first one
that each program needs (its first ``DT_NEEDED`` entry), which gives it the same
place in the symbol lookup. The edits are ``binary_patch`` actions, so the
firmware archive stays as it is.

There is no room for a new name in a finished program. But every program names
``libc.so.0``, and the end of a name is a name too: the library goes by
``c.so.0``.
"""

import os
import stat
import struct
import tarfile
from pathlib import PurePosixPath
from typing import Dict, List, NamedTuple, Optional, Tuple

from penguin.elf_image import DT_STRTAB, PT_DYNAMIC, PT_LOAD, ElfImage, ElfImageError

PT_INTERP = 3
DT_NEEDED, DT_SONAME = 1, 14
DT_MIPS_RLD_MAP_REL = 0x70000035
MAX_PROGRAM = 64 << 20
TAG = "link_programs"


class CannotEdit(Exception):
    """Why a program is left as it is."""


def is_uclibc_loader(path: str) -> bool:
    name = PurePosixPath(path).name
    return name.startswith("ld") and "uClibc" in name


def ignores_preload(loader: bytes) -> bool:
    """
    Whether this uClibc loader was built without LD_PRELOAD support.

    With it, the loader has the variable ``_dl_preload``, and the text
    "LD_PRELOAD" twice: to look it up, and in the list of variables that setuid
    programs don't get. Only when both signs agree is the answer yes.
    """
    try:
        symbols = {s.name for s in ElfImage(loader).symbols()}
    except ElfImageError:
        return False
    return bool(symbols) and "_dl_preload" not in symbols and loader.count(b"LD_PRELOAD\0") == 1


def interpreter(image: ElfImage) -> Optional[str]:
    """The loader that a program asks for. None for libraries and static programs."""
    segment = next((s for s in image.segments if s.type == PT_INTERP), None)
    return image.string(segment.vaddr) if segment else None


def _needed_first(image: ElfImage) -> Tuple[str, List[dict]]:
    """
    Edits that put one more DT_NEEDED entry before the others, and its name.

    The entry after the group of DT_NEEDED entries makes room and goes to the
    end, where the linker leaves a few empty entries.
    """
    segment = next(s for s in image.segments if s.type == PT_DYNAMIC)
    load = next((s for s in image.segments if s.type == PT_LOAD and s.vaddr <= segment.vaddr < s.vaddr + s.filesz), None)
    if load is None or segment.offset != load.offset + segment.vaddr - load.vaddr:
        raise CannotEdit("its header gives a wrong place for the dynamic section")
    entry = struct.Struct(f"{image.end}2{image.word}")
    data = image.data[segment.offset:segment.offset + segment.filesz]
    entries = list(entry.iter_unpack(data[:len(data) - len(data) % entry.size]))
    end = next((i for i, (tag, _) in enumerate(entries) if tag == 0), None)
    if end is None or entries[end:end + 2] != [(0, 0)] * 2:
        raise CannotEdit("no room in its dynamic section")
    strings = image.dynamic().get(DT_STRTAB, 0)
    first = next(i for i, (tag, _) in enumerate(entries) if tag == DT_NEEDED)
    after = next(i for i in range(first, end + 1) if entries[i][0] != DT_NEEDED)
    for tag, value in entries[first:after]:
        name = image.string(strings + value) or ""
        if name.startswith("libc.so."):
            break
    else:
        raise CannotEdit("it doesn't name libc")

    new = list(entries)
    new[first] = (DT_NEEDED, value + 3)
    new[first + 1:after + 1] = entries[first:after]
    if after < end:
        tag, moved = entries[after]
        if tag == DT_MIPS_RLD_MAP_REL:      # counted from the entry itself
            moved = (moved - (end - after) * entry.size) % (1 << 8 * struct.calcsize(image.word))
        new[end] = (tag, moved)

    def edit(start: int, stop: int) -> dict:
        def pack(part): return b"".join(entry.pack(*e) for e in part[start:stop]).hex()
        return {"file_offset": segment.offset + start * entry.size, "hex_bytes": pack(new), "expect": pack(entries),
                "why": "load lib_inject first: the loader ignores LD_PRELOAD", "tag": TAG}
    edits = [edit(first, after + 1)]
    if after < end:
        edits.append(edit(end, end + 1))
    return name[3:], edits


class Plan(NamedTuple):
    patches: Dict[str, List[dict]]      # program -> edits
    names: List[str]                    # what the edited programs call the library
    untouched: Dict[str, str]           # program -> why


class _Archive:
    """The files of a root filesystem archive by guest path."""

    def __init__(self, tar: tarfile.TarFile):
        self.members = {self._norm(m.name): m for m in tar}

    @staticmethod
    def _norm(path: str) -> str:
        return os.path.normpath("/" + path.lstrip("/"))

    def resolve(self, path: str) -> Optional[str]:
        """Follow links, also of directories on the way."""
        todo, at = [p for p in path.split("/") if p], "/"
        for _ in range(1000):
            if not todo:
                return at
            at = self._norm(os.path.join(at, todo.pop(0)))
            member = self.members.get(at)
            if member is not None and member.issym():
                if member.linkname.startswith("/"):
                    at = "/"
                else:
                    at = os.path.dirname(at)
                todo = [p for p in member.linkname.split("/") if p] + todo
        return None


def _edits(image: ElfImage, path: str, mode: int, static_files: dict, leave: set) -> Tuple[str, List[dict]]:
    if path in leave:
        raise CannotEdit("listed in lib_inject.link_programs_except")
    if mode & (stat.S_ISUID | stat.S_ISGID):
        raise CannotEdit("setuid or setgid")
    if static_files.get(path, {}).get("type", "binary_patch") != "binary_patch":
        raise CannotEdit("static_files replaces it")
    if DT_NEEDED not in image.dynamic():
        raise CannotEdit("it needs no library")
    return _needed_first(image)


def plan(fs_tar_path: str, static_files: dict, leave: List[str] = ()) -> Plan:
    """Edits for the programs whose loader ignores LD_PRELOAD."""
    leave = {_Archive._norm(p) for p in leave}
    ignoring, programs = set(), []
    with tarfile.open(fs_tar_path) as tar:
        archive = _Archive(tar)
        # In the order of the archive: going back means decompressing it again
        for path, member in sorted(archive.members.items(), key=lambda m: m[1].offset):
            if not member.isfile() or member.size > MAX_PROGRAM:
                continue
            with tar.extractfile(member) as f:
                magic = f.read(4)
                if magic != b"\x7fELF":
                    continue
                data = magic + f.read()
            if is_uclibc_loader(path) and ignores_preload(data):
                ignoring.add(path)
            loader = None
            try:
                image = ElfImage(data)
                loader = interpreter(image)
                # Libraries can name a loader too, to be run by hand
                if not loader or DT_SONAME in image.dynamic():
                    continue
                result = _edits(image, path, member.mode, static_files, leave)
            except (CannotEdit, ElfImageError) as e:
                if not loader:
                    continue
                result = str(e)
            programs.append((path, loader, result))

    patches, names, untouched = {}, set(), {}
    for path, loader, result in sorted(programs, key=lambda p: p[0]):
        if archive.resolve(loader) not in ignoring:
            continue
        if isinstance(result, str):
            untouched[path] = result
        else:
            name, patches[path] = result
            names.add(name)
    taken = [f"{d}/{n}" for d in _library_dirs(static_files) for n in sorted(names) if archive.resolve(f"{d}/{n}") in archive.members]
    if taken:
        raise CannotEdit(f"lib_inject.link_programs: the firmware already has {', '.join(taken)}")
    return Plan(patches, sorted(names), untouched)


def _library_dirs(static_files: dict) -> List[str]:
    """Where init linked lib_inject, next to each libc."""
    return [os.path.dirname(p) for p, a in static_files.items()
            if p.endswith("/lib_inject.so") and not p.startswith("/igloo/") and a.get("type") == "symlink"]


def links(static_files: dict, names: List[str]) -> dict:
    """static_files entries that make lib_inject available under these names."""
    return {f"{d}/{n}": dict(static_files[f"{d}/lib_inject.so"]) for d in _library_dirs(static_files) for n in names}
