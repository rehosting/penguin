"""
penguin.missing_libraries
=========================

Which programs can't start because a shared library, or the loader itself, is
missing? Two sources, which don't depend on each other:

- :func:`check_filesystem` walks each program's needed libraries in the
  unpacked firmware, with the search rules of the loader that program uses.
- :func:`parse_loader_messages` recognizes the message a loader prints when it
  gives up. The ``loader_failures`` plugin ties it to the program that ran.

The filesystem check says "can't start" only if nothing in the firmware hints
at another outcome. A library that is somewhere else in the firmware, or a
search folder that is filled at run time, makes it a "maybe" with the reason.

Search rules, from the loaders' sources (glibc 2.31 ``elf/dl-load.c``, uClibc
0.9.30 and 0.9.33.2 and uClibc-ng ``ldso/ldso/dl-elf.c``, musl 1.2.5
``ldso/dynlink.c``). The default folders are compiled into the loader, so they
are read from its file. uClibc has build options that change the search and
leave no trace in the file; there, every folder that any build would search
counts.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Hashable, Iterable, List, NamedTuple, Optional, Tuple

from penguin.elf_image import ElfImage, ElfImageError
from penguin.static_analyses import resolve_in_root

DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH = 1, 14, 15, 29
ET_EXEC, ET_DYN = 2, 3

GLIBC, UCLIBC, MUSL = "glibc", "uClibc", "musl"

FALLBACK_FOLDERS = {
    GLIBC: ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32"],
    UCLIBC: ["/lib", "/usr/lib", "/usr/X11R6/lib"],
    MUSL: ["/lib", "/usr/local/lib", "/usr/lib"],
}
# musl has these built in, whatever file they name: lib<this>.so*
MUSL_BUILT_IN = re.compile(r"lib(?:c|pthread|rt|m|dl|util|xnet)\.")
# What is in these is made or mounted at run time; /igloo is Penguin's own.
RUNTIME_FOLDERS = ("/igloo", "/tmp", "/var", "/run", "/mnt", "/media", "/dev", "/proc", "/sys")

LIBRARY_PATH = re.compile(rb"LD_LIBRARY_PATH=[\"']?([^\s\"';&|\0]+)")
MOUNT = re.compile(rb"^[^#\n]*?\bmount\b[^\n;&|]*?\s(/[\w./-]+)[\"']?[ \t]*(?:$|[;&|>\n])", re.M)
SCRIPT_LIMIT = 1 << 20


# ---- what a loader prints ----

class LoaderMessage(NamedTuple):
    library: str
    needed_by: Optional[str]            # only musl says it
    exit_status: Tuple[int, ...]        # what this loader then exits with


# glibc elf/dl-error-skeleton.c fatal_error(), uClibc ldso/ldso/ldso.c, musl
# ldso/dynlink.c load_direct_deps(). glibc and musl exit with 127. uClibc
# exits with 16, or with 15 if the library was named by LD_PRELOAD.
_GLIBC = re.compile(
    r": error while loading shared libraries: (?P<library>[^:\n]+): cannot open shared object file: ")
# uClibc writes the name on its own, so the text can end there
_UCLIBC = re.compile(r": can't load library '(?P<library>[^'\n]+)(?:'|\Z)")
_MUSL = re.compile(
    r"Error loading shared library (?P<library>[^:\n]+): [^\n]*? \(needed by (?P<needed_by>[^)\n]+)\)")
UCLIBC_PRELOAD_STATUS = 15
# A message that has begun, but is not complete
_BEGUN = re.compile(r"(?:: can't load library '|Error loading shared library [^)\n]*)\Z")


def parse_loader_messages(text: str) -> List[LoaderMessage]:
    """The loader messages in ``text`` that name a missing library.

    Other complaints of a loader (a missing symbol, a damaged library, a
    preloaded library that glibc ignores) are not a missing library.
    """
    found = [LoaderMessage(m["library"], None, (127,)) for m in _GLIBC.finditer(text)]
    # A missing library of LD_PRELOAD gives the same words
    found += [LoaderMessage(m["library"], None, (16, UCLIBC_PRELOAD_STATUS)) for m in _UCLIBC.finditer(text)]
    found += [LoaderMessage(m["library"], m["needed_by"], (127,)) for m in _MUSL.finditer(text)]
    return found


class LoaderWatch:
    """Pairs a loader's messages with the exit that follows them.

    A message alone proves nothing: any program can print such words, and a
    shell script can go on after one. A process that prints it and then exits
    with the status its loader uses never got to run its own code.

    A process is whatever the caller can tell apart by equality. That must be
    more than the pid, which a later process or, after execve(), another
    program can have: not every process that writes is seen to exit. What such
    a process leaves behind then matches nothing, and is dropped in time.
    """

    MAX_PROCESSES = 64      # a loader exits right after its message
    MAX_MESSAGES = 64
    MAX_BEGUN = 1024

    def __init__(self) -> None:
        # Oldest first: its messages, and the start of one that isn't complete
        self._seen: Dict[Hashable, Tuple[List[LoaderMessage], str]] = {}

    def wrote(self, process: Hashable, text: str) -> None:
        """A process wrote ``text`` to its standard error. uClibc and musl
        write one message in several pieces."""
        messages, begun = self._seen.pop(process, ([], ""))
        text = begun + text
        # musl goes on to the next library
        messages += [m for m in parse_loader_messages(text) if m not in messages]
        rest = _BEGUN.search(text)
        begun = rest[0] if rest and len(rest[0]) <= self.MAX_BEGUN else ""
        if messages or begun:
            self._seen[process] = messages[:self.MAX_MESSAGES], begun
            if len(self._seen) > self.MAX_PROCESSES:
                del self._seen[next(iter(self._seen))]

    def exits(self, process: Hashable, status: int) -> List[LoaderMessage]:
        """The messages, if this exit is how a loader ends after them."""
        messages, _ = self._seen.pop(process, ([], ""))
        return [m for m in messages if status in m.exit_status]


# ---- what the firmware holds ----

class Reason(NamedTuple):
    """Why a name could not be resolved. ``maybe``: it may be there at run time."""
    text: str
    maybe: bool


class Missing(NamedTuple):
    name: str
    needed_by: Optional[str]    # None: the program itself asks for it
    reason: Reason
    loader: bool = False


class _Elf(NamedTuple):
    path: str                   # inside the firmware, links resolved
    kind: Tuple[bool, str, int]     # class, byte order, machine: all must match
    type: int
    interpreter: Optional[str]
    needed: List[str]
    soname: Optional[str]
    rpath: List[str]
    runpath: List[str]


def _split(entries: Iterable[str]) -> List[str]:
    return [folder for entry in entries for folder in entry.split(":") if folder]


def _under(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


class Firmware:
    """The parts of an unpacked root filesystem that matter to a loader."""

    def __init__(self, root: str, files: Optional[Iterable[str]] = None) -> None:
        self.root = str(root)
        self._elfs: Dict[str, Optional[_Elf]] = {}
        self._loaders: Dict[str, Optional[Tuple[str, List[str]]]] = {}
        self._real: Dict[str, Optional[str]] = {}
        self.files = sorted(files if files is not None else self._walk())
        self.by_name: Dict[str, List[str]] = {}
        for path in self.files:
            self.by_name.setdefault(path.rsplit("/", 1)[1], []).append(path)
        self.library_path_folders, self.mounts = self._read_scripts()

    def _walk(self) -> Iterable[str]:
        for folder, _, files in os.walk(self.root):
            for name in files:
                yield "/" + os.path.relpath(os.path.join(folder, name), self.root)

    def real(self, path: str) -> Optional[str]:
        """The path with all links followed as the guest would, or None if there is nothing."""
        if path not in self._real:
            host = resolve_in_root(self.root, path)
            self._real[path] = None if host is None else "/" + os.path.relpath(host, self.root)
        return self._real[path]

    def read(self, path: str, limit: int = -1) -> Optional[bytes]:
        real = self.real(path)
        if real is None or not os.path.isfile(self.root + real):
            return None
        try:
            with open(self.root + real, "rb") as f:
                return f.read(limit)
        except OSError:
            return None

    def folder_is_empty(self, path: str) -> bool:
        real = self.real(path)
        try:
            return real is None or not os.listdir(self.root + real)
        except OSError:
            return True

    def elf(self, path: str) -> Optional[_Elf]:
        """The file as an ELF image, or None if it isn't one that can be read."""
        real = self.real(path)
        if real is None:
            return None
        if real not in self._elfs:
            self._elfs[real] = self._parse(real)
        return self._elfs[real]

    def _parse(self, path: str) -> Optional[_Elf]:
        if self.read(path, 4) != b"\x7fELF":
            return None
        try:
            image = ElfImage(self.read(path) or b"")
            names = {tag: image.dynamic_strings(tag) if image.has_dynamic else []
                     for tag in (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH)}
            return _Elf(path, (image.is_64, image.end, image.machine), image.type, image.interpreter,
                        names[DT_NEEDED], next(iter(names[DT_SONAME]), None),
                        _split(names[DT_RPATH]), _split(names[DT_RUNPATH]))
        except ElfImageError:
            return None

    def _read_scripts(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Folders that a file names in LD_LIBRARY_PATH, and folders that a
        script or fstab mounts something on. Folder -> the first such file."""
        library_path: Dict[str, str] = {}
        mounts: Dict[str, str] = {}
        for path in self.files:
            host = self.root + path
            if os.path.islink(host) or not os.path.isfile(host):
                continue
            data = self.read(path) or b""
            for m in LIBRARY_PATH.finditer(data):
                for folder in m[1].decode("utf-8", "replace").split(":"):
                    folder = os.path.normpath(folder)
                    # Help texts have examples, such as /path/to/plugins.
                    if "$" not in folder and self.real("/" + folder[1:].split("/")[0]) not in (None, "/"):
                        library_path.setdefault(folder, path)
            if len(data) > SCRIPT_LIMIT or b"\0" in data:
                continue
            found = []
            if path.endswith("fstab"):
                found = [f[1] for f in map(bytes.split, data.splitlines())
                         if len(f) > 2 and not f[0].startswith(b"#")]
            elif data[:2] == b"#!" or path.startswith("/etc/"):
                found = [m[1] for m in MOUNT.finditer(data)]
            for folder in found:
                name = os.path.normpath(folder.decode("utf-8", "replace"))
                if name.startswith("/") and name != "/":
                    mounts.setdefault(name, path)
        return library_path, mounts

    # ---- the loader ----

    def loader(self, path: str) -> Optional[Tuple[str, List[str]]]:
        """Which C library a loader belongs to and its default folders, or
        None if it is a kind whose rules are not known here."""
        if path not in self._loaders:
            self._loaders[path] = self._read_loader(path)
        return self._loaders[path]

    def _read_loader(self, path: str) -> Optional[Tuple[str, List[str]]]:
        data = self.read(path) or b""
        if b"Error loading shared library" in data:
            libc = MUSL
        elif b"can't load library" in data:
            libc = UCLIBC
        elif b"error while loading shared libraries" in data:
            libc = GLIBC
        else:
            return None
        if libc == MUSL:
            # <prefix>/lib/ld-musl-ARCH.so.1 reads <prefix>/etc/ld-musl-ARCH.path
            prefix, name = os.path.dirname(os.path.dirname(path)), os.path.basename(path)
            listed = self.read(f"{prefix}/etc/{name.split('.so')[0]}.path")
            if listed is not None:
                return libc, [f for f in re.split(r"[:\n]", listed.decode("utf-8", "replace")) if f]
        if libc == GLIBC:
            folders = re.findall(rb"(?<=\0)(/[\w.+/-]*lib[\w.+/-]*)/(?=\0)", data)
        else:
            folders = [f for text in re.findall(rb"(?<=\0)(/[\w.+/-]*lib(?::/[\w.+/-]+)+)(?=\0)", data)
                       for f in text.split(b":")]
        names = list(dict.fromkeys(f.decode() for f in folders)) or list(FALLBACK_FOLDERS[libc])
        if libc == UCLIBC:
            names.append(os.path.dirname(path))
        if libc != MUSL:
            names += self._cache_folders()
        return libc, names

    def _cache_folders(self) -> List[str]:
        """The folders of the libraries in ld.so.cache, which ldconfig made
        from ld.so.conf. The loader reads only the cache."""
        cache = self.read("/etc/ld.so.cache") or b""
        paths = re.findall(rb"(/[\w.+/-]+\.so[\w.+-]*)\0", cache)
        return list(dict.fromkeys(os.path.dirname(p.decode()) for p in paths))

    def _conf_folders(self, path: str = "/etc/ld.so.conf", depth: int = 0) -> List[str]:
        folders: List[str] = []
        for line in (self.read(path) or b"").decode("utf-8", "replace").splitlines():
            words = line.split("#")[0].replace(",", " ").split()
            if words[:1] == ["include"] and depth < 4:
                for pattern in words[1:]:
                    where = os.path.normpath(os.path.join(os.path.dirname(path), pattern))
                    matcher = re.compile(re.escape(where).replace(r"\*", "[^/]*"))
                    for name in filter(matcher.fullmatch, self.files):
                        folders += self._conf_folders(name, depth + 1)
            else:
                folders += [w.split("=")[0] for w in words if w.startswith("/")]
        return folders

    # ---- one program ----

    def missing(self, program: _Elf) -> List[Missing]:
        """What keeps a program from starting. Empty: nothing found."""
        assert program.interpreter is not None
        interpreter = program.interpreter
        if self.real(interpreter) is None:
            folder = os.path.dirname(interpreter) or "/"
            return [Missing(interpreter, None, self._why(interpreter, program, [folder]), loader=True)]
        known = self.loader(interpreter)
        if known is None:
            return []
        libc, defaults = known
        found: List[Missing] = []
        names = {os.path.basename(interpreter)}
        paths = {self.real(interpreter)}
        # (object, the objects that led to it, the nearest first)
        todo: List[Tuple[_Elf, List[_Elf]]] = [(program, [])]
        while todo:
            needer, chain = todo.pop(0)
            for name in needer.needed:
                if name in names or (libc == MUSL and MUSL_BUILT_IN.match(name)):
                    continue
                names.add(name)
                folders = self._folders(libc, defaults, needer, chain, program)
                path, reason = self._find(libc, name, needer, folders, program)
                if path is None:
                    by = None if needer is program else needer.path
                    found.append(Missing(name, by, reason or self._why(name, program, folders)))
                    continue
                if path in paths:
                    continue
                paths.add(path)
                library = self.elf(path)
                if library is None:
                    continue
                if library.soname:
                    names.add(library.soname)
                todo.append((library, [needer] + chain))
        return found

    @staticmethod
    def _folders(libc: str, defaults: List[str], needer: _Elf, chain: List[_Elf], program: _Elf) -> List[str]:
        """The folders searched for what ``needer`` needs, without LD_LIBRARY_PATH."""
        def own(elf: _Elf, entries: List[str]) -> List[str]:
            origin = os.path.dirname(elf.path)
            return [re.sub(r"\$(?:ORIGIN\b|\{ORIGIN\})", lambda _: origin, e) for e in entries]

        folders: List[str] = []
        if libc == GLIBC:
            if not needer.runpath:
                for elf in [needer] + chain:
                    if not elf.runpath:
                        folders += own(elf, elf.rpath)
            folders += own(needer, needer.runpath)
        elif libc == MUSL:
            for elf in [needer] + chain:
                folders += own(elf, elf.runpath or elf.rpath)
        else:
            for elf in (needer, program):
                folders += own(elf, elf.rpath + elf.runpath)
        return list(dict.fromkeys(f for f in folders + defaults if f.startswith("/")))

    def _find(self, libc: str, name: str, needer: _Elf, folders: List[str],
              program: _Elf) -> Tuple[Optional[str], Optional[Reason]]:
        """(path, None) if the loader finds it, else (None, reason or None)."""
        places = []
        if "/" in name:
            direct = re.sub(r"\$(?:ORIGIN\b|\{ORIGIN\})", lambda _: os.path.dirname(needer.path), name)
            if not direct.startswith("/"):
                return None, Reason(f"{name} is relative to the folder the program is started in", True)
            places = [direct]
        if libc == UCLIBC or not places:
            places += [f"{folder}/{os.path.basename(name)}" for folder in folders]
        reason = None
        for place in places:
            data = self.read(place, 20)
            if data is None:
                continue
            library = self.elf(place)
            if library is not None and library.kind != program.kind:
                reason = reason or Reason(f"{place} is for another CPU", False)
            elif data[:4] == b"\x7fELF":
                return self.real(place), None
            elif not data:
                reason = reason or Reason(f"{place} is empty, perhaps not unpacked correctly", True)
            else:
                reason = reason or Reason(f"{place} is not a library", True)
        return None, reason

    def _why(self, name: str, program: _Elf, folders: List[str]) -> Reason:
        """Nothing was found: look for a hint that it is there at run time."""
        base = os.path.basename(name)
        for path in self.by_name.get(base, []):
            if self.real(path) is None:
                target = os.path.normpath(os.path.join(os.path.dirname(path), os.readlink(self.root + path)))
                maybe = any(_under(target, f) for f in (*RUNTIME_FOLDERS, *self.mounts)) or \
                    self.folder_is_empty(os.path.dirname(target))
                if maybe or os.path.dirname(path) in folders:
                    return Reason(f"{path} is a link to {target}, which the firmware doesn't have", maybe)
                continue
            library = self.elf(path)
            if library is not None and library.kind == program.kind:
                folder = os.path.dirname(path)
                by = self.library_path_folders.get(folder)
                if by:
                    return Reason(f"it is in {folder}, which is searched only with the LD_LIBRARY_PATH from {by}", True)
                if folder in self._conf_folders():
                    return Reason(f"it is in {folder}, which is searched only after ldconfig has run", True)
                return Reason(f"it is in {folder}, which is searched only if LD_LIBRARY_PATH names it", True)
        for folder, by in self.library_path_folders.items():
            if self.folder_is_empty(folder):
                return Reason(f"{by} adds {folder} to LD_LIBRARY_PATH, which is empty in the firmware", True)
        for folder in folders:
            if self.folder_is_empty(folder):
                for mount, by in self.mounts.items():
                    if _under(folder, mount):
                        return Reason(f"{by} mounts {mount}, and {folder} is empty in the firmware", True)
                if any(_under(folder, f) for f in RUNTIME_FOLDERS):
                    return Reason(f"the program also searches {folder}, which is empty in the firmware", True)
        return Reason("the firmware has no such file", False)

    def programs(self) -> List[_Elf]:
        """Every program that needs a loader. Libraries can name a loader too."""
        found = []
        for path in self.files:
            if os.path.islink(self.root + path):
                continue
            elf = self.elf(path)
            if elf and elf.interpreter and elf.type in (ET_EXEC, ET_DYN) and not elf.soname:
                found.append(elf)
        return found


def check_filesystem(root: str, files: Optional[Iterable[str]] = None) -> dict:
    """What no program in an unpacked root filesystem can find.

    :param root: The folder it is unpacked in.
    :param files: Its files as absolute guest paths, if the caller has them.
    :return: ``programs`` (how many need a loader), ``cant_start`` and
        ``maybe``. Each entry of the lists has ``missing``, ``loader`` (true
        if it is the loader itself), ``why``, and ``programs``: path -> the
        library that asks for it, or null if the program does.
    """
    firmware = Firmware(root, files)
    programs = firmware.programs()
    groups: Dict[Tuple[str, bool, Reason], Dict[str, Optional[str]]] = {}
    for program in programs:
        for m in firmware.missing(program):
            groups.setdefault((m.name, m.loader, m.reason), {})[program.path] = m.needed_by
    out: dict = {"programs": len(programs), "cant_start": [], "maybe": []}
    for (name, loader, reason), affected in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0][0])):
        out["maybe" if reason.maybe else "cant_start"].append({
            "missing": name, "loader": loader, "why": reason.text, "programs": affected})
    return out


def describe(entry: dict, limit: int = 3) -> str:
    """One line for the log about an entry of :func:`check_filesystem`."""
    names = list(entry["programs"])
    shown = ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")
    what = "its loader " if entry["loader"] else ""
    return f"{shown} can't start: {what}{entry['missing']} is missing ({entry['why']})"


def summary_line(result: dict) -> Optional[str]:
    """One plain sentence about a whole firmware, or None if nothing is missing."""
    affected = {path for entry in result["cant_start"] for path in entry["programs"]}
    if not affected:
        return None
    return (f"{len(affected)} of {result['programs']} programs can't start, because the firmware "
            f"lacks {', '.join(entry['missing'] for entry in result['cant_start'][:5])}"
            + (" and more" if len(result["cant_start"]) > 5 else ""))


def compare(result: Optional[dict], program: str, missing: str) -> Optional[str]:
    """What the filesystem check says about a program that failed in a run."""
    if not result:
        return None
    for kind in ("cant_start", "maybe"):
        for entry in result.get(kind) or []:
            if entry["missing"] == missing and program in entry["programs"]:
                return f"agrees: {entry['why']}" if kind == "cant_start" else f"expected it only maybe: {entry['why']}"
    return "disagrees: the firmware as unpacked has what the program needs"
