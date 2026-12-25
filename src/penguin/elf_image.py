"""
Read an ELF file the way the guest's loader does: through its program headers.

Section headers are optional at run time, and tools that shrink firmware drop
them. Some also leave a wrong file offset and size for the dynamic section,
which the loader never uses. ``nm`` then says "file format not recognized",
although the exported names are still there for the loader to find.

So addresses are looked up in the PT_LOAD segments, also that of the dynamic
section.
"""

import struct
from typing import Dict, List, NamedTuple, Tuple

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
EM_MIPS = 8
DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ = 4, 5, 6, 10
DT_GNU_HASH = 0x6ffffef5
DT_MIPS_SYMTABNO = 0x70000011
SHN_UNDEF = 0
MAX_NAME = 4096


class ElfImageError(ValueError):
    """The file is damaged, or lacks what was asked for."""


class Symbol(NamedTuple):
    name: str
    value: int
    size: int
    bind: int
    type: int
    shndx: int


class Segment(NamedTuple):
    type: int
    offset: int
    vaddr: int
    filesz: int


class ElfImage:
    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"\x7fELF" or len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ElfImageError("not an ELF file")
        self.is_64 = data[4] == 2
        self.end = "<" if data[5] == 1 else ">"
        self.word = "Q" if self.is_64 else "I"
        self.type, self.machine = self._unpack("HH", 16)
        phoff, = self._unpack(self.word, 32 if self.is_64 else 28)
        entsize, count = self._unpack("HH", 54 if self.is_64 else 42)
        self.segments: List[Segment] = []
        for i in range(count):
            at = phoff + i * entsize
            if self.is_64:
                kind, _, offset, vaddr, _, filesz = self._unpack("IIQQQQ", at)
            else:
                kind, offset, vaddr, _, filesz = self._unpack("IIIII", at)
            self.segments.append(Segment(kind, offset, vaddr, filesz))

    def _unpack(self, fmt: str, offset: int) -> tuple:
        try:
            return struct.unpack_from(self.end + fmt, self.data, offset)
        except (struct.error, OverflowError):
            raise ElfImageError(f"file ends before offset {offset:#x}") from None

    def read(self, address: int) -> bytes:
        """What the file holds from this address to the end of its segment."""
        for s in self.segments:
            if s.type == PT_LOAD and s.vaddr <= address < s.vaddr + s.filesz:
                return self.data[s.offset + address - s.vaddr:s.offset + s.filesz]
        raise ElfImageError(f"address {address:#x} is not in the file")

    def _words(self, address: int, count: int, fmt: str = "I") -> tuple:
        try:
            return struct.unpack_from(f"{self.end}{count}{fmt}", self.read(address))
        except struct.error:
            raise ElfImageError(f"table at {address:#x} is cut off") from None

    @property
    def has_dynamic(self) -> bool:
        return any(s.type == PT_DYNAMIC for s in self.segments)

    @property
    def interpreter(self) -> str | None:
        """The loader the program asks the kernel for, or None if it needs none."""
        segment = next((s for s in self.segments if s.type == PT_INTERP), None)
        if segment is None:
            return None
        name = self.data[segment.offset:segment.offset + segment.filesz].split(b"\0")[0]
        return name.decode("utf-8", errors="replace")

    def dynamic_entries(self) -> List[Tuple[int, int]]:
        """The dynamic section in file order. A tag can be there more than once."""
        segment = next((s for s in self.segments if s.type == PT_DYNAMIC), None)
        if segment is None:
            raise ElfImageError("no dynamic section")
        entries = []
        for tag, value in struct.iter_unpack(f"{self.end}2{self.word}", self._whole(self.read(segment.vaddr), 16 if self.is_64 else 8)):
            if tag == 0:
                return entries
            entries.append((tag, value))
        raise ElfImageError("the dynamic section has no end")

    def dynamic(self) -> Dict[int, int]:
        """The dynamic section: tag -> value, the first one if there are more."""
        tags: Dict[int, int] = {}
        for tag, value in self.dynamic_entries():
            tags.setdefault(tag, value)
        return tags

    def dynamic_strings(self, tag: int) -> List[str]:
        """The names that all entries with this tag stand for, such as DT_NEEDED."""
        entries = self.dynamic_entries()
        table = next((value for t, value in entries if t == DT_STRTAB), None)
        found = []
        for t, value in entries:
            if t != tag:
                continue
            if table is None:
                raise ElfImageError("no string table")
            name, end, _ = self.read(table + value)[:MAX_NAME].partition(b"\0")
            if not end:
                raise ElfImageError(f"the name at {table + value:#x} has no end")
            found.append(name.decode("utf-8", errors="replace"))
        return found

    @staticmethod
    def _whole(data: bytes, size: int) -> bytes:
        return data[:len(data) - len(data) % size]

    def _symbol_count(self, tags: Dict[int, int]) -> int:
        """The file has no field for this. The hash tables cover all symbols that can be looked up."""
        if DT_HASH in tags:
            return self._words(tags[DT_HASH], 2)[1]
        if self.machine == EM_MIPS and DT_MIPS_SYMTABNO in tags:
            return tags[DT_MIPS_SYMTABNO]
        if DT_GNU_HASH not in tags:
            raise ElfImageError("no hash table, so the number of symbols is unknown")
        table = tags[DT_GNU_HASH]
        buckets, first, bloom, _ = self._words(table, 4)
        chains = table + 16 + bloom * (8 if self.is_64 else 4) + buckets * 4
        last = max(self._words(chains - buckets * 4, buckets), default=0) if buckets else 0
        if last < first:
            return first
        for hash_, in struct.iter_unpack(self.end + "I", self._whole(self.read(chains + (last - first) * 4), 4)):
            last += 1
            if hash_ & 1:       # end of the last chain
                return last
        raise ElfImageError("the hash table has no end")

    def symbols(self, undefined: bool = False) -> List[Symbol]:
        """The dynamic symbols that the file defines, or also those it only uses."""
        tags = self.dynamic()
        if DT_SYMTAB not in tags or DT_STRTAB not in tags:
            raise ElfImageError("no dynamic symbol table")
        count = self._symbol_count(tags)
        names = self.read(tags[DT_STRTAB])[:tags.get(DT_STRSZ)]
        entry = struct.Struct(self.end + ("IBBHQQ" if self.is_64 else "IIIBBH"))
        table = self.read(tags[DT_SYMTAB])
        if count * entry.size > len(table):
            raise ElfImageError(f"the symbol table is cut off ({count} symbols expected)")
        found = []
        for fields in entry.iter_unpack(table[:count * entry.size]):
            if self.is_64:
                name, info, _, shndx, value, size = fields
            else:
                name, value, size, info, _, shndx = fields
            end = names.find(b"\0", name, name + MAX_NAME)
            if (undefined or shndx != SHN_UNDEF) and end > name:
                found.append(Symbol(names[name:end].decode("utf-8", errors="replace"), value, size, info >> 4, info & 15, shndx))
        return found

    def string(self, address: int) -> str | None:
        """The text at an address, or None if there is none."""
        try:
            text, end, _ = self.read(address).partition(b"\0")
            return text.decode("utf-8") if end else None
        except (ElfImageError, UnicodeDecodeError):
            return None
