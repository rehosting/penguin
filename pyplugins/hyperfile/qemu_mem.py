import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple, Union

import cffi
from pydantic import Field
from penguin import Plugin, PluginArgs


PAGE_SIZE = 4096
MIB = 1024 * 1024
GIB = 1024 * MIB
DEFAULT_MMAP_SIZE = 16 * MIB
APERTURE_NAME = "penguin-mmap-aperture"

# Where each guest machine has room for the aperture: (start, end) gaps in order
# of preference. No fixed device sits in a gap, but RAM can reach into one when
# core.mem is large, and then the next is used. Checked against `info mtree -f`.
# The aperture has the lowest priority of anything in the memory map, so
# whatever shares its address hides it.
# malta: 0x20000000-0xffffffff can all be RAM. Below that, this is the gap
# between the PCI and system controller windows and the boot flash.
_MALTA_GAPS = ((0x1c000000, 0x1e000000),)
_PSERIES_GAPS = ((0xfe000000, 0x100_0000_0000), (0x100_0000_0000, 0x2000_0000_0000))
_GAPS = {
    # The second gap is between the virtio-mmio slots and the platform bus.
    "armel": ((0xfe000000, 0x1_0000_0000), (0x0a100000, 0x0c000000)),
    "aarch64": ((0xfe000000, 0x40_0000_0000), (0x10_0000_0000, 0x40_0000_0000)),
    "mipsel": _MALTA_GAPS,
    "mipseb": _MALTA_GAPS,
    "mips64el": _MALTA_GAPS,
    "mips64eb": _MALTA_GAPS,
    "powerpc64": _PSERIES_GAPS,
    "powerpc64le": _PSERIES_GAPS,
    # Between fw_cfg and the flash, below RAM whatever its size.
    "riscv64": ((0x18000000, 0x20000000), (0x1_0000_0000, 0x4_0000_0000)),
    "loongarch64": ((0xfe000000, 0x10_0000_0000), (0x30000000, 0x40000000)),
    # Everything between RAM and 0xfec00000 is the PCI hole. The firmware
    # places PCI BARs from its top down, so stay near the bottom.
    "x86_64": ((0x90000000, 0xc0000000), (0xd0000000, 0xf0000000), (0xe0000000, 0xf0000000)),
}

# The guest maps whole pages, so two files must not share one. These kernels can
# have pages of up to 64 KiB (the shipped ones: 64 KiB, and 16 KiB on loongarch64).
_MAX_GUEST_PAGE = {"powerpc64": 0x10000, "powerpc64le": 0x10000, "loongarch64": 0x10000}

# QEMU functions the memory map check binds by name. Both have been in QEMU for
# years; without them the check is skipped with a warning.
_MONITOR_CDEF = """
    char *qmp_human_monitor_command(const char *command_line, _Bool has_cpu_index,
                                    int64_t cpu_index, void **errp);
    void g_free(void *mem);
"""
_MTREE_RANGE = re.compile(
    r"^\s+([0-9a-f]+)-([0-9a-f]+) \(prio -?\d+, [^)]*\): (.*?)(?: @[0-9a-f]+)?(?: KVM)?\s*$")


@dataclass
class Allocation:
    name: str
    offset: int
    size: int
    storage: bytearray
    read_cb: Optional[Callable]
    write_cb: Optional[Callable]


def _parse_int(value, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        suffixes = {
            "k": 1024,
            "kb": 1024,
            "m": 1024 * 1024,
            "mb": 1024 * 1024,
            "g": 1024 * 1024 * 1024,
            "gb": 1024 * 1024 * 1024,
        }
        lowered = text.lower()
        for suffix, scale in suffixes.items():
            if lowered.endswith(suffix):
                return int(text[:-len(suffix)], 0) * scale
        return int(text, 0)
    raise ValueError(f"Unsupported integer value {value!r}")


def _align_up(value: int, alignment: int = PAGE_SIZE) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _mem_bytes(value) -> int:
    """core.mem in bytes, read the way QEMU's -m reads it: a bare number is MiB."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)b?\s*", str(value).lower())
    if match is None:
        raise ValueError(f"qemu_mem cannot read core.mem {value!r} as a memory size")
    scale = {"k": 1024, "": MIB, "m": MIB, "g": GIB, "t": 1024 * GIB}[match[2]]
    return int(float(match[1]) * scale)


def ram_ranges(arch: str, mem: int) -> List[Tuple[int, int]]:
    """Where the guest machine puts ``mem`` bytes of RAM, as (start, end)."""
    if arch == "x86_64":
        low = mem if mem < 0xe0000000 else 0xc0000000
        ranges = [(0, low), (4 * GIB, 4 * GIB + mem - low)]
    elif arch.startswith("mips"):  # all of it from 2 GiB, and again from 0 around the I/O hole
        ranges = [(0, min(mem, 256 * MIB)), (512 * MIB, mem), (2 * GIB, 2 * GIB + mem)]
    elif arch == "loongarch64":
        low = min(mem, 256 * MIB)
        ranges = [(0, low), (2 * GIB, 2 * GIB + mem - low)]
    else:
        start = {"armel": 1, "aarch64": 1, "riscv64": 2}.get(arch, 0) * GIB
        ranges = [(start, start + mem)]
    return [(start, end) for start, end in ranges if start < end]


def default_mmap_base(arch: str, mem: int, size: int) -> int:
    """A guest physical address where ``size`` bytes are clear of the machine's
    RAM (``mem`` bytes of it) and fixed devices. ValueError if there is none."""
    for start, end in _GAPS[arch]:
        if start + size <= end and all(
                start + size <= lo or hi <= start for lo, hi in ram_ranges(arch, mem)):
            return start
    raise ValueError(
        f"qemu_mem has no free default address for a 0x{size:x}-byte mmap "
        f"aperture on {arch} with 0x{mem:x} bytes of RAM. Use a smaller "
        "mmap_size, or set mmap_base."
    )


def aperture_overlaps(mtree: str, base: int, size: int) -> Optional[List[Tuple[int, int, str]]]:
    """(first, last, what) for each part of the aperture the guest cannot reach,
    from the text of `info mtree -f`. None if the text is not understood."""
    in_memory, seen, visible, hidden = False, False, [], []
    for line in mtree.splitlines():
        if line.startswith("FlatView"):
            in_memory = False
        elif line.strip().startswith('AS "memory"'):
            in_memory = True
        match = _MTREE_RANGE.match(line) if in_memory else None
        if match is None:
            continue
        seen = True
        first = max(int(match[1], 16), base)
        last = min(int(match[2], 16), base + size - 1)
        if first <= last:
            (visible if match[3] == APERTURE_NAME else hidden).append((first, last, match[3]))
    if not seen:
        return None
    # Whatever no range covers is not reachable either.
    pos = base
    for first, last, _name in sorted(visible + hidden):
        if first > pos:
            hidden.append((pos, first - 1, "nothing"))
        pos = max(pos, last + 1)
    if pos < base + size:
        hidden.append((pos, base + size - 1, "nothing"))
    return sorted(hidden)


def _guest_byteorder(plugin) -> str:
    conf = getattr(getattr(plugin, "plugins", None), "args", {}).get("conf", {})
    arch = str(conf.get("core", {}).get("arch", "")).lower()
    try:
        from penguin.arch_registry import base_arch
        arch = base_arch(arch)  # mips64eb_octeon -> mips64eb
    except (ImportError, KeyError):
        pass
    if arch.endswith("eb") or arch.startswith(("powerpc", "ppc")):
        return "big"
    if arch:
        return "little"
    return getattr(plugin.panda, "endianness", "little")


class QemuMem(Plugin):
    """
    Native QEMU MMIO aperture used as a backing store for guest mmap() users.
    """

    class Args(PluginArgs):
        mmap_alignment: Optional[Union[int, str]] = Field(
            default=None,
            description="Alignment for mmap allocations within the aperture; a multiple of the guest's page size. Accepts int or size string (e.g. '4K'). Defaults to 64K on powerpc64, powerpc64le and loongarch64, and to 4K elsewhere.",
        )
        mmap_base: Optional[Union[int, str]] = Field(
            default=None,
            description="Base guest physical address of the mmap aperture; must be page aligned and clear of guest RAM and devices. Accepts int or size string. Defaults to an address that is free for core.arch and core.mem.",
        )
        mmap_size: Optional[Union[int, str]] = Field(
            default=None,
            description="Total size of the mmap aperture; positive and page aligned. Accepts int or size string (e.g. '64M'). Defaults to 16 MiB.",
        )

    def __init__(self):
        if not hasattr(self.panda, "set_after_guest_init_callback"):
            raise RuntimeError(
                "qemu_mem requires a QEMU compatibility backend with "
                "set_after_guest_init_callback; update the Penguin QEMU "
                "compat layer or disable native mmap users."
            )
        if not hasattr(self.panda, "ffi") or not hasattr(self.panda, "lib"):
            raise RuntimeError(
                "qemu_mem requires Penguin's QEMU CFFI backend; it cannot run "
                "on a PANDA-only backend."
            )
        if not hasattr(self.panda.lib, "penguin_qemu_add_mmio_region"):
            raise RuntimeError(
                "qemu_mem requires QEMU to export "
                "penguin_qemu_add_mmio_region; rebuild/install Penguin's "
                "QEMU package before enabling native mmap."
            )

        self.size = _parse_int(self.get_arg("mmap_size"), DEFAULT_MMAP_SIZE)
        base = self.get_arg("mmap_base")
        self.base = self._default_base() if base is None else _parse_int(base, 0)
        self.alignment = _parse_int(
            self.get_arg("mmap_alignment"), _MAX_GUEST_PAGE.get(self._arch(), PAGE_SIZE))
        self.byteorder = _guest_byteorder(self)
        if self.base % PAGE_SIZE:
            raise ValueError(
                f"qemu_mem mmap_base must be page aligned: 0x{self.base:x}"
            )
        if self.alignment <= 0 or self.alignment % PAGE_SIZE:
            raise ValueError(
                "qemu_mem mmap_alignment must be a positive page-aligned size: "
                f"{self.alignment}"
            )
        if self.size <= 0 or self.size % PAGE_SIZE:
            raise ValueError(
                "qemu_mem mmap_size must be a positive page-aligned size: "
                f"{self.size}"
            )

        self._used = 0
        self._allocations: list[Allocation] = []
        self._installed = False
        # Parts of the aperture the guest can't reach; None until checked.
        self._hidden: Optional[List[Tuple[int, int, str]]] = None
        ffi = self.panda.ffi
        self._read_cb = ffi.callback(
            "uint64_t(uint64_t, unsigned, void *)"
        )(self._read)
        self._write_cb = ffi.callback(
            "void(uint64_t, uint64_t, unsigned, void *)"
        )(self._write)
        self.panda.set_after_guest_init_callback(self._after_guest_init)

    def _arch(self) -> str:
        from penguin.arch_registry import base_arch
        return base_arch(self.plugins.args["conf"]["core"]["arch"])

    def _default_base(self) -> int:
        core = self.plugins.args["conf"]["core"]
        return default_mmap_base(self._arch(), _mem_bytes(core.get("mem") or "2G"), self.size)

    def _memory_map(self) -> Optional[str]:
        """The text of `info mtree -f`, or None if this QEMU can't give it."""
        ffi = cffi.FFI()
        ffi.cdef(_MONITOR_CDEF)
        lib = ffi.dlopen(str(self.panda.lib_path))
        try:
            monitor, g_free = lib.qmp_human_monitor_command, lib.g_free
        except AttributeError:
            return None
        text = self.panda._call_with_bql(lambda: monitor(b"info mtree -f", False, 0, ffi.NULL))
        if text == ffi.NULL:
            return None
        try:
            return ffi.string(text).decode("utf-8", "replace")
        finally:
            g_free(text)

    def _find_hidden(self) -> List[Tuple[int, int, str]]:
        """Look for anything in the running guest's memory map that hides part
        of the aperture, and say so in the log.

        This can't be done at install: QEMU does not give out its memory map
        until the machine is complete, and PCI BARs get their addresses later
        still, from the firmware or the guest kernel. By the time the guest
        registers its first modelled file, both have happened."""
        try:
            mtree = self._memory_map()
            hidden = None if mtree is None else aperture_overlaps(mtree, self.base, self.size)
            reason = "unknown format"
        except Exception as exc:
            hidden, reason = None, exc
        if hidden is None:
            self.logger.warning(
                "qemu_mem could not read QEMU's memory map (%s), so nothing "
                "checked that the mmap aperture at 0x%x is free", reason, self.base)
            return []
        if not hidden:
            self.logger.info("Nothing hides the qemu_mem mmap aperture at 0x%x", self.base)
            return []
        shown = ", ".join(f"0x{first:x}-0x{last:x} is {what}" for first, last, what in hidden[:4])
        if len(hidden) > 4:
            shown += f", and {len(hidden) - 4} more"
        self.logger.error(
            "The qemu_mem mmap aperture at 0x%x size=0x%x is hidden by other "
            "guest memory: %s. Modelled files placed there get no native mmap. "
            "Set plugins.qemu_mem.mmap_base to a free address.", self.base, self.size, shown)
        return hidden

    def allocate_region(
        self,
        name: str,
        size: int,
        read_cb=None,
        write_cb=None,
        initial=None,
    ) -> int:
        size = _align_up(max(int(size), 1), self.alignment)
        offset = _align_up(self._used, self.alignment)
        end = offset + size
        if end > self.size:
            raise RuntimeError(
                f"qemu_mem mmap aperture exhausted allocating {name!r}: "
                f"requested={size} used={self._used} limit={self.size}. "
                "Increase the aperture, for example:\n"
                "plugins:\n"
                "  qemu_mem:\n"
                "    mmap_size: 32M"
            )

        storage = bytearray(size)
        if initial:
            initial_bytes = bytes(initial)
            storage[:min(len(initial_bytes), size)] = initial_bytes[:size]

        self._used = end
        alloc = Allocation(name, offset, size, storage, read_cb, write_cb)
        self._allocations.append(alloc)
        self.logger.debug(
            "Allocated mmap region %s at 0x%x size=0x%x",
            name,
            self.base + offset,
            size,
        )
        return self.base + offset

    def allocate_file(self, file_model) -> int:
        if getattr(file_model, "_qemu_mem_phys_addr", 0):
            return file_model._qemu_mem_phys_addr

        size = int(getattr(file_model, "SIZE", 0) or PAGE_SIZE)
        initial = self._initial_data(file_model, size)
        name = getattr(
            file_model,
            "full_path",
            getattr(file_model, "PATH", "mmap"),
        )
        addr = self.allocate_region(
            name,
            size,
            read_cb=lambda offset, length: self._file_read(
                file_model,
                offset,
                length,
            ),
            write_cb=lambda offset, data: self._file_write(
                file_model,
                offset,
                data,
            ),
            initial=initial,
        )
        if self._installed and self._hidden is None:
            self._hidden = self._find_hidden()
        end = addr + _align_up(max(size, 1), self.alignment)
        if any(first < end and addr <= last for first, last, _what in self._hidden or ()):
            # As if qemu_mem were not loaded: the guest driver then maps a copy
            # of the file, not whatever is at this address.
            self.logger.error("No native mmap for %s: 0x%x is hidden", name, addr)
            return 0
        file_model._qemu_mem_phys_addr = addr
        file_model._qemu_mem_storage = self._allocation_for_addr(addr).storage
        return addr

    def _after_guest_init(self, _machine, _opaque):
        name = self.panda.ffi.new("char[]", APERTURE_NAME.encode())
        ret = self.panda.lib.penguin_qemu_add_mmio_region(
            self.base,
            self.size,
            name,
            self._read_cb,
            self._write_cb,
            self.panda.ffi.NULL,
        )
        if ret != 0:
            self.logger.error(
                "Failed to install qemu_mem aperture at 0x%x size=0x%x",
                self.base,
                self.size,
            )
            return 1
        self._installed = True
        self.logger.info(
            "Installed qemu_mem mmap aperture at 0x%x size=0x%x",
            self.base,
            self.size,
        )
        return 0

    def _allocation_for_addr(self, addr: int) -> Allocation:
        relative = addr - self.base
        for alloc in self._allocations:
            if alloc.offset <= relative < alloc.offset + alloc.size:
                return alloc
        raise KeyError(f"No qemu_mem allocation owns address 0x{addr:x}")

    def _allocation_for_offset(self, offset: int) -> tuple[Allocation, int]:
        for alloc in self._allocations:
            if alloc.offset <= offset < alloc.offset + alloc.size:
                return alloc, offset - alloc.offset
        raise KeyError(
            f"No qemu_mem allocation owns aperture offset 0x{offset:x}"
        )

    def _read(self, addr, size, _opaque):
        try:
            alloc, file_offset = self._allocation_for_offset(int(addr))
            read_len = min(int(size), alloc.size - file_offset)
            if alloc.read_cb:
                data = alloc.read_cb(file_offset, read_len)
            else:
                data = bytes(
                    alloc.storage[file_offset:file_offset + read_len]
                )
            data = bytes(data or b"")[:read_len]
            if len(data) < read_len:
                data += b"\x00" * (read_len - len(data))
            self.logger.debug(
                "mmap read %s offset=0x%x size=%d",
                alloc.name,
                file_offset,
                read_len,
            )
            return int.from_bytes(
                data.ljust(int(size), b"\x00")[:int(size)],
                self.byteorder,
            )
        except Exception as exc:
            self.logger.error(
                "qemu_mem mmap read failed at offset 0x%x: %s",
                int(addr),
                exc,
            )
            return 0

    def _write(self, addr, data, size, _opaque):
        try:
            alloc, file_offset = self._allocation_for_offset(int(addr))
            write_len = min(int(size), alloc.size - file_offset)
            payload = int(data).to_bytes(int(size), self.byteorder)[:write_len]
            alloc.storage[file_offset:file_offset + write_len] = payload
            if alloc.write_cb:
                alloc.write_cb(file_offset, payload)
            self.logger.debug(
                "mmap write %s offset=0x%x size=%d",
                alloc.name,
                file_offset,
                write_len,
            )
        except Exception as exc:
            self.logger.error(
                "qemu_mem mmap write failed at offset 0x%x: %s",
                int(addr),
                exc,
            )

    def _initial_data(self, file_model, size: int) -> bytes:
        if hasattr(file_model, "_data"):
            data = file_model._data
            if isinstance(data, str):
                data = data.encode("utf-8")
            return bytes(data)[:size]
        if hasattr(file_model, "written_data"):
            return bytes(file_model.written_data)[:size]
        if hasattr(file_model, "data"):
            return bytes(file_model.data)[:size]
        return b""

    def _file_read(self, file_model, offset: int, length: int) -> bytes:
        storage = getattr(file_model, "_qemu_mem_storage")
        return bytes(storage[offset:offset + length])

    def _file_write(self, file_model, offset: int, data: bytes) -> None:
        storage = getattr(file_model, "_qemu_mem_storage")
        end = offset + len(data)
        storage[offset:end] = data
        if hasattr(file_model, "_data"):
            current_len = len(getattr(file_model, "_data", b""))
            file_model._data = bytes(storage[:max(current_len, end)])
            file_model.SIZE = max(
                getattr(file_model, "SIZE", 0),
                len(file_model._data),
            )
        if hasattr(file_model, "written_data"):
            previous = file_model.written_data[:offset]
            if len(previous) < offset:
                previous += b"\x00" * (offset - len(previous))
            file_model.written_data = (
                previous + data + file_model.written_data[end:]
            )
        if (
            hasattr(file_model, "data")
            and isinstance(file_model.data, bytearray)
        ):
            file_model.data[offset:end] = data
