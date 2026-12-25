"""
Unwind Plugin (unwind.py)
=========================

Advanced stack unwinding using DWARF CFI and Heuristics with Capstone-powered
instruction validation for multi-architecture support.

Dependencies:
- capstone (pip install capstone)
- penguin.plugins.*
- wrappers.ptregs_wrap
"""

import bisect
import io
import struct
from typing import Optional, List, Dict, Any, Generator, Tuple

# External Libs
try:
    from capstone import *
    from capstone.arm import *
    from capstone.arm64 import *
    from capstone.mips import *
    from capstone.ppc import *
    from capstone.x86 import *
    from capstone.riscv import *
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, CallFrameInfo, RegisterRule
from elftools.dwarf.structs import DWARFStructs
from penguin import Plugin, plugins
from wrappers.ptregs_wrap import PtRegsWrapper


class ArchInfo:
    def __init__(self, name, ptr_size, endian, dwarf_map, cs_arch, cs_mode, call_offset):
        self.name = name
        self.ptr_size = ptr_size
        self.endian = endian
        self.dwarf_map = dwarf_map
        self.cs_arch = cs_arch
        self.cs_mode = cs_mode
        self.call_offset = call_offset  # Distance from Return Address to Call Instr


# DWARF Register Mappings (Standard ABI) for creating new states
# We still need these to interpret DWARF rules, but not for initial state.
X86_64_MAP = {"sp_reg": 7, "ra_reg": 16, "fp_reg": 6}
ARM_MAP = {"sp_reg": 13, "ra_reg": 14, "fp_reg": 11}  # R13=SP, R14=LR, R11=FP
ARM64_MAP = {"sp_reg": 31, "ra_reg": 30, "fp_reg": 29}  # X29=FP, X30=LR
MIPS_MAP = {"sp_reg": 29, "ra_reg": 31, "fp_reg": 30}  # $29=SP, $31=RA, $30=FP
PPC_MAP = {"sp_reg": 1, "ra_reg": 65, "fp_reg": 31}
# x2=SP, x1=RA, x8=FP/s0
RISCV_MAP = {"sp_reg": 2, "ra_reg": 1, "fp_reg": 8}

# The registers by DWARF number, from 0, where the wrappers don't call them r0, r1, ...
DWARF_REGS = {
    "x86_64": ["rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)],
    "arm": [f"r{i}" for i in range(13)] + ["sp", "lr"],
    "arm64": [f"x{i}" for i in range(31)] + ["sp"],
    "riscv": [f"x{i}" for i in range(32)],
}

CONFIGS = {
    "x86_64":       ArchInfo("x86_64", 8, "little", X86_64_MAP, CS_ARCH_X86, CS_MODE_64, 5),
    "armel":        ArchInfo("arm",    4, "little", ARM_MAP,    CS_ARCH_ARM, CS_MODE_ARM, 4),
    "aarch64":      ArchInfo("arm64",  8, "little", ARM64_MAP,  CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, 4),
    "mipsel":       ArchInfo("mips",   4, "little", MIPS_MAP,   CS_ARCH_MIPS, CS_MODE_MIPS32 + CS_MODE_LITTLE_ENDIAN, 8),
    "mipseb":       ArchInfo("mips",   4, "big",    MIPS_MAP,   CS_ARCH_MIPS, CS_MODE_MIPS32 + CS_MODE_BIG_ENDIAN,    8),
    "mips64el":     ArchInfo("mips64", 8, "little", MIPS_MAP,   CS_ARCH_MIPS, CS_MODE_MIPS64 + CS_MODE_LITTLE_ENDIAN, 8),
    "mips64eb":     ArchInfo("mips64", 8, "big",    MIPS_MAP,   CS_ARCH_MIPS, CS_MODE_MIPS64 + CS_MODE_BIG_ENDIAN,    8),
    "powerpc":      ArchInfo("ppc",    4, "big",    PPC_MAP,    CS_ARCH_PPC, CS_MODE_32 + CS_MODE_BIG_ENDIAN, 4),
    "powerpc64":    ArchInfo("ppc64",  8, "big",    PPC_MAP,    CS_ARCH_PPC, CS_MODE_64 + CS_MODE_BIG_ENDIAN, 4),
    "powerpc64le":  ArchInfo("ppc64",  8, "little", PPC_MAP,    CS_ARCH_PPC, CS_MODE_64 + CS_MODE_LITTLE_ENDIAN, 4),
    "riscv64":      ArchInfo("riscv",  8, "little", RISCV_MAP,  CS_ARCH_RISCV, CS_MODE_RISCV64, 4),
    "loongarch64":  ArchInfo("loongarch", 8, "little", {"sp_reg": 3, "ra_reg": 1, "fp_reg": 22}, None, None, 4),
}


class StackUnwinder(Plugin):
    def __init__(self):
        self._elf_cache = {}
        self._fde_cache = {}     # path -> its unwind tables, sorted by address
        self._dwarf_errors = set()
        self._arch_info = None
        self._reverse_sym_cache = {}
        self._md = None
        self.logger.setLevel("DEBUG")

        if not HAVE_CAPSTONE:
            self.logger.warning(
                "Capstone not found. Heuristic unwinding will be severely limited.")

    def _init_capstone(self, arch: ArchInfo):
        if not HAVE_CAPSTONE or not arch.cs_arch:
            return
        if self._md:
            return
        try:
            self._md = Cs(arch.cs_arch, arch.cs_mode)
            self._md.detail = True
        except Exception as e:
            self.logger.error(f"Failed to init Capstone for {arch.name}: {e}")
            self._md = None

    def _get_arch_info(self) -> ArchInfo:
        if self._arch_info:
            return self._arch_info
        conf = self.get_arg("conf")
        arch_str = conf.get("core", {}).get("arch") if conf else "x86_64"
        try:
            from penguin.arch_registry import base_arch, normalize_arch
            arch_str = base_arch(normalize_arch(arch_str))
        except Exception:
            pass
        if arch_str not in CONFIGS:
            arch_str = "x86_64"
        info = CONFIGS[arch_str]
        self._init_capstone(info)
        return info

    def _get_elf_for_mapping(self, path: str) -> Optional[ELFFile]:
        if path in self._elf_cache:
            return self._elf_cache[path]
        try:
            f = plugins.static_fs.open(path)
            if not f:
                return None
            elf = ELFFile(f)
            self._elf_cache[path] = elf
            return elf
        except Exception:
            return None

    def _prepare_reverse_lookup(self, path: str):
        if path in self._reverse_sym_cache:
            return
        try:
            offsets = sorted((off, name) for name, off in plugins.symbols.load_symbols(path).items())
        except Exception as e:
            self.logger.debug(f"No symbols for {path}: {e}")
            offsets = []
        self._reverse_sym_cache[path] = offsets

    def _resolve_symbol(self, path: str, offset: int) -> Tuple[str, int]:
        self._prepare_reverse_lookup(path)
        sorted_syms = self._reverse_sym_cache.get(path, [])
        if not sorted_syms:
            return "unknown", 0
        # (offset + 1, "") sorts after every symbol that starts at offset
        idx = bisect.bisect_left(sorted_syms, (offset + 1, ""))
        if idx == 0:
            return "unknown", 0
        sym_offset, sym_name = sorted_syms[idx - 1]
        diff = offset - sym_offset
        if diff > 0x10000:
            return "unknown", 0
        return sym_name, diff

    def _normalize_mappings(self, raw_mappings: Any) -> List[Any]:
        self.logger.debug(f"Normalizing {len(raw_mappings)} mappings...")
        sorted_maps = sorted(list(raw_mappings), key=lambda x: x.base)
        normalized = []
        last_named_map = None
        for m in sorted_maps:
            name = m.name
            if (not name or name == "[anonymous]" or name == "/dev/zero") and last_named_map:
                if m.base - (last_named_map.base + last_named_map.size) < 0x2000:
                    m.name = last_named_map.name
                    name = m.name
            if name and not name.startswith("[") and name != "/dev/zero":
                last_named_map = m
            normalized.append(m)
        return normalized

    def unwind(self, regs: PtRegsWrapper) -> Generator[Any, None, List[Dict[str, Any]]]:
        self.logger.info("--- Starting Multi-Arch Unwind ---")
        frames = []
        arch = self._get_arch_info()
        dwarf_map = arch.dwarf_map

        # Initial State from Wrapper
        current_ip = regs.get_pc()
        current_sp = regs.get_sp()

        # Best effort FP retrieval using generic aliases in wrapper
        current_fp = None
        # Try generic aliases first (fp, rbp, s0, etc handled by wrapper)
        if "fp" in regs.REG_NAMES:
            current_fp = regs.get_register("fp")
        elif "ebp" in regs.REG_NAMES:
            current_fp = regs.get_register("ebp")
        elif "s0" in regs.REG_NAMES:
            current_fp = regs.get_register("s0")  # RISC-V FP
        elif "r11" in regs.REG_NAMES and "arm" in arch.name:
            current_fp = regs.get_register("r11")  # ARM FP

        # DWARF State tracking (Dictionary of register indices)
        # We only populate this fully if we are doing DWARF unwinding
        current_dwarf_regs = {}
        if dwarf_map:
            current_dwarf_regs[dwarf_map["sp_reg"]] = current_sp
            names = DWARF_REGS.get(arch.name) or [f"r{i}" for i in range(32)]
            for i, name in enumerate(names):
                val = regs.get_register(name)
                if val is not None:
                    current_dwarf_regs[i] = val
            if arch.name.startswith("ppc"):
                current_dwarf_regs[dwarf_map["ra_reg"]] = regs.get_register("lr")

        raw_mappings = yield from plugins.osi.get_mappings()
        sorted_maps = self._normalize_mappings(raw_mappings)

        visited_sps = {current_sp}
        guessed = False

        for depth in range(64):
            # --- Symbol Resolution ---
            sym_name = "unknown"
            sym_diff = 0
            module_name = "unknown"
            map_offset = 0

            mapping = next((m for m in sorted_maps if m.base <=
                           current_ip < m.base + m.size), None)
            if mapping:
                module_name = mapping.name
                map_offset = current_ip - mapping.base
                # Without an inode it is anonymous memory next to the file's.
                if mapping.inode and module_name and not module_name.startswith("["):
                    # A caller's ip is the return address. Look up the call
                    # before it: a call that ends its function returns to the
                    # start of the next one.
                    back = 1 if depth else 0
                    sym_name, sym_diff = self._resolve_symbol(
                        module_name, map_offset + mapping.offset - back)
                    sym_diff += back

            repr_str = f"{current_ip:#x}"
            if sym_name != "unknown":
                repr_str = f"{module_name}!{sym_name}+{sym_diff:#x}"
            if guessed:
                repr_str += " (guessed)"

            frames.append({
                "depth": depth, "ip": current_ip, "sp": current_sp,
                "module": module_name, "symbol": sym_name, "repr": repr_str,
                "offset": map_offset, "guessed": guessed,
            })

            # --- Next State Determination ---
            # Tuple (next_ip, next_sp, next_fp, next_dwarf_regs)
            next_state = None
            method = "failed"

            # 0. At the first instruction of a function nothing is saved yet:
            # the caller is in the return address register (on the stack on
            # x86), and the frame pointer is still the caller's.
            if depth == 0 and sym_name != "unknown" and sym_diff == 0:
                ret = yield from regs.get_retaddr_portal()
                if ret and arch.name == "arm":
                    ret &= ~1  # Thumb caller
                if ret and any(m.exec and m.base <= ret < m.base + m.size for m in sorted_maps):
                    e_sp = current_sp + (arch.ptr_size if "x86" in arch.name else 0)
                    e_regs = {**current_dwarf_regs, dwarf_map["sp_reg"]: e_sp}
                    next_state = (ret, e_sp, current_fp, e_regs)
                    method = "return_address"

            # 1. DWARF CFI
            if not next_state and dwarf_map:
                try:
                    # Pass the dict, get back (ret_addr, new_reg_dict)
                    dwarf_res = yield from self._unwind_frame_dwarf(
                        current_ip - (1 if depth else 0), current_dwarf_regs, mapping, arch)
                    # The return address of the outermost frame is 0
                    if dwarf_res and dwarf_res[0] and not any(
                            m.exec and m.base <= dwarf_res[0] < m.base + m.size for m in sorted_maps):
                        dwarf_res = None
                    if dwarf_res:
                        d_ret, d_regs = dwarf_res
                        d_sp = d_regs.get(dwarf_map["sp_reg"], current_sp)
                        d_fp = d_regs.get(dwarf_map["fp_reg"], current_fp)
                        next_state = (d_ret, d_sp, d_fp, d_regs)
                        method = "dwarf"
                except Exception as e:
                    if module_name not in self._dwarf_errors:
                        self._dwarf_errors.add(module_name)
                        self.logger.warning(
                            f"Could not use the unwind tables of {module_name}: {type(e).__name__}: {e}")

            # 2. Frame Pointer
            if not next_state and current_fp and current_fp > 0:
                if abs(current_fp - current_sp) < 0x100000:
                    fp_res = yield from self._unwind_frame_fp(current_fp, sorted_maps, arch)
                    if fp_res:
                        f_ret, f_sp, f_fp = fp_res
                        # Clear dwarf regs, we lost context
                        next_state = (f_ret, f_sp, f_fp, {})
                        method = "frame_pointer"

            # 3. Heuristic
            if not next_state:
                func_start_addr = (
                    current_ip - sym_diff) if sym_name != "unknown" else None
                h_res = yield from self._unwind_frame_heuristic(current_sp, current_ip, sorted_maps, arch, func_start_addr)
                if h_res:
                    h_ret, h_sp = h_res
                    # Heuristic doesn't recover FP or full regs
                    next_state = (h_ret, h_sp, current_fp, {})
                    method = "heuristic"
                    # This frame, and all the frames found from it
                    guessed = True

            if not next_state:
                break

            current_ip, current_sp, current_fp, current_dwarf_regs = next_state
            frames[-1]["method"] = method

            # The probed function may have nothing on the stack
            if current_sp in visited_sps and (depth or method not in ("return_address", "dwarf")):
                self.logger.warning(f"  Loop detected at SP {current_sp:#x}")
                break
            visited_sps.add(current_sp)
            if current_ip == 0:
                break

        return frames

    def _get_fdes(self, path: str) -> List[Tuple[int, int, FDE]]:
        """The unwind tables of a file: (start, end, FDE), sorted by address."""
        if path not in self._fde_cache:
            self._fde_cache[path] = []   # also if it can't be read: try only once
            elf = self._get_elf_for_mapping(path)
            entries = []
            if elf and (elf.has_section(".eh_frame") or elf.has_section(".debug_frame")):
                dwarf = elf.get_dwarf_info(follow_links=False)
                if dwarf.has_EH_CFI():
                    entries += dwarf.EH_CFI_entries()
                if dwarf.has_CFI():
                    entries += dwarf.CFI_entries()
            elif elf:
                entries = self._eh_frame_without_sections(elf)
            self._fde_cache[path] = sorted(
                ((e.header.initial_location, e.header.initial_location + e.header.address_range, e)
                 for e in entries if isinstance(e, FDE)), key=lambda e: e[:2])
        return self._fde_cache[path]

    @staticmethod
    def _eh_frame_without_sections(elf: ELFFile) -> List[Any]:
        """Find .eh_frame through its index, which has a program header."""
        index = next((s for s in elf.iter_segments() if s['p_type'] == 'PT_GNU_EH_FRAME'), None)
        if not index:
            return []
        data, order = index.data(), '<' if elf.little_endian else '>'
        # The form that linkers write: a relative pointer to .eh_frame, the
        # number of functions, and a sorted table of (function, its FDE), both
        # relative to the index.
        if len(data) < 12 or data[0] != 1 or data[1] != 0x1b or data[2:4] != b"\x03\x3b":
            return []
        start = index['p_vaddr'] + 4 + struct.unpack_from(order + 'i', data, 4)[0]
        count = struct.unpack_from(order + 'I', data, 8)[0]
        if not count:
            return []
        last = index['p_vaddr'] + max(struct.unpack_from(order + f'{2 * count}i', data, 12)[1::2])
        for seg in elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= start < seg['p_vaddr'] + seg['p_filesz']:
                frames = seg.data()[start - seg['p_vaddr']:]
                size = last - start + 4 + struct.unpack_from(order + 'I', frames, last - start)[0]
                return CallFrameInfo(
                    io.BytesIO(frames[:size]), size, start,
                    DWARFStructs(elf.little_endian, 32, elf.elfclass // 8), for_eh_frame=True).get_entries()
        return []

    def _file_offset_to_address(self, path: str, offset: int) -> Optional[int]:
        for seg in self._get_elf_for_mapping(path).iter_segments():
            if seg['p_type'] == 'PT_LOAD' and seg['p_flags'] & 1 \
                    and seg['p_offset'] <= offset < seg['p_offset'] + seg['p_filesz']:
                return offset - seg['p_offset'] + seg['p_vaddr']
        return None

    def _unwind_frame_dwarf(self, pc, regs_dict, mapping, arch):
        """
        One step with the file's own unwind tables (.eh_frame or .debug_frame).
        Returns (ret_addr, caller's registers), or None if they don't cover pc.
        ret_addr is 0 if the tables say that this is the outermost frame.
        """
        if not mapping or not mapping.inode or not mapping.name or mapping.name.startswith("["):
            return None
        fdes = self._get_fdes(mapping.name)
        if not fdes:
            return None
        # The tables have addresses, not file offsets
        address = self._file_offset_to_address(mapping.name, pc - mapping.base + mapping.offset)
        if address is None:
            return None
        idx = bisect.bisect_right(fdes, address, key=lambda e: e[0])
        if idx == 0 or address >= fdes[idx - 1][1]:
            return None
        row = next((r for r in reversed(fdes[idx - 1][2].get_decoded().table) if r['pc'] <= address), None)
        if not row or row['cfa'].expr is not None or regs_dict.get(row['cfa'].reg) is None:
            return None

        mask = (1 << (arch.ptr_size * 8)) - 1
        cfa = (regs_dict[row['cfa'].reg] + row['cfa'].offset) & mask
        new_regs = {**regs_dict, arch.dwarf_map["sp_reg"]: cfa}
        for reg, rule in row.items():
            if not isinstance(rule, RegisterRule) or rule.type == RegisterRule.SAME_VALUE:
                continue
            value = None
            if rule.type == RegisterRule.OFFSET:
                data = yield from plugins.mem.read_bytes((cfa + rule.arg) & mask, arch.ptr_size)
                if data:
                    value = int.from_bytes(data, byteorder=arch.endian)
            elif rule.type == RegisterRule.VAL_OFFSET:
                value = (cfa + rule.arg) & mask
            elif rule.type == RegisterRule.REGISTER:
                value = regs_dict.get(rule.arg)
            new_regs[reg] = value   # None: not known in the caller

        ra_reg = arch.dwarf_map["ra_reg"]
        ra_rule = row.get(ra_reg)
        if ra_rule and ra_rule.type == RegisterRule.UNDEFINED:
            return 0, new_regs
        ret_addr = new_regs.get(ra_reg)
        if not ret_addr:
            return None
        if arch.name == "arm":
            ret_addr &= ~1  # Thumb caller
        return ret_addr, new_regs

    def _unwind_frame_fp(self, fp, mappings, arch):
        """
        Standard RBP/FP chain walking.
        Returns: (ret_addr, new_sp, new_fp)
        """
        # Read [FP] -> Old FP, [FP+Size] -> Ret Addr
        try:
            w1 = yield from plugins.mem.read_bytes(fp, arch.ptr_size)
            w2 = yield from plugins.mem.read_bytes(fp + arch.ptr_size, arch.ptr_size)
            if not w1 or not w2:
                return None

            next_fp = int.from_bytes(w1, byteorder=arch.endian)
            ra = int.from_bytes(w2, byteorder=arch.endian)

            # Sanity checks
            def is_code(addr):
                for m in mappings:
                    if m.base <= addr < m.base + m.size:
                        return m.exec
                return False

            if not is_code(ra):
                return None
            if next_fp <= fp:
                return None  # Stack must grow up

            # SP for next frame is usually just above where RA was saved
            new_sp = fp + (arch.ptr_size * 2)
            return ra, new_sp, next_fp
        except Exception:
            return None

    def _validate_call_capstone(self, addr: int, data: bytes, func_start: Optional[int]) -> Tuple[bool, bool]:
        """
        Returns: (Is_Call, Linkage_Confirmed)
        """
        if not self._md:
            return True, None
        try:
            insns = list(self._md.disasm(data, addr))
            if not insns:
                return False, False
            insn = insns[0]

            if not (insn.group(CS_GRP_CALL) or insn.group(CS_GRP_BRANCH_RELATIVE)):
                return False, False

            if func_start is None:
                return True, None

            for op in insn.operands:
                if op.type == CS_OP_IMM:
                    target = op.imm
                    if target == func_start:
                        return True, True
                    if abs(target - addr) > 0x100000:
                        return True, False

            return True, None
        except Exception:
            return False, False

    def _unwind_frame_heuristic(self, sp, current_ip, mappings, arch, current_func_start):
        stack_data = yield from plugins.mem.read_bytes(sp, 1024)
        if not stack_data:
            return None

        ptr_size = arch.ptr_size
        endian = arch.endian

        # We step through the stack looking for pointers
        for i in range(0, len(stack_data), ptr_size):
            chunk = stack_data[i:i+ptr_size]
            possible_ra = int.from_bytes(chunk, byteorder=endian)

            # Filter 1: Basic constraints
            if possible_ra < 0x1000 or (possible_ra & 1):
                continue
            if possible_ra == current_ip:
                continue

            # Filter 2: Executable Memory
            target_map = next((m for m in mappings if m.base <=
                              possible_ra < m.base + m.size), None)
            if not target_map or not target_map.exec:
                continue

            # Filter 3: Call Site Validation
            is_valid_call = False

            # X86 Backwards scan
            if "x86" in arch.name:
                scan_start = possible_ra - 16
                instr_bytes = yield from plugins.mem.read_bytes(scan_start, 16)
                if instr_bytes:
                    for offset in range(14, 0, -1):
                        candidate_data = instr_bytes[offset:]
                        if not candidate_data:
                            continue
                        try:
                            insn = next(self._md.disasm(
                                candidate_data, scan_start + offset))
                            if (scan_start + offset + insn.size) == possible_ra:
                                if insn.group(CS_GRP_CALL):
                                    is_valid_call = True
                                    break
                        except StopIteration:
                            pass

            # RISC Fixed offset
            else:
                call_offset = arch.call_offset
                call_site_addr = possible_ra - call_offset
                instr_bytes = yield from plugins.mem.read_bytes(call_site_addr, 4)
                if instr_bytes:
                    is_call, linkage = self._validate_call_capstone(
                        call_site_addr, instr_bytes, current_func_start)
                    # If we explicitly failed linkage (ghost frame), skip
                    if linkage is False:
                        continue
                    is_valid_call = is_call

            if is_valid_call:
                new_sp = sp + i + ptr_size
                return possible_ra, new_sp

        return None
