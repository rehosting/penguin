"""
Examine libraries in the filesystem for NVRAM keys and exported symbols.
"""

import os
import re
import struct
import subprocess
import tempfile

from concurrent.futures import ThreadPoolExecutor
from subprocess import check_output, CalledProcessError, STDOUT

from elftools.common.exceptions import ELFError, ELFParseError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from penguin import getColoredLogger
from penguin.arch import arch_end
from penguin.elf_image import ElfImage, ElfImageError
from penguin.init_plugin import InitPlugin, cached_analysis

logger = getColoredLogger("penguin.init.library_symbols")


class LibrarySymbols(InitPlugin):
    """
    Examine libraries in the filesystem for NVRAM keys and exported symbols.

    Uses pyelftools to find definitions for NVRAM_KEYS variables and tracks exported function names.
    """
    NVRAM_KEYS: list[str] = ["Nvrams", "router_defaults"]
    serializer = "json_xz"

    # When the pointer-table walk runs past the real defaults table it reads
    # adjacent sections (.comment, .ARM.attributes, string arrays), yielding
    # keys with control chars or non-identifier starts and values that are
    # compiler/toolchain banners. None of these are real NVRAM entries.
    _TOOLCHAIN_RE = re.compile(r"GCC:|\(Buildroot|GNU [CA]|clang version|Copyright|[ae]abi\b")

    @staticmethod
    def _plausible_nvram(key: str, val) -> bool:
        """Whether a scraped (key, val) is a plausible NVRAM default rather than
        garbage read past the end of the table."""
        if not key:
            return False
        # printable ASCII only - no control/high bytes
        if not all(32 <= ord(c) < 127 for c in key):
            return False
        if any(c in key for c in ' /\t\n\r<>"'):
            return False
        # real keys start with a letter or underscore
        if not (key[0].isalpha() or key[0] == "_"):
            return False
        # a toolchain/version-string value means we walked off the table
        if isinstance(val, str) and LibrarySymbols._TOOLCHAIN_RE.search(val):
            return False
        return True

    @cached_analysis
    def library_info(self) -> dict[str, dict]:
        """
        Analyze libraries for NVRAM keys and symbols.

        :return: Dict with nvram values and symbol paths.
        """
        self.extract_dir = str(self.ctx.extracted_fs)
        self.archend = arch_end(self.plugins.ArchId.arch)

        if any([x is None for x in self.archend]):
            logger.warning(f"Unknown architecture/endianness: {self.archend}. Cannot run NVRAM recovery Static Analysis")
            return {}

        symbols = {}
        nvram = {}
        sym_paths = {}  # path -> symbol names

        # Now let's examine each extracted library (from the shared file
        # index). Libraries analyze concurrently - the heavy lifting is nm
        # subprocesses and ELF parsing - while results merge in input order so
        # output stays deterministic.
        candidates = [
            entry
            for entry in self.ctx.file_index.entries
            if entry.is_file and (entry.path.endswith(".so") or ".so." in entry.path)
        ]

        def analyze(entry):
            try:
                return self._analyze_library(entry.real, self.archend)
            except Exception as e:  # noqa: BLE001 - one bad lib shouldn't kill the scan
                logger.error(
                    f"Unhandled exception in _analyze_library for {entry.path}: {e}"
                )
                return None

        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
            for entry, analyzed in zip(candidates, pool.map(analyze, candidates)):
                if analyzed is None:
                    continue
                found_nvram, found_syms = analyzed
                tmpless_path = entry.rel
                sym_paths[tmpless_path] = found_syms
                for symname, offset in found_syms.items():
                    symbols[(tmpless_path, symname)] = offset
                for key, value in found_nvram.items():
                    nvram_key = key.rsplit(":", 1)[-1]  # Handle case of value coming from ar
                    nvram[(tmpless_path, nvram_key)] = value

        # Raw data will be library path -> key -> value
        nvram_values = {}
        for (path, key), value in nvram.items():
            if path not in nvram_values:
                nvram_values[path] = {}
            if key is not None and len(key) and value is not None:
                nvram_values[path][key] = value

        # nvram is key of filepath -> nvram key -> nvram value
        # We should 1) generate patches for each possible non-conflicting source
        return {'nvram': nvram_values,
                'symbols': sym_paths}

    def static_result(self) -> dict[str, dict]:
        return self.library_info

    @staticmethod
    def _find_symbol_address(
        elffile: ELFFile,
        symbol_name: str
    ) -> tuple[int | None, int | str | None]:
        """
        Find the address and section index of a symbol in an ELF file.

        :param elffile: ELFFile object.
        :param symbol_name: Name of the symbol.
        :return: Tuple of (address, section_index) or (None, None).
        """
        try:
            symbol_tables = [
                s
                for s in elffile.iter_sections()
                if isinstance(s, SymbolTableSection)
            ]
        except ELFParseError:
            return None, None

        for section in symbol_tables:
            if symbol := section.get_symbol_by_name(symbol_name):
                symbol = symbol[0]
                return (
                    symbol["st_value"],
                    symbol["st_shndx"],
                )  # Return symbol address and section index
        return None, None

    @staticmethod
    def _get_string_from_address(
        elffile: ELFFile,
        address: int,
        is_64: bool = False,
        is_eb: bool = False
    ) -> str | None:
        """
        Get a string from a given address in an ELF file.

        :param elffile: ELFFile object.
        :param address: Address to read string from.
        :param is_64: True if 64-bit ELF.
        :param is_eb: True if big-endian.
        :return: Decoded string or None.
        """
        for section in elffile.iter_sections():
            start_addr = section["sh_addr"]
            end_addr = start_addr + section.data_size
            if start_addr <= address < end_addr:
                offset_within_section = address - start_addr
                data = section.data()[offset_within_section:]
                str_end = data.find(b"\x00")
                if str_end != -1:
                    try:
                        return data[:str_end].decode("utf-8")
                    except UnicodeDecodeError:
                        # print(f"Failed to decode string: {data[:str_end]}")
                        pass
        return None

    @staticmethod
    def _image_without_sections(elffile: ELFFile, f) -> ElfImage | None:
        """The file as the loader sees it, if it has no section headers to go by."""
        if elffile.num_sections():
            return None
        try:
            f.seek(0)
            image = ElfImage(f.read())
            image.symbols()
            return image
        except ElfImageError:
            return None

    @staticmethod
    def _is_elf(filename: str) -> bool:
        """
        Check if a file is an ELF binary.

        :param filename: Path to file.
        :return: True if ELF, False otherwise.
        """
        try:
            with open(filename, "rb") as f:
                magic = f.read(4)
            return magic == b"\x7fELF"
        except IOError:
            return False

    @staticmethod
    def get_nvram_info(
        elf_path: str,
        archend: str
    ) -> dict[str, str | None]:
        """
        Extract NVRAM key-value pairs from an ELF file.

        :param elf_path: Path to ELF file.
        :param archend: Architecture/endianness info.
        :return: Dict of NVRAM key-value pairs.
        """
        nvram_data = {}
        with open(elf_path, "rb") as f:
            try:
                elffile = ELFFile(f)
            except ELFError:
                # elftools failed to parse our file. If it's actually an ELF, warn
                if LibrarySymbols._is_elf(elf_path):
                    logger.warning(
                        f"Failed to parse {elf_path} as an ELF file when analyzing libraries"
                    )
                return nvram_data
            is_eb = not elffile.little_endian
            is_64 = elffile.elfclass == 64

            # Check for nvram keys
            image = LibrarySymbols._image_without_sections(elffile, f)
            for nvram_key in LibrarySymbols.NVRAM_KEYS:
                if image:
                    address, section_index = next(((s.value, s.shndx) for s in image.symbols() if s.name == nvram_key), (None, None))
                else:
                    address, section_index = LibrarySymbols._find_symbol_address(elffile, nvram_key)
                if address is None:
                    continue

                if section_index == "SHN_UNDEF":
                    # This is a common case for shared libraries, it means
                    # the symbol is defined in another library?
                    continue

                if image:
                    try:
                        data, offset = image.read(address), 0
                    except ElfImageError as e:
                        logger.warning(f"Failed to read {nvram_key} in {elf_path} when analyzing libraries: {e}")
                        continue
                else:
                    try:
                        section = elffile.get_section(section_index)
                    except TypeError:
                        logger.warning(
                            f"Failed to get section {section_index} for symbol {nvram_key} in {elf_path} when analyzing libraries"
                        )
                        continue
                    data = section.data()
                    start_addr = section["sh_addr"]
                    offset = address - start_addr

                pointer_size = 8 if is_64 else 4
                unpack_format = f"{'>' if is_eb else '<'}{'Q' if is_64 else 'I'}"

                # We expect key_ptr, value_ptr, NULL, ...
                # note that we could have key_ptr, NULL, NULL
                # end when we get a NULL key

                fail_count = 0
                while offset + (pointer_size * 3) < len(data):
                    ptrs = [
                        struct.unpack(
                            unpack_format,
                            data[
                                offset + i * pointer_size: offset + (i + 1) * pointer_size
                            ],
                        )[0]
                        for i in range(3)
                    ]
                    if ptrs[0] != 0:
                        if image:
                            key, val = image.string(ptrs[0]), image.string(ptrs[1])
                        else:
                            key = LibrarySymbols._get_string_from_address(elffile, ptrs[0], is_64, is_eb)
                            val = LibrarySymbols._get_string_from_address(elffile, ptrs[1], is_64, is_eb)

                        if LibrarySymbols._plausible_nvram(key, val):
                            fail_count = 0
                            if key not in nvram_data:
                                nvram_data[key] = val
                        else:
                            fail_count += 1
                    else:
                        # Should we break here?
                        # For now let's just keep going (be sure to keep offset increment below)
                        # so we're more likely to find additional keys - might get false positives though
                        pass

                    if fail_count > 5:
                        # Probably just outside of the table?
                        break

                    offset += pointer_size * 3
            return nvram_data

    @staticmethod
    def _analyze_library(
        elf_path: str,
        archend: str
    ) -> tuple[dict, dict]:
        """
        Analyze a single library for exported tables and function names.

        :param elf_path: Path to library file.
        :param archend: Architecture/endianness info.
        :return: Tuple of (nvram_data, symbols).
        """

        symbols = {}  # Symbol name -> relative(?) address
        nvram_data = {}  # key -> value (may be empty string)

        # Check if the file is an ar archive
        try:
            with open(elf_path, 'rb') as f:
                archive = f.read(8) == b"!<arch>\n"

            if archive:
                with tempfile.TemporaryDirectory() as temp_dir:
                    subprocess.run(["ar", "x", elf_path], cwd=temp_dir, check=True)
                    for obj_file in os.listdir(temp_dir):
                        obj_path = os.path.join(temp_dir, obj_file)
                        found_nvram, found_syms = LibrarySymbols._analyze_library(obj_path, archend)
                        archive_key = f"{os.path.basename(elf_path)}:{obj_file}"
                        symbols.update({f"{archive_key}:{k}": v for k, v in found_syms.items()})
                        nvram_data.update({f"{archive_key}:{k}": v for k, v in found_nvram.items()})
                return nvram_data, symbols
        except CalledProcessError as e:
            logger.error(f"Error processing archive {elf_path}: {e.output.decode('utf-8', errors='ignore')}")

        # Handle ELF files. nm also reads thin archives, whose members are paths
        # of other files, so give it nothing else.
        if not LibrarySymbols._is_elf(elf_path):
            return nvram_data, symbols
        nm_error = None
        try:
            nm_out = check_output(["nm", "-D", "--defined-only", elf_path], stderr=STDOUT)
        except CalledProcessError as e:
            nm_out = b""
            nm_error = e.output.decode("utf-8", errors="ignore").strip().rsplit(": ", 1)[-1]
        for line in nm_out.decode("utf8", errors="ignore").split("\n"):
            if line:
                parts = line.split()
                if len(parts) == 3:
                    addr, _, name = parts
                    if '@' in name:
                        name = name.split("@")[0]
                    addr = int(addr, 16)
                    if addr != 0:
                        symbols[name] = addr
                elif line.strip().endswith("no symbols"):
                    continue
                else:
                    logger.warning(f"Unexpected nm output format: {line}")

        if not symbols:
            # Without section headers nm can fail or find nothing
            try:
                with open(elf_path, "rb") as f:
                    image = ElfImage(f.read())
                if nm_error or image.has_dynamic:
                    symbols = {s.name: s.value for s in image.symbols() if s.value}
            except ElfImageError as e:
                logger.warning(
                    f"Could not read which functions {elf_path} exports ({'nm: ' + nm_error + '; ' if nm_error else ''}{e}). "
                    "If the firmware uses it for NVRAM, those calls are not intercepted"
                )

        if any(sym in symbols for sym in LibrarySymbols.NVRAM_KEYS):
            nvram_data = LibrarySymbols.get_nvram_info(elf_path, archend)

        return nvram_data, symbols
