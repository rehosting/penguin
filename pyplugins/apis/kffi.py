r"""
KFFI API Plugin
================

This module provides the KFFI (Kernel Foreign Function Interface) plugin for the
Penguin framework. It enables calling kernel-space functions and interacting with
kernel memory from user-space plugins. The KFFI plugin abstracts low-level kernel
function invocation, argument marshalling, and result handling, allowing other
plugins to perform advanced kernel introspection and manipulation.

Features
--------

* Call arbitrary kernel functions with specified arguments.
* Read and write kernel memory.
* Marshal arguments and results between user-space and kernel-space.
* Supports type-safe function signatures and return values.
* Compile and inject dynamic C-structs/typedefs on the fly using DWARFFI.

Example usage
-------------

.. code-block:: python

    from penguin import plugins

    # Call a kernel function (e.g., do_sys_open) with arguments
    result = yield from plugins.kffi.call_function("do_sys_open", "/etc/passwd", 0, 0)

    # Read kernel memory at a specific address
    data = yield from plugins.kffi.read_kernel_memory(0xffff888000000000, 64)

    # Write to kernel memory
    yield from plugins.kffi.write_kernel_memory(0xffff888000000000, b"\x90\x90\x90\x90")

    # Load a custom struct layout into the emulator's architecture
    plugins.kffi.cdef("struct my_payload { int a; char b[10]; };")
"""

import inspect
import hashlib
import os
from os.path import isfile, join, realpath
from pathlib import Path
from typing import Any, Generator, Iterator, Optional, Tuple, Union, Dict

from dwarffi.instances import BoundTypeInstance, Ptr, EnumInstance
from dwarffi.dffi import DFFI
import struct

from wrappers.generic import Wrapper
from wrappers.ptregs_wrap import get_pt_regs_wrapper, param_type_is_64bit

from penguin import Plugin, getColoredLogger, plugins
from penguin import arch_registry
from penguin.abi_info import arch_abi_info, headers_digest


# A trampoline (what kffi.callback hands out) is a kernel function the host's
# callback stands behind; the driver hands the host a pt_regs for each call.
# Drivers that advertise PORTAL_TRAMP_STACK_ARGS (enum portal_tramp_abi in
# igloo.ko's ISF) put the caller's real stack pointer in it, so the host reads
# every stack argument where the caller put it and a callback may take any
# number of argument words. Older drivers (v0.0.105 and before) copied only the
# first eight words; past them the host would read zeros, so with such a driver
# callback() refuses wider signatures.
TRAMP_MAX_ARG_WORDS = 8

# kffi.call against a driver without PORTAL_FFI_MAX_WORDS (enum portal_ffi_abi):
# at most eight arguments, each described to the driver by a signature mask.
FFI_LEGACY_MAX_ARGS = 8

EIO = 5     # the same number on every architecture

# 32-bit ABIs that start a 64-bit argument at an even word, leaving a pad word
# in front of it when it would start at an odd one: arm EABI, mips o32 and
# ppc32 SysV (whose pairs start at r3, r5, r7, r9).
_TRAMP_ALIGN_PAIRS = frozenset({"arm", "mips", "mipsel", "ppc"})


def tramp_arg_words(params_64bit, is_32bit: bool, align_pairs: bool) -> int:
    """Argument words a call passes for parameters described by ``params_64bit``
    (one bool per parameter: is it a 64-bit integer?). On a 64-bit kernel every
    parameter is one word. On a 32-bit one a 64-bit integer is two, plus a pad
    word first when ``align_pairs`` and it would start at an odd word."""
    words = 0
    for is64 in params_64bit:
        if is64 and is_32bit:
            if align_pairs and words % 2:
                words += 1
            words += 2
        else:
            words += 1
    return words


# 64-bit ABIs that keep a 32-bit integer in a 64-bit register sign-extended,
# whatever its signedness: mips n64 (32-bit operations on a register that is
# not are UNPREDICTABLE), riscv64 and loongarch64 (LP64). A callee may rely
# on it (a 64-bit compare of an unsigned int), so an unsigned value >= 2**31
# must arrive as 0xffffffff_8xxxxxxx, not zero-extended.
_SEXT32_ARCHES = frozenset({"mips64", "mips64el", "riscv64", "loongarch64"})


def abi_word(value: int, int32: bool, sext32: bool) -> int:
    """``value`` as the 64-bit register word the ABI wants. ``int32``: the C
    type is a 32-bit integer; ``sext32``: the ABI keeps those sign-extended
    (see _SEXT32_ARCHES). Otherwise the value is taken modulo 2**64."""
    value = int(value) & 0xFFFFFFFFFFFFFFFF
    if int32 and sext32:
        value &= 0xFFFFFFFF
        if value & 0x80000000:
            value |= 0xFFFFFFFF00000000
    return value


def ffi_arg_words(values, params_64bit, is_32bit: bool, align_pairs: bool,
                  big_endian: bool) -> list:
    """Lay out a call's arguments as the argument words the C ABI passes them in
    (the rule :func:`tramp_arg_words` counts). ``values`` are the arguments as
    integers (already in the form the ABI wants, see :func:`abi_word`),
    ``params_64bit`` says which are 64-bit integers. On a 64-bit kernel each
    value is one word. On a 32-bit kernel a word is 32 bits, and a
    64-bit integer is two words -- low half first on a little-endian kernel,
    high half first on a big-endian one (the first register of the pair holds
    the lower-addressed word) -- after a zero pad word when ``align_pairs`` and
    it would start at an odd word."""
    mask = 0xFFFFFFFF if is_32bit else 0xFFFFFFFFFFFFFFFF
    words = []
    for value, is64 in zip(values, params_64bit):
        value = int(value) & 0xFFFFFFFFFFFFFFFF
        if is64 and is_32bit:
            if align_pairs and len(words) % 2:
                words.append(0)
            lo, hi = value & 0xFFFFFFFF, value >> 32
            words.extend((hi, lo) if big_endian else (lo, hi))
        else:
            words.append(value & mask)
    return words


def by_value_aggregate(param_type) -> Optional[str]:
    """``"struct foo"`` (or ``"union foo"``) if a function-parameter type (a
    dwarffi type dict, or an object with ``type_info``) is a struct or union
    passed by value, else None. kffi passes every argument as words and reads
    every callback argument as one, which is wrong for an aggregate: the ABIs
    split, copy or pass those by reference by rules of their own."""
    if hasattr(param_type, "type_info"):
        param_type = param_type.type_info
    elif isinstance(param_type, dict) and "type" in param_type and "kind" not in param_type:
        param_type = param_type["type"]
    if isinstance(param_type, dict) and param_type.get("kind") in ("struct", "union"):
        return f"{param_type['kind']} {param_type.get('name') or '<anonymous>'}"
    return None


class TrampolineError(RuntimeError):
    """kffi.callback could not get a trampoline for a callback."""


class KFFI(Plugin):
    """
    KFFI Plugin
    -----------

    Provides methods for calling kernel functions and interacting with kernel memory.

    Methods
    ~~~~~~~

    - ``call_function``: Call a kernel function with arguments.
    """

    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        conf = self.get_arg("conf")
        kernel = conf["core"]["kernel"]
        # cosi files are named by the config arch, except x86_64 and arm64.
        # (arch is already canonical post-load; the intel64 case is a safety net.)
        # CPU variants (mips64eb_octeon) boot their base arch's kernel and ISF.
        arch = arch_registry.base_arch(conf["core"]["arch"])
        if arch == "intel64":
            arch = "x86_64"
        elif arch == "aarch64":
            arch = "arm64"
        self.isf = realpath(join(kernel, f"../cosi.{arch}.json.xz"))
        self.logger = getColoredLogger("plugins.kffi")
        if not isfile(self.isf):
            self.logger.error(f"ISF file not found: {self.isf}")
            raise FileNotFoundError(f"ISF file not found: {self.isf}")

        self.logger.debug(f"Loading ISF file: {self.isf}")
        self.igloo_ko_isf = realpath(join(kernel, f"../igloo.ko.{arch}.json.xz"))
        self.ffi = DFFI([self.igloo_ko_isf, self.isf])
        self._tramp_callbacks = {}
        self._tramp_addresses = {}
        self._logged_callback_errors = set()
        self.tramp_init = False
        self._is_32bit = self.panda.bits == 32
        self._is_big_endian = getattr(self.panda, "endianness", "little") == "big"

    def __init_tramp_functionality(self):
        if self.tramp_init:
            return
        self.tramp_init = True
        # Register trampoline hit hypercall handler
        from hyper.consts import igloo_hypercall_constants as iconsts
        self.portal = plugins.portal
        # A trampoline can be hit in atomic context (timers, softirqs,
        # under a spinlock, from a kprobe, and always on arches without
        # direct trampolines), where a user write that needs a page fault
        # fails. Don't queue user writes, so write_bytes returns each
        # write's real result.
        self._on_tramp_hit_hypercall = self.portal.wrap(
            self._on_tramp_hit_hypercall, defer_user_writes=False)
        plugins.hypercall.hypercall(iconsts.IGLOO_HYP_TRAMP_HIT)(
            self._on_tramp_hit_hypercall)

        # Register with portal's interrupt handler system
        self.portal.register_interrupt_handler(
            "kffi", self._tramp_interrupt_handler)

    def cdef(self, source: str) -> None:
        """
        Compile C definitions on the fly and load them into DWARFFI.
        Automatically handles architecture-specific compiler flags, musl headers,
        and caches the ISF output to speed up subsequent runs.

        Args:
            source (str): The C code containing structs/enums/typedefs to compile.
        """
        conf = self.get_arg("conf")
        proj_dir = self.get_arg("proj_dir")

        arch = conf["core"]["arch"]
        arch_info = arch_abi_info(arch)
        abi = arch_info.get("default_abi", list(arch_info.get("abis", {}).keys())[0])
        abi_info = arch_info["abis"][abi]

        # Determine caching directory
        if proj_dir:
            cache_dir = Path(proj_dir).resolve() / "qcows" / "cache"
        else:
            cache_dir = Path(os.path.dirname(os.path.abspath(__file__))).resolve() / "qcows" / "cache"

        os.makedirs(cache_dir, exist_ok=True)

        headers_dir = f"/igloo_static/musl-headers/{abi_info['musl_arch_name']}/include"

        # Hash input for caching
        hash_input = f"{arch}_{abi}_{headers_digest(headers_dir)}_{source}".encode()
        cache_key = hashlib.sha256(hash_input).hexdigest()
        cache_path = cache_dir / f"kffi_cdef_{arch}_{abi}_{cache_key}.json.xz"

        # Check cache
        if cache_path.exists():
            self.logger.debug(f"Loading cached DWARFFI ISF from {cache_path}")
            self.ffi.load_isf(str(cache_path))
            return

        # Build strict cross-compilation flags based on ABI config
        target = abi_info.get("target_triple", None) or arch_info["target_triple"]

        compiler_flags = [
            "-O3", "-g", "-gdwarf-4", "-fno-eliminate-unused-debug-types", "-c",
            "-target", target,
            "-isystem", headers_dir,
            "-nostdinc",
        ]

        for key, value in abi_info.get("m_flags", {}).items():
            compiler_flags.append(f"-m{key.replace('_', '-')}={value}")

        compiler_flags.extend(abi_info.get("extra_flags", []))

        self.logger.info(
            f"Compiling cdef for {arch} {abi}. Caching to {cache_path.name}")

        # Delegate to DFFI to invoke clang -> dwarf2json -> load -> cache
        try:
            self.ffi.cdef(
                source=source,
                compiler="clang-20",
                compiler_flags=compiler_flags,
                save_isf_to=str(cache_path)
            )
        except Exception as e:
            self.logger.error(f"Failed to compile and load cdef: {e}")
            raise

    def new(self, type_: str, init: Any = None) -> Any:
        """
        Create a new instance of a type.

        Args:
            type_ (str): Name of the type.
            init (Any): Initial value for the instance (optional).

        Returns:
            Any: Instance of the type, or None if type not found.
        """
        try:
            return self.ffi.new(type_, init)
        except (KeyError, ValueError):
            return None

    def from_buffer(self, type_: str, buf: bytes, instance_offset_in_buffer: int = 0) -> Any:
        """
        Create an instance of a type from a buffer.

        Args:
            type_ (str): Name of the type.
            buf (bytes): Buffer containing the data.
            instance_offset_in_buffer (int): Offset in buffer (default: 0).

        Returns:
            Any: Instance of the type.
        """
        """Create an instance of a type from a buffer."""
        # Ensure we pass a bytearray to dwarffi
        return self.ffi.from_buffer(type_, bytearray(buf), offset=instance_offset_in_buffer)

    def get_field_casted(self, struct: Any, field: str) -> Any:
        """
        Get a field from a struct, casted to its declared CFFI type.

        Args:
            struct (Any): Struct instance.
            field (str): Field name.
        Returns:
            Any: Field value, or None if error occurs.
        """
        try:
            return self.ffi.cast(struct._instance_type_def.fields[field].type_info["name"], getattr(struct, field))
        except Exception as e:
            self.logger.error(f"Error casting field {field} of struct {struct}: {e}")
            return None

    def read_type_panda(self, cpu: Any, addr: int, type_: str) -> Any:
        """
        Read a type from kernel memory using PANDA.

        Args:
            cpu (Any): CPU context.
            addr (int): Address to read from.
            type_ (str): Name of the type.

        Returns:
            Any: Instance of the type, or None if read fails.
        """
        size = self.ffi.sizeof(type_)
        if not size:
            return None
        buf = plugins.mem.read_bytes_panda(cpu, addr, size)
        if not buf:
            self.logger.error(f"Failed to read bytes from {addr:#x}")
            return None
        return self.ffi.from_buffer(type_, bytearray(buf), address=addr)

    def read_type(self, addr: int, type_: str) -> Generator[Any, Any, Any]:
        """
        Read a type from kernel memory.

        Args:
            addr (int): Address to read from.
            type_ (str): Name of the type.

        Returns:
            Any: Instance of the type, or None if read fails.
        """
        size = self.ffi.sizeof(type_)
        if not size:
            return None
        if isinstance(addr, Ptr):
            addr = addr.address
        buf = yield from plugins.mem.read_bytes(addr, size)
        if not buf:
            self.logger.error(f"Failed to read bytes from {addr:#x}")
            return None
        instance = self.ffi.from_buffer(type_, buf, address=addr)
        return instance

    def deref(self, ptr: Ptr) -> Generator[Any, Any, Any]:
        """
        Dereference a pointer to a type.

        Args:
            ptr (Ptr): Pointer object.

        Returns:
            Any: Value pointed to, or None if pointer is null.
        """
        if ptr.address == 0:
            self.logger.error(f"Pointer address is 0: {ptr}")
            return None
        val = yield from self.read_type(ptr.address, ptr.points_to_type_name)
        return val

    def ref(self, thing: Any) -> Optional[int]:
        """
        Gets the address of an ffi type'd object (usually a struct)

        Args:
            thing (Any): Object.

        Returns:
            int: The address, or None if no address attribute.
        """
        return self.ffi.addressof(thing)

    def get_enum_dict(self, enum_name: str) -> Wrapper:
        """
        Get dictionary of enum constants.

        Args:
            enum_name (str): Name of the enum.

        Returns:
            Wrapper: Wrapper containing enum constants.
        """
        enum = self.ffi.get_type(enum_name)
        if not enum or not hasattr(enum, "constants"):
            self.logger.error(f"Enum {enum_name} not found in ISF")
            return {}
        return Wrapper(enum.constants)

    def get_struct_size(self, struct_name: str) -> Optional[int]:
        """
        Get the size of a struct.

        Args:
            struct_name (str): Name of the struct.

        Returns:
            Optional[int]: Size of the struct, or None if not found.
        """
        try:
            return self.ffi.sizeof(struct_name)
        except (KeyError, ValueError):
            return None

    def sizeof(self, struct_name: str) -> Optional[int]:
        """
        Alias for get_struct_size.

        Args:
            struct_name (str): Name of the struct.

        Returns:
            Optional[int]: Size of the struct, or None if not found.
        """
        return self.get_struct_size(struct_name)

    def get_function_address(self, function: str) -> Optional[int]:
        """
        Get the address of a kernel function.

        Args:
            function (str): Name of the function.

        Returns:
            Optional[int]: Address of the function, or None if not found.
        """
        sym = self.ffi.get_symbol(function, path=self.igloo_ko_isf)
        if sym and hasattr(sym, "address") and sym.address not in [None, 0]:
            return sym.address
        sym = self.ffi.get_symbol(function, path=self.isf)
        if sym and hasattr(sym, "address") and sym.address not in [None, 0]:
            return sym.address
        return None

    def _driver_enum(self, enum_name: str) -> Optional[Dict[str, int]]:
        """An enum from igloo.ko's ISF as a dict, or None if absent. Unlike
        get_enum_dict, a missing enum is not an error: it is how an older
        driver looks."""
        try:
            enum = self.ffi.get_type(enum_name)
            consts = getattr(enum, "constants", None) if enum else None
            return dict(consts) if consts else None
        except Exception:
            return None

    def _driver_abi_value(self, enum_name: str, member: str) -> Optional[int]:
        """A host-contract constant igloo.ko advertises in its ISF (portal_abi.h),
        or None if this driver predates it. Looked up once per name."""
        cache = self.__dict__.setdefault("_driver_abi_cache", {})
        key = (enum_name, member)
        if key not in cache:
            value = (self._driver_enum(enum_name) or {}).get(member)
            cache[key] = None if value is None else int(value)
        return cache[key]

    def _ffi_max_words(self) -> Optional[int]:
        """How many argument words the driver's ffi_exec takes (word mode), or
        None for a driver that still takes up to eight typed arguments."""
        return self._driver_abi_value("portal_ffi_abi", "PORTAL_FFI_MAX_WORDS")

    def _tramp_stack_args(self) -> bool:
        """Whether the driver's trampolines hand the host the caller's real stack
        pointer, so callbacks have no argument-word limit."""
        return bool(self._driver_abi_value("portal_tramp_abi", "PORTAL_TRAMP_STACK_ARGS"))

    def _align_pairs(self) -> bool:
        return (getattr(self.panda, "arch_name", "") or "") in _TRAMP_ALIGN_PAIRS

    def _fixup_igloo_module_baseaddr(self, addr):
        self.ffi.vtypejsons[self.igloo_ko_isf].shift_symbol_addresses(addr)

    def _prepare_ffi_call(self, func_ptr: int, args: list, func_name: str = None) -> Generator[Tuple[bytes, Optional[int], Optional[dict], bool], Any, Any]:
        """
        Prepare FFI call structure for kernel execution, using function signature if available.

        Args:
            func_ptr (int): Address of the kernel function to call.
            args (list): List of arguments to pass to the function. With a
                driver in word mode they may take up to ``PORTAL_FFI_MAX_WORDS``
                argument words (16); with an older driver, at most 8 arguments.
            func_name (str, optional): Name of the function (for signature lookup).

        Returns:
            Tuple[bytes, Optional[int], Optional[dict]]: Serialized ``portal_ffi_call`` structure,
            kernel memory address if allocated, and function signature ``type_info`` if available.

        Raises:
            ValueError: too many arguments, or a struct/union parameter passed by value.
        """
        self.logger.debug(
            f"Preparing FFI call: func_ptr={func_ptr:#x}, args={args}, func_name={func_name}")

        # Helper to extract the raw dictionary from dwarffi objects
        def get_t_dict(p):
            if hasattr(p, "type_info"):
                return p.type_info
            if isinstance(p, dict):
                return p.get("type", p)
            return p

        # Helper to recursively identify 64-bit types
        def is_type_64bit(t_info):
            t_info = get_t_dict(t_info)
            if not isinstance(t_info, dict):
                return False
            if t_info.get("kind") == "pointer":
                return False
            if t_info.get("size") == 8:
                return True

            name = t_info.get("name", "")
            if name:
                nl = name.lower()
                if any(x in nl for x in ["long long", "int64", "u64", "uint64"]):
                    return True
                try:
                    t_def = self.ffi.get_type(name)
                    if t_def and getattr(t_def, "size", 0) == 8:
                        return True
                except Exception:
                    pass
            return False

        # 1. Lookup function signature prioritizing the new dwarffi get_function mapping
        func_info = None
        if func_name:
            func_obj = self.ffi.get_function(func_name)
            if func_obj:
                func_info = {
                    "return_type": get_t_dict(getattr(func_obj, "return_type", None)),
                    "parameters": [get_t_dict(p) for p in getattr(func_obj, "parameters", [])]
                }
            else:
                sym = self.ffi.get_symbol(func_name)
                if sym and hasattr(sym, "type_info") and isinstance(sym.type_info, dict):
                    if sym.type_info.get("kind") == "function":
                        func_info = {
                            "return_type": get_t_dict(sym.type_info.get("return_type")),
                            "parameters": [get_t_dict(p) for p in sym.type_info.get("parameters", [])]
                        }

        max_words = self._ffi_max_words()
        if max_words is None and len(args) > FFI_LEGACY_MAX_ARGS:
            raise ValueError(
                f"Too many arguments for FFI call: {len(args)} > {FFI_LEGACY_MAX_ARGS} "
                f"(this igloo driver predates word mode)")

        if func_info and "parameters" in func_info:
            for i, param_type in enumerate(func_info["parameters"][:len(args)]):
                agg = by_value_aggregate(param_type)
                if agg:
                    raise ValueError(
                        f"kffi.call: parameter {i} of {func_name or hex(func_ptr)} is a {agg} "
                        f"passed by value, which kffi does not support (it passes "
                        f"every argument as words; the ABIs pass aggregates by rules of "
                        f"their own). Call a function that takes a pointer instead.")

        # UNIVERSAL UNWRAP: Automatically extract the integer address from any Ptr objects
        args = [arg.address if isinstance(arg, Ptr) else arg for arg in args]

        marshalled_args = []
        if func_info and "parameters" in func_info:
            params = func_info["parameters"]
            for i, arg in enumerate(args):
                if i < len(params):
                    param_type = params[i]
                    if isinstance(param_type, dict):
                        kind = param_type.get("kind")
                        if kind == "pointer":
                            if not isinstance(arg, (int, str, bytes, BoundTypeInstance)) and not hasattr(arg, '__bytes__'):
                                raise TypeError(f"Argument {i} expected pointer/int/str/bytes/struct, got {type(arg)}")
                        elif kind == "base" and param_type.get("name") in ("char", "unsigned char"):
                            if isinstance(arg, str):
                                arg = arg.encode() + b"\x00"
                            elif isinstance(arg, bytes):
                                arg = arg if arg.endswith(
                                    b"\x00") else arg + b"\x00"
                        # TODO: struct/array/enum
                marshalled_args.append(arg)
        else:
            marshalled_args = list(args)
        # Which arguments are 64-bit integers (two words on a 32-bit kernel):
        # by the DWARF parameter type, else (varargs, no signature) by value.
        params_64bit = []
        for i, arg in enumerate(marshalled_args):
            is_64bit = False
            if func_info and "parameters" in func_info and i < len(func_info["parameters"]):
                is_64bit = is_type_64bit(func_info["parameters"][i])
            if not is_64bit and isinstance(arg, int) and (arg > 0xFFFFFFFF or arg < -0x80000000):
                is_64bit = True
            params_64bit.append(is_64bit)

        if max_words is not None:
            words_needed = tramp_arg_words(params_64bit, self._is_32bit, self._align_pairs())
            if words_needed > max_words:
                n64 = sum(params_64bit) if self._is_32bit else 0
                detail = f", {n64} of them 64-bit (two words each here)" if n64 else ""
                raise ValueError(
                    f"Too many arguments for FFI call: {len(marshalled_args)} arguments"
                    f"{detail} take {words_needed} argument words; the driver passes at "
                    f"most {max_words}")

        arg_bytes = []
        arg_ptr_indices = []
        total_bytes = 0
        boundtype_ptrs = {}
        for i, arg in enumerate(marshalled_args):
            if isinstance(arg, (int, float)) or hasattr(arg, '_value'):
                arg_bytes.append(None)
            elif isinstance(arg, str):
                b = arg.encode() + b"\x00"
                arg_bytes.append(b)
                arg_ptr_indices.append((i, total_bytes, len(b)))
                total_bytes += len(b)
            elif isinstance(arg, bytes):
                b = arg if arg.endswith(b"\x00") else arg + b"\x00"
                arg_bytes.append(b)
                arg_ptr_indices.append((i, total_bytes, len(b)))
                total_bytes += len(b)
            elif isinstance(arg, BoundTypeInstance):
                base_addr = getattr(arg, "_base_address", None)
                if base_addr is None:
                    to_write = bytes(arg)
                    raw_addr = yield from self.kmalloc(len(to_write) + 64)
                    if not raw_addr:
                        raise RuntimeError("Failed to allocate kernel memory for BoundTypeInstance")
                    aligned_addr = (raw_addr + 63) & ~63
                    yield from plugins.mem.write_bytes(aligned_addr, to_write)
                    boundtype_ptrs[i] = aligned_addr
                else:
                    boundtype_ptrs[i] = self.ffi.addressof(arg).address
            elif hasattr(arg, '__bytes__'):
                b = bytes(arg)
                arg_bytes.append(b)
                arg_ptr_indices.append((i, total_bytes, len(b)))
                total_bytes += len(b)
            else:
                raise TypeError(f"Unsupported argument type for FFI: {type(arg)}")
        kmem_addr = None
        if total_bytes > 0:
            kmem_addr = yield from self.kmalloc(total_bytes)
            if not kmem_addr:
                raise RuntimeError("Failed to allocate kernel memory for FFI args")
            for i, off, sz in arg_ptr_indices:
                b = arg_bytes[i]
                if b is not None and sz > 0:
                    yield from plugins.mem.write_bytes(kmem_addr + off, b)
        is_64bit_return = getattr(self.panda, "bits", 64) == 64
        if not is_64bit_return and func_info and "return_type" in func_info:
            is_64bit_return = is_type_64bit(func_info["return_type"])

        # Each argument as the integer the callee sees (a pointer for strings,
        # bytes and structs, which were copied into kernel memory above).
        values = []
        for i, arg in enumerate(marshalled_args):
            if isinstance(arg, float):
                values.append(struct.unpack('<Q', struct.pack('<d', arg))[0])
            elif isinstance(arg, BoundTypeInstance):
                # FIX: Check for BoundTypeInstance BEFORE checking for __bytes__
                values.append(boundtype_ptrs[i])
            elif isinstance(arg, int) or hasattr(arg, '_value'):
                int32 = bool(func_info and "parameters" in func_info
                             and i < len(func_info["parameters"])
                             and self._is_int32_type(func_info["parameters"][i]))
                values.append(abi_word(arg, int32, self._sext32()))
            elif isinstance(arg, (str, bytes)) or hasattr(arg, '__bytes__'):
                values.append(next(kmem_addr + off for idx, off, _ in arg_ptr_indices if idx == i))
            else:
                raise TypeError(f"Unsupported argument type for FFI assignment: {type(arg)}")
        values = [v & 0xFFFFFFFFFFFFFFFF for v in values]

        ffi_call = self.new("portal_ffi_call")
        ffi_call.func_ptr = func_ptr
        if max_words is not None:
            # Word mode: lay the arguments out as the ABI's argument words; the
            # driver calls through a prototype of max_words word parameters.
            words = ffi_arg_words(values, params_64bit, self._is_32bit,
                                  self._align_pairs(), self._is_big_endian)
            ffi_call.num_words = len(words)
            for i, w in enumerate(words):
                ffi_call.args[i] = w
        else:
            # Older driver: up to eight typed arguments; bit i of sig_mask says
            # argument i is 64-bit, bits 8+ hold the count.
            ffi_call.num_args = len(marshalled_args)
            sig_mask = len(marshalled_args) << 8
            for i, value in enumerate(values):
                if params_64bit[i]:
                    sig_mask |= 1 << i
                ffi_call.args[i] = value
            ffi_call.sig_mask = sig_mask

        return bytes(ffi_call), kmem_addr, func_info, is_64bit_return

    def _sext32(self) -> bool:
        return (getattr(self.panda, "arch_name", "") or "") in _SEXT32_ARCHES

    def _is_int32_type(self, t_info) -> bool:
        """Whether a dwarffi type (dict, or object with ``type_info``; a
        function parameter's ``{"name", "type"}`` wrapper is unwrapped) is a
        32-bit integer or enum, which some 64-bit ABIs keep sign-extended."""
        if hasattr(t_info, "type_info"):
            t_info = t_info.type_info
        if isinstance(t_info, dict) and "kind" not in t_info and "type" in t_info:
            t_info = t_info["type"]
        if not isinstance(t_info, dict) or t_info.get("kind") not in ("base", "enum"):
            return False
        name = t_info.get("name", "")
        if name in ("float", "double"):
            return False
        size = t_info.get("size")
        if size is None and name:
            try:
                t_def = (self.ffi.get_type(name) if t_info["kind"] == "base"
                         else self.ffi.get_enum(name))
                size = getattr(t_def, "size", None)
            except Exception:
                size = None
        return size == 4

    def call_kernel_function(
            self, func: Union[int, str], *args: Any) -> Generator[Any, Any, Any]:
        """
        Call a kernel function dynamically with the given arguments.

        This uses the FFI mechanism to directly call kernel functions.
        CAUTION: This is extremely powerful and can easily crash the kernel
        if used incorrectly. Only call functions that are safe to call from
        arbitrary contexts.

        Args:
            func (int or str): Function address or name.
            *args (Any): Arguments to pass to the function: up to 16 argument
                words with a word-mode driver (a 64-bit integer is two words on
                a 32-bit kernel, plus a pad word on arm, mips o32 and ppc32 when
                it would start at an odd word); 8 arguments with an older one.

        Returns:
            Any: Return value from the kernel function, or None if call fails
            (including a call the driver refused; the reason is logged).

        Raises:
            ValueError: too many arguments, or a struct/union parameter passed
            by value (unsupported).

        Note:
            This leaks memory. We should have a better policy on that.
        """
        if isinstance(func, str):
            func_ptr = self.get_function_address(func)
            if func_ptr is None:
                self.logger.error(f"Function not found: {func}")
                return None
        elif isinstance(func, int):
            func_ptr = func
        else:
            raise ValueError(f"Invalid function pointer type: {type(func)}")

        self.logger.debug(
            f"call_kernel_function: func_ptr={func_ptr:#x}, args={args}")

        func_name = func if isinstance(func, str) else None
        buf, optsbuf, func_info, is_64bit_return = yield from self._prepare_ffi_call(func_ptr, args, func_name)

        # importing here to avoid circular import issues
        from hyper.portal import PortalCmd

        # Call the function
        response = yield PortalCmd("ffi_exec", size=len(buf), data=buf)

        if not response:
            self.logger.error(f"FFI call failed: func_ptr={func_ptr:#x}")
            return None

        # Parse the response
        result_struct = self.from_buffer("portal_ffi_call", response)
        if self._ffi_max_words() is not None:
            status = int(result_struct.status)
            if status != 0:
                self.logger.error(
                    f"FFI call refused: {func_name or hex(func_ptr)}: "
                    f"{self._ffi_status_text(status)}")
                return None
        result = result_struct.result

        # The driver stores the callee's return as an unsigned long long. On a
        # 32-bit kernel that is the return register pair, so a narrower return
        # (in the pair's first register) is the pair's lower-addressed word: the
        # high half of result on a big-endian kernel. A 64-bit return is the
        # whole pair, already in order.
        if self._is_big_endian and self._is_32bit and not is_64bit_return:
            result = result >> 32

        # +++ NEW FIX: Truncate garbage upper bits for 32-bit returns +++
        if not is_64bit_return:
            result &= 0xFFFFFFFF
        # Marshal return value if function signature is available
        if func_info and "return_type" in func_info:
            ret_type = func_info["return_type"]
            if isinstance(ret_type, dict):
                kind = ret_type.get("kind")
                name = ret_type.get("name")
                if kind == "base":
                    base_type = self.ffi.get_type(name)
                    if base_type:
                        # 1. Truncate strictly to the C-type's native size
                        mask = (1 << (base_type.size * 8)) - 1
                        result = result & mask

                        # 2. Sign extend to a native Python integer if the type requires it
                        if base_type.signed and (result & (1 << (base_type.size * 8 - 1))):
                            result -= (1 << (base_type.size * 8))

                        # Convert to correct Python type
                        if base_type.kind in ("int", "pointer"):
                            result = int(result)
                        elif base_type.kind == "float":
                            result = float(result)
                        elif base_type.kind == "bool":
                            result = bool(result)
                elif kind == "enum":
                    try:
                        enum_def = self.ffi.get_enum(name)
                        if enum_def:
                            result = EnumInstance(enum_def, result)._value
                    except Exception as e:
                        self.logger.warning(f"Failed to cast return value to enum {name}: {e}")
                elif kind == "pointer":
                    # Return a Ptr object
                    ptr_type = ret_type.get("subtype")
                    result = Ptr(result, ptr_type, self.ffi)
                elif kind in ("struct", "union"):
                    # Read struct/union from kernel memory at returned address
                    struct_type = name
                    if result != 0:
                        val = yield from self.read_type(result, struct_type)
                        result = val
                    else:
                        result = None
        else:
            # Fallback if no DWARFFI signature was found
            if not is_64bit_return:
                result = result & 0xFFFFFFFF

        return result

    def _ffi_status_text(self, status: int) -> str:
        """What a word-mode driver's portal_ffi_call.status means."""
        names = {v: k for k, v in (self._driver_enum("portal_ffi_status") or {}).items()}
        name = names.get(status)
        why = {
            "PORTAL_FFI_BAD_FUNC": "the function address is not a kernel address",
            "PORTAL_FFI_TOO_MANY_WORDS": "too many argument words for the driver",
            "PORTAL_FFI_NO_ENDBR": (
                "the function has no ENDBR and IBT is enforced: the kernel sealed it "
                "(it is never called indirectly) and calling it would fault (#CP)"),
        }.get(name)
        return f"{why} ({name})" if why else f"status {status}"

    def call(self, func: Union[int, str], *args: Any) -> Generator[Any, Any, Any]:
        val = yield from self.call_kernel_function(func, *args)
        return val

    def kmalloc(self, size: Union[int, Ptr]) -> Generator[Any, Any, Any]:
        """
        Allocate memory in the kernel using ``kmalloc``.

        Args:
            size (Union[int, Ptr]): Size of memory to allocate.

        Returns:
            Any: Address of allocated memory, or None if allocation fails.
        """
        val = yield from self.call_kernel_function("igloo_kzalloc", size)

        # Unwrap the pointer object so math (kmem_addr + offset) works correctly
        if isinstance(val, Ptr):
            return val.address

        return val

    def kfree(self, addr: Union[int, Ptr]) -> Generator[Any, Any, Any]:
        """
        Free memory in the kernel using ``kfree``.

        Args:
            addr (Union[int, Ptr]): Address of memory to free.

        Returns:
            None
        """
        # Unwrap the pointer object so math (kmem_addr + offset) works correctly
        if isinstance(addr, Ptr):
            addr = addr.address

        yield from self.call_kernel_function("igloo_kfree", addr)

    def kallsyms_lookup(self, symbol: str) -> Generator[Any, Any, Any]:
        """
        Look up a kernel symbol address using the ``kallsyms_lookup`` portal operation (simplified).

        Args:
            symbol (str): Name of the symbol to look up.

        Returns:
            Any: Address of the symbol as int, or None if not found.
        """
        if not symbol or not isinstance(symbol, str):
            self.logger.error("Symbol name must be a non-empty string")
            return None
        # Send symbol name as null-terminated bytes
        symbol_bytes = symbol.encode() + b"\x00"
        from hyper.portal import PortalCmd
        addr = yield PortalCmd("kallsyms_lookup", size=len(symbol_bytes), data=symbol_bytes)
        if not addr:
            self.logger.error(f"kallsyms_lookup: symbol not found: {symbol}")
            return None
        self.logger.debug(f"kallsyms_lookup: {symbol} -> {addr:#x}")
        return addr

    def generate_trampoline(self) -> Generator[Any, Any, Any]:
        """
        Request a trampoline from the kernel via portal.

        Returns:
            dict: Keys include ``tramp_id``, ``tramp_addr``, and ``status``.
        """
        from hyper.portal import PortalCmd
        self.__init_tramp_functionality()
        # Send empty buffer for trampoline generation
        response = yield PortalCmd("tramp_generate", size=0, data=b"")
        if not response:
            self.logger.error("Trampoline generation failed: no response")
            return None
        tramp_struct = self.from_buffer("portal_tramp_generate", response)
        return {
            "tramp_id": tramp_struct.tramp_id,
            "tramp_addr": tramp_struct.tramp_addr,
            "status": tramp_struct.status,
        }

    def callback(self, func, func_type: Optional[Union[Dict, Any]] = None) -> Generator[Any, Any, Any]:
        """
        Register a trampoline callback and return an integer guest virtual address.

        Immediately generates the trampoline, sets up the interrupt handler, and returns an integer address.

        The arguments ``func`` takes after ``pt_regs`` are read by the C calling
        convention, using ``func_type`` (if given) for their types. A driver
        that advertises ``PORTAL_TRAMP_STACK_ARGS`` puts no limit on their
        number. An older one passes at most ``TRAMP_MAX_ARG_WORDS`` (8)
        argument words, counted per architecture: on a 32-bit kernel a 64-bit
        integer takes two words, plus a pad word on arm, mips and ppc when it
        would start at an odd word.

        Raises:
            ValueError: the signature needs more than 8 argument words and the
                driver passes only 8, or ``func_type`` has a struct or union
                parameter passed by value (unsupported).
            TrampolineError: the driver handed out no trampoline (all in use).
        """
        # 1. Automatic Signature Extraction from dwarffi Ptr objects
        if func_type is not None:
            # Check if it's a Ptr object (duck-typing for the .signature property)
            if hasattr(func_type, "signature"):
                sig = func_type.signature
                if sig is not None:
                    # Use the VtypeFunction object directly
                    func_type = sig
                else:
                    # Fallback to points_to_type_info if it's an older/raw dict
                    pt_info = getattr(func_type, "points_to_type_info", None)
                    if pt_info and isinstance(pt_info, dict) and pt_info.get("kind") == "function":
                        func_type = pt_info
                    else:
                        raise ValueError("The provided Ptr does not point to a function signature.")

            # If it's a VtypeFunction object, convert it to a dictionary so the
            # hypervisor can serialize it into the trampoline manager
            if hasattr(func_type, "to_dict"):
                func_type = func_type.to_dict()

        if func in self._tramp_addresses:
            return self._tramp_addresses[func]
        num_args = len(inspect.signature(func).parameters)
        self._check_tramp_arg_words(func, num_args - 1, func_type)
        tramp_info = yield from self.generate_trampoline()
        tramp_id = tramp_info.get("tramp_id") if tramp_info else None
        tramp_addr = tramp_info.get("tramp_addr") if tramp_info else None
        if tramp_id is None or tramp_id < 0 or not tramp_addr:
            status = tramp_info.get("status") if tramp_info else None
            why = f" (status {status})" if status else ""
            raise TrampolineError(
                f"kffi.callback: no trampoline for {getattr(func, '__name__', func)!r}: the "
                f"driver refused to hand one out{why}, most likely because all of them "
                f"are in use ({self._tramps_handed_out()} handed out to this run)")

        # Save the func_type into our callbacks lookup table
        self._tramp_callbacks[tramp_id] = (func, num_args, func_type)
        self._tramp_callbacks[func] = tramp_id
        self._tramp_addresses[tramp_id] = tramp_addr
        self._tramp_addresses[func] = tramp_addr
        return tramp_addr

    def _tramps_handed_out(self) -> int:
        return sum(1 for k in self._tramp_addresses if isinstance(k, int))

    def _check_tramp_arg_words(self, func, nargs: int, func_type: Optional[Dict]) -> None:
        """Raise ValueError if the host cannot read the ``nargs`` arguments
        ``func`` takes: one of them is a struct or union passed by value, or
        (with a driver that passes only TRAMP_MAX_ARG_WORDS argument words)
        they take more words than that on this architecture. ``func_type`` (if
        given) supplies the parameter types, so 64-bit integers count as two
        words on a 32-bit kernel."""
        if nargs <= 0:
            return
        params = []
        if isinstance(func_type, dict):
            ft = func_type
            if ft.get("kind") == "pointer" and "subtype" in ft:
                ft = ft["subtype"]
            if ft.get("kind") == "function":
                params = ft.get("parameters", []) or []
        for i, param in enumerate(params[:nargs]):
            agg = by_value_aggregate(param)
            if agg:
                raise ValueError(
                    f"kffi.callback: {getattr(func, '__name__', func)!r}: parameter {i} is a "
                    f"{agg} passed by value, which kffi does not support (it reads every "
                    f"argument as words; the ABIs pass aggregates by rules of their own).")
        if self._tramp_stack_args():
            return
        is64 = [param_type_is_64bit(params[i], self.ffi) if i < len(params) else False
                for i in range(nargs)]
        arch = getattr(self.panda, "arch_name", "") or ""
        words = tramp_arg_words(is64, self._is_32bit, arch in _TRAMP_ALIGN_PAIRS)
        if words > TRAMP_MAX_ARG_WORDS:
            n64 = sum(is64) if self._is_32bit else 0
            detail = f", {n64} of them 64-bit (two words each here)" if n64 else ""
            raise ValueError(
                f"kffi.callback: {getattr(func, '__name__', func)!r} takes {nargs} arguments"
                f"{detail}: {words} argument words on {arch or 'this architecture'}. "
                f"A trampoline passes at most {TRAMP_MAX_ARG_WORDS}; the rest would "
                f"not reach the callback.")

    def get_callback_id(self, f: Union[int, Any]) -> Optional[int]:
        """
        Get the trampoline ID for a registered callback function or trampoline address.

        Args:
            f (int | Any): Callback function or trampoline address.

        Returns:
            Optional[int]: Trampoline ID, or None if not found.
        """
        return self._tramp_callbacks.get(f, None)

    def _tramp_interrupt_handler(self):
        """
        Interrupt handler to register trampoline callbacks.
        """
        if not hasattr(self, '_pending_tramp_callbacks') or not self._pending_tramp_callbacks:
            return False
        pending_tramp_callbacks = self._pending_tramp_callbacks[:]
        self._pending_tramp_callbacks = []
        while pending_tramp_callbacks:
            item = pending_tramp_callbacks.pop(0)

            # Safely unpack in case older plugins append just the function
            if isinstance(item, tuple) and len(item) == 2:
                func, func_type = item
            else:
                func = item
                func_type = None

            tramp_info = yield from self.generate_trampoline()
            tramp_id = tramp_info.get("tramp_id")
            tramp_addr = tramp_info.get("tramp_addr")
            tramp_status = tramp_info.get("status")
            if tramp_id is not None and tramp_addr is not None:
                num_args = len(inspect.signature(func).parameters)
                self._tramp_callbacks[tramp_id] = (func, num_args, func_type)
                self.logger.debug(f"Registered trampoline callback {func.__name__} with id={tramp_id} addr={tramp_addr}")
                # Set Callback info if exists
                if hasattr(self, '_tramp_proxy_map') and func in self._tramp_proxy_map:
                    cb = self._tramp_proxy_map[func]
                    cb.address = tramp_addr
                    cb.id = tramp_id
                    cb.status = tramp_status
                    cb.ready = True
            else:
                self.logger.error(f"Failed to register trampoline callback for {func.__name__}")
        return False

    @staticmethod
    def _return_type(func_type: Optional[Dict]) -> Optional[Dict]:
        """The return type in a function (or function pointer) type dict, or
        None if it is not known."""
        if isinstance(func_type, dict) and func_type.get("kind") == "pointer":
            func_type = func_type.get("subtype")
        return func_type.get("return_type") if isinstance(func_type, dict) else None

    def callback_error_retval(self, func_type: Optional[Dict]) -> Optional[int]:
        """What the kernel gets from a callback that raised, by the C type the
        callback returns; None: nothing.

        - void, or a struct by value: nothing.
        - A signed integer, or unsigned long (get_unmapped_area(), whose callers
          test IS_ERR_VALUE): ``-EIO``.
        - A pointer: NULL.
        - bool, an enum, or another unsigned integer, which can't carry an
          errno (poll()'s event mask, irqreturn_t, netdev_tx_t): 0.
        - Not known (:meth:`callback` got no ``func_type``): ``-EIO``.
        """
        ret = self._return_type(func_type)
        if ret is None:
            return -EIO
        ret = self.ffi._resolve_type_info(ret) or {}
        kind, name = ret.get("kind"), ret.get("name", "")
        if kind in ("struct", "union") or name == "void":
            return None
        if kind != "base":
            return 0
        if name in ("long unsigned int", "unsigned long"):
            return -EIO
        ctype = self.ffi.get_type(name)
        # (The ISF calls _Bool signed.)
        signed = getattr(ctype, "kind", None) == "int" and ctype.signed
        return -EIO if signed else 0

    def _return_callback_error(self, pt_regs_addr: int, func_type: Optional[Dict]) -> Generator[Any, Any, None]:
        """Make the callback that raised return an error to its caller. Without
        this the caller gets whatever the return register held: its first
        argument on arm and aarch64, often 0 (success) on mips."""
        try:
            retval = self.callback_error_retval(func_type)
            if retval is None:
                return
            # Read the registers again: the callback may have changed its copy.
            raw = yield from self.read_type(pt_regs_addr, "pt_regs")
            pt_regs = get_pt_regs_wrapper(self.panda, raw, extra_context={"func_type": func_type})
            pt_regs.set_retval(retval)
            yield from plugins.mem.write_bytes(pt_regs_addr, pt_regs.to_bytes())
        except Exception:
            self.logger.exception("Could not return an error to the guest")

    def _log_callback_error(self, callback, exc: Exception) -> None:
        """Log what a callback raised: with a traceback the first time, in one
        line when the same line of code raises again (a guest may retry forever)."""
        name = getattr(callback, "__name__", repr(callback))
        path = getattr(getattr(callback, "__self__", None), "full_path", None)
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        key = (name, path, type(exc), tb.tb_frame.f_code, tb.tb_lineno)
        first = key not in self._logged_callback_errors
        self._logged_callback_errors.add(key)
        self.logger.error(
            f"Error in trampoline callback {name}{f' of {path}' if path else ''}: "
            f"{type(exc).__name__}: {exc}", exc_info=exc if first else None)

    def _on_tramp_hit_hypercall(self, cpu):
        """
        Handles trampoline hit hypercall and invokes the registered callback with pt_regs.
        """
        tramp_id = self.panda.arch.get_arg(cpu, 1, convention="syscall")
        pt_regs_addr = self.panda.arch.get_arg(cpu, 2, convention="syscall")
        if not hasattr(self, '_tramp_callbacks') or tramp_id not in self._tramp_callbacks:
            self.logger.error(f"Trampoline hit for unknown id: {tramp_id}")
            return

        entry = self._tramp_callbacks[tramp_id]
        if len(entry) == 3:
            callback, num_args, func_type = entry
        else:
            callback, num_args = entry
            func_type = None

        self.logger.debug(f"Invoking trampoline callback for id={tramp_id}: {getattr(callback, '__name__', repr(callback))}")
        try:
            pt_regs_raw = yield from self.read_type(pt_regs_addr, "pt_regs")

            # INJECT Context Dictionary Here
            pt_regs = get_pt_regs_wrapper(
                self.panda,
                pt_regs_raw,
                extra_context={"func_type": func_type}
            )

            original_bytes = pt_regs.to_bytes()[:]
            # Get args from pt_regs
            if num_args > 1:
                # No longer need to explicitly pass func_type since it's in the extra_context
                args = yield from pt_regs.get_typed_args_portal(num_args - 1, convention="userland")
            else:
                args = []
            # Call callback with pt_regs and args
            result = callback(pt_regs, *args)
            if isinstance(result, Iterator):
                result = yield from result
            # If callback returns int, set as return value
            if isinstance(result, int):
                if self._sext32() and self._is_int32_type(self._return_type(func_type)):
                    result = abi_word(result, True, True)
                pt_regs.set_retval(result)
            new = pt_regs.to_bytes()
            if original_bytes != new:
                yield from plugins.mem.write_bytes(pt_regs_addr, new)

        except Exception as e:
            self._log_callback_error(callback, e)
            yield from self._return_callback_error(pt_regs_addr, func_type)

    def write_field(self, addr: Union[int, Ptr], type_: str, field: str, val: Any) -> Generator[Any, Any, None]:
        """
        Write a single field of a struct in kernel memory.
        Automatically handles offsets, endianness, and bitfield masking.
        """
        addr = addr if isinstance(addr, int) else addr.address
        struct_def = self.ffi.get_type(type_)
        if not struct_def or not hasattr(struct_def, 'fields') or field not in struct_def.fields:
            raise ValueError(f"Invalid field '{field}' for type '{type_}'")

        field_info = struct_def.fields[field]
        offset = field_info.offset
        size = self.ffi.sizeof(field_info.type_info)

        # Read the current memory for this field's width to safely handle
        # bitfields. This is required=True because it is a read-modify-write:
        # the bytes read here are written back, so for a bitfield the zeros a
        # failed read would fabricate land on top of whichever neighbouring
        # bitfields share this storage unit. Everywhere else a bad read costs a
        # wrong answer; here it corrupts the guest. The RuntimeError below was
        # always the intent -- read_bytes just never returned anything falsy
        # for it to fire on.
        existing_bytes = yield from plugins.mem.read_bytes(
            addr + offset, size, required=True)
        if not existing_bytes:
            raise RuntimeError(f"Failed to read memory at {addr + offset:#x}")

        # Embed it into a dummy bytearray buffer of the full struct size
        dummy_buf = bytearray(self.ffi.sizeof(type_))
        dummy_buf[offset:offset+size] = existing_bytes

        # Parse it with dwarffi and modify the field (this triggers the packing logic)
        dummy = self.ffi.from_buffer(type_, dummy_buf)
        setattr(dummy, field, val)

        # Extract the newly packed bytes and write them back to memory
        new_bytes = dummy_buf[offset:offset+size]
        if existing_bytes != new_bytes:
            yield from plugins.mem.write_bytes(addr + offset, new_bytes)

    def read_field(self, addr: Union[int, Ptr], type_: str, field: str) -> Generator[Any, Any, Any]:
        """
        Read a single field of a struct from kernel memory.
        """
        addr = addr if isinstance(addr, int) else addr.address
        struct_def = self.ffi.get_type(type_)
        if not struct_def or not hasattr(struct_def, 'fields') or field not in struct_def.fields:
            raise ValueError(f"Invalid field '{field}' for type '{type_}'")

        field_info = struct_def.fields[field]
        offset = field_info.offset
        size = self.ffi.sizeof(field_info.type_info)

        # required=True so the RuntimeError below is reachable: without it a
        # failed read arrives as NUL bytes and this returns a confident 0.
        raw_bytes = yield from plugins.mem.read_bytes(
            addr + offset, size, required=True)
        if not raw_bytes:
            raise RuntimeError(f"Failed to read memory at {addr + offset:#x}")

        dummy_buf = bytearray(self.ffi.sizeof(type_))
        dummy_buf[offset:offset+size] = raw_bytes

        dummy = self.ffi.from_buffer(type_, dummy_buf, address=addr)
        return getattr(dummy, field)
