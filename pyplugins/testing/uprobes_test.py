"""
This plugin verifies that hypercalls are being made correctly.
"""

from penguin import Plugin, plugins
from os.path import join, realpath, basename
from glob import glob
import functools

uprobes = plugins.uprobes
mem = plugins.mem
osi = plugins.osi


class UprobesTest(Plugin):
    def __init__(self, panda):
        self.panda = panda
        self.outdir = self.get_arg("outdir")

        libguest, lib_syms = self.find_lib("*ld-musl*")

        targets = [
            ("printf", self.uprobe_printf, self.uprobe_printf_ret),
            ("strncmp", self.uprobe_strncmp, self.uprobe_strncmp_ret),
            ("fopen", self.uprobe_fopen, self.uprobe_fopen_ret),
            ("getenv", self.uprobe_getenv, self.uprobe_getenv_ret),
        ]

        self.test_results = {}

        for symbol, fn, retfn in targets:
            kwargs = {"path": libguest,
                      "symbol": lib_syms[symbol],
                      "process_filter": "uprobes_test.sh"
                      }
            uprobes.uprobe(**kwargs)(fn)
            uprobes.uretprobe(**kwargs)(retfn)
            self.test_results[symbol] = {"entry": False, "return": False}

        self.test_results["executable"] = {"entry": False, "return": False}

        self.printf_offset = lib_syms["printf"]

        # By name, not by offset. printf calls vfprintf from inside libc, which
        # on PowerPC64 skips the first instructions.
        self.vfprintf_calls = []
        uprobes.uprobe(path="/uprobes_libc.so", symbol="vfprintf")(self.uprobe_vfprintf)
        uprobes.uretprobe(path="/uprobes_libc.so", symbol="vfprintf")(self.uprobe_vfprintf_ret)

        # Unregister test setup
        self.atoi_count = 0
        self.atol_count = 0

        # Test 1: Unregister by wrapper handle
        self.atoi_handle = uprobes.uprobe(
            path=libguest,
            symbol=lib_syms["atoi"],
            process_filter="uprobes_test.sh"
        )(self.on_atoi_enter)

        # Test 2: Unregister by name
        uprobes.uprobe(
            path=libguest,
            symbol=lib_syms["atol"],
            process_filter="uprobes_test.sh"
        )(self.on_atol_enter)

    def on_atoi_enter(self, pt_regs):
        self.atoi_count += 1
        self.logger.info(f"atoi called! count={self.atoi_count}")
        # Unregister using the handle
        uprobes.unregister(self.atoi_handle)

    def on_atol_enter(self, pt_regs):
        self.atol_count += 1
        self.logger.info(f"atol called! count={self.atol_count}")
        # Unregister using the function name string
        uprobes.unregister("on_atol_enter")

    def find_lib(self, lib_name):
        """
        Use the nm command to extract symbol addresses from libc.

        Args:
            lib_name: Name of the library file

        Returns:
            Path to the library file in the guest
            Dictionary mapping symbol names to their addresses
        """
        lib_host, lib_guest = self._lookup_lib(lib_name)
        return lib_guest, self._get_library_symbols(lib_host)

    @functools.lru_cache
    def _lookup_lib(self, lib_name):
        static_files = self.get_arg("conf")["static_files"]
        for f in static_files:
            if "host_path" in static_files[f]:
                dylibs = static_files[f]["host_path"]
                lib_path = glob(f"{dylibs}{lib_name}")
                if lib_path:
                    # host_lib follows the symlink so nm reads the real ELF, but
                    # the guest maps libc under the loader name it was matched by
                    # (e.g. ld-musl-arm.so.1). With penguin-tools that loader is a
                    # symlink to libc.so, so realpath()ing it would yield libc.so
                    # and the uprobe would target a path the guest never maps
                    # (musl's loader *is* libc, mapped under the ld-musl name).
                    host_lib = realpath(lib_path[0])
                    guest_lib = realpath(join(f, "..", basename(lib_path[0])))
                    return host_lib, guest_lib
        else:
            raise Exception(f"Could not find {lib_name} path in static files")

    @functools.lru_cache
    def _get_library_symbols(self, libc_path):
        """
        Use the nm command to extract symbol addresses from libc.

        Args:
            libc_path: Path to the libc library file

        Returns:
            Dictionary mapping symbol names to their addresses
        """
        from subprocess import check_output, CalledProcessError, PIPE

        self.logger.info(f"Extracting symbols from {libc_path}")
        try:
            # Run nm command to get all symbols
            # -D: Display dynamic symbols instead of normal symbols
            # --defined-only: Display only defined symbols
            # -n: Sort numerically by address
            output = check_output(['nm', '-D', '--defined-only', '-n', libc_path],
                                  stderr=PIPE, universal_newlines=True)

            symbols = {}
            # Parse output lines, format is: "address type symbol"
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 3:  # address, type, symbol
                    addr = parts[0]
                    symbol_type = parts[1]
                    symbol_name = parts[2]

                    # Only include function symbols (type 'T' or 't')
                    if symbol_type.lower() == 't':
                        try:
                            # Convert hex address to integer
                            addr_int = int(addr, 16)
                            symbols[symbol_name] = addr_int
                        except ValueError:
                            continue

            self.logger.info(
                f"Extracted {len(symbols)} symbols from {libc_path}")
            return symbols
        except CalledProcessError as e:
            self.logger.error(f"Failed to run nm on {libc_path}: {e}")
            if e.stderr:
                self.logger.error(f"stderr: {e.stderr}")
            return {}

    def uprobe_vfprintf(self, pt_regs):
        call = [pt_regs.get_arg(0), None, None]
        self.vfprintf_calls.append(call)
        call[1] = yield from mem.read_str(pt_regs.get_arg(1))

    def uprobe_vfprintf_ret(self, pt_regs):
        for call in reversed(self.vfprintf_calls):
            if call[2] is None:
                call[2] = pt_regs.retval
                break

    def check_vfprintf(self):
        """Each kind of call is seen once, with its arguments and return value."""
        want = {
            "from libc": ("Hello from uprobe_test %d %d %d %d %d %d %d %d %d %d %d\n",
                          len("Hello from uprobe_test 0 1 2 3 4 5 6 7 8 9 10\n")),
            "from the program": ("Direct call %d\n", len("Direct call 42\n")),
        }
        calls = [(fmt, ret) for _, fmt, ret in self.vfprintf_calls]
        same_stream = len({stream for stream, _, _ in self.vfprintf_calls}) == 1
        with open(join(self.outdir, "uprobe_vfprintf_test.txt"), "w") as f:
            for name, call in want.items():
                ok = same_stream and calls.count(call) == 1
                f.write(f"vfprintf called {name}: {'passed' if ok else 'FAILED'}\n")
            f.write(f"exactly two calls: {'passed' if len(calls) == 2 else 'FAILED'}\n")
            f.write(f"calls: {self.vfprintf_calls}\n")

    def uprobe_strncmp(self, pt_regs):
        a, b, c = pt_regs.get_args(3)
        av = yield from mem.read_str(a)
        bv = yield from mem.read_str(b)
        expected_str = "Hello from uprobe_test\n"
        if expected_str == av and expected_str == bv:
            self.logger.info(f"strncmp:({av.encode()}, {bv.encode()}, '{c}')")
            self.test_results["strncmp"]["entry"] = True
            self.uprobe_strncmp_val = av
            # Write test result to file
            with open(join(self.outdir, "uprobe_strncmp_test.txt"), "w") as f:
                f.write(
                    f"strncmp entry test passed: compared '{av}' to '{bv}' with length {c}\n")
        else:
            self.uprobe_strncmp_val = None

    def uprobe_strncmp_ret(self, pt_regs):
        if self.uprobe_strncmp_val == "Hello from uprobe_test\n":
            retval = pt_regs.retval
            self.logger.info(f"strncmp return value: {retval}")
            self.test_results["strncmp"]["return"] = True
            # strncmp should return 0 for identical strings
            assert retval == 0, f"Expected strncmp to return 0 for identical strings, got {retval}"

            self.test_results["strncmp"]["return"] = True

            # Append to test result file
            with open(join(self.outdir, "uprobe_strncmp_test.txt"), "a") as f:
                f.write(f"strncmp return test passed: return value {retval}\n")
        if False:
            yield

    def uprobe_printf(self, pt_regs):
        format_str_ptr = pt_regs.get_arg(0)
        format_str = yield from mem.read_str(format_str_ptr)
        self.logger.info(f"printf format string: {format_str}")

        if format_str.startswith("Hello from uprobe_test"):
            m = yield from osi.get_mappings()
            pc = pt_regs.pc

            # Get the mapping associated with printf
            pc_mapping = m.get_mapping_by_addr(pc)

            # look up the first mapping with that name
            first_mapping_addr = m.get_mappings_by_name(pc_mapping.name)[
                0].start

            # Calculate offset
            offset = pc - first_mapping_addr
            assert offset == self.printf_offset, f"Expected offset {self.printf_offset}, got {offset}"

            args_raw = yield from pt_regs.get_args_portal(12)

            # Check for arguments and mask as int
            args = [i & 0xffffffff for i in args_raw[1:]]
            expected_args = list(range(11))
            assert args == expected_args, f"Expected args {expected_args}, got {args}"

            self.test_results["printf"]["entry"] = True
            self.uprobe_printf_val = True

            # Write test result to file
            with open(join(self.outdir, "uprobe_printf_test.txt"), "w") as f:
                f.write(
                    f"printf entry test passed: format '{format_str}' with args {args}\n")
        else:
            self.uprobe_printf_val = False

    def uprobe_printf_ret(self, pt_regs):
        if self.uprobe_printf_val:
            retval = pt_regs.retval
            self.logger.info(f"printf return value: {retval}")

            # printf should return the number of characters printed
            expected_len = len(
                "Hello from uprobe_test 0 1 2 3 4 5 6 7 8 9 10\n")
            assert retval == expected_len, f"Expected printf to return {expected_len}, got {retval}"

            self.test_results["printf"]["return"] = True

            # Append to test result file
            with open(join(self.outdir, "uprobe_printf_test.txt"), "a") as f:
                f.write(
                    f"printf return test passed: printed {retval} characters\n")
            if False:
                yield

    def uprobe_fopen(self, pt_regs):
        path_ptr, mode_ptr = pt_regs.get_args(2)
        path = yield from mem.read_str(path_ptr)
        mode = yield from mem.read_str(mode_ptr)

        self.logger.info(f"fopen: path={path}, mode={mode}")

        expected_path = "/proc/self/cmdline"
        expected_mode = "r"
        assert path == expected_path, f"Expected path '{expected_path}', got '{path}'"
        assert mode == expected_mode, f"Expected mode '{expected_mode}', got '{mode}'"

        self.test_results["fopen"]["entry"] = True

        # Write test result to file
        with open(join(self.outdir, "uprobe_fopen_test.txt"), "w") as f:
            f.write(
                f"fopen entry test passed: opening '{path}' with mode '{mode}'\n")

    def uprobe_fopen_ret(self, pt_regs):
        retval = pt_regs.get_retval()
        self.logger.info(f"fopen return value (file descriptor): {retval:#x}")

        # fopen should return a non-null pointer for a valid file
        assert retval != 0, "Expected fopen to return a non-null pointer"

        self.test_results["fopen"]["return"] = True

        # Append to test result file
        with open(join(self.outdir, "uprobe_fopen_test.txt"), "a") as f:
            f.write(
                f"fopen return test passed: got file descriptor {retval:#x}\n")
        if False:
            yield

    def uprobe_getenv(self, pt_regs):
        name_ptr = pt_regs.get_arg(0)
        name = yield from mem.read_str(name_ptr)
        expected_name = "PROJ_NAME"
        self.last_name = name
        if name == expected_name:
            self.logger.info(f"getenv: name={name}")
            self.test_results["getenv"]["entry"] = True

            # Write test result to file
            with open(join(self.outdir, "uprobe_getenv_test.txt"), "w") as f:
                f.write(
                    f"getenv entry test passed: looking up env var '{name}'\n")

    def uprobe_getenv_ret(self, pt_regs):
        retval = pt_regs.get_retval()

        if retval != 0 and self.last_name == "PROJ_NAME":
            env_value = yield from mem.read_str(retval)
            self.logger.info(f"getenv return value: {env_value}")

            # For the test_target configuration, PROJ_NAME should be "test_target"
            expected_value = "test_target"
            assert env_value == expected_value, f"Expected env value '{expected_value}', got '{env_value}'"
            self.test_results["getenv"]["return"] = True

            # Append to test result file
            with open(join(self.outdir, "uprobe_getenv_test.txt"), "a") as f:
                if retval != 0:
                    env_value = yield from mem.read_str(retval)
                    f.write(
                        f"getenv return test passed: PROJ_NAME='{env_value}'\n")
                else:
                    f.write(
                        "getenv return test passed: PROJ_NAME not found (NULL)\n")

    def uninit(self):
        """Write a summary of all test results to a file when the plugin is unloaded"""
        self.check_vfprintf()
        with open(join(self.outdir, "uprobe_tests_summary.txt"), "w") as f:
            all_passed = True
            for func_name, results in self.test_results.items():
                entry_result = "PASSED" if results["entry"] else "FAILED"
                return_result = "PASSED" if results["return"] else "FAILED"

                f.write(f"{func_name}:\n")
                f.write(f"  entry: {entry_result}\n")
                f.write(f"  return: {return_result}\n")

                if not results["entry"] or not results["return"]:
                    all_passed = False

            if all_passed:
                f.write("\nAll uprobe tests PASSED!\n")
            else:
                f.write("\nSome uprobe tests FAILED!\n")

        # Write unregister test results
        with open(join(self.outdir, "uprobe_unregister_test.txt"), "w") as f:
            if self.atoi_count == 1:
                f.write(f"atoi count: {self.atoi_count} (PASSED)\n")
            else:
                f.write(f"atoi count: {self.atoi_count} (FAILED)\n")

            if self.atol_count == 1:
                f.write(f"atol count: {self.atol_count} (PASSED)\n")
            else:
                f.write(f"atol count: {self.atol_count} (FAILED)\n")

    @plugins.uprobes.uprobe(
        path="/test_executable",
        symbol="test_add",
        on_enter=True,
        on_return=False,
    )
    def uprobe_executable_enter(self, pt_regs):
        x, y = pt_regs.get_args(2)
        expected_args = (3, 5)
        self.logger.info(f"/test_executable called with args: {(x, y)}")
        assert (
            x, y) == expected_args, f"Expected args {expected_args}, got {(x, y)}"
        self.test_results["executable"]["entry"] = True
        with open(join(self.outdir, "uprobe_executable_test.txt"), "a") as f:
            f.write(
                f"executable entry test passed: test_add({x}, {y}) called\n")

    @plugins.uprobes.uprobe(
        path="/test_executable",
        symbol="test_add",
        on_enter=False,
        on_return=True,
    )
    def uprobe_executable_return(self, pt_regs):
        retval = pt_regs.get_retval()
        expected_retval = 8
        self.logger.info(f"/test_executable test_add returned {retval}")
        assert retval == expected_retval, f"Expected return value {expected_retval}, got {retval}"
        self.test_results["executable"]["return"] = True
        with open(join(self.outdir, "uprobe_executable_test.txt"), "a") as f:
            f.write(
                f"executable return test passed: test_add returned {retval}\n")
