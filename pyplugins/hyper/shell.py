"""
Shell Coverage Plugin
=====================

This module implements the Shell Coverage (BBCov) plugin for the Penguin hypervisor environment.
It tracks shell script execution coverage, traces, and environment variable usage by listening to
hypercall events from the guest. The plugin writes coverage, trace, and environment information
to CSV files for later analysis.

Usage
-----

The plugin is loaded by the Penguin framework and responds to "igloo_shell" events.

Output Files
------------

- ``shell_cov.csv``: Coverage data (filename, line number, pid)
- ``shell_cov_trace.csv``: Trace data (filename:lineno, contents)
- ``shell_env.csv``: Environment variable data (filename, lineno, pid, envs)

Arguments
---------

- ``outdir``: Output directory for generated CSV files.
- ``fs``: Path to the tar archive containing the filesystem.
- ``verbose``: If set, enables debug logging.

Classes
-------

- BBCov: Main plugin class for handling shell coverage and environment logging.

"""

from os.path import join

from penguin import plugins, Plugin
from typing import Any, Optional

HC_CMD_LOG_LINENO = 0
HC_CMD_LOG_ENV_ARGS = 1

outfile_cov = "shell_cov.csv"
outfile_trace = "shell_cov_trace.csv"
outfile_env = "shell_env.csv"


class BBCov(Plugin):
    """
    BBCov is a plugin that logs shell script coverage, traces, and environment variable usage.

    **Arguments:**
    - `outdir` (str): Output directory for generated CSV files.
    - `fs` (str): Path to the tar archive containing the filesystem.
    - `verbose` (bool): Enables debug logging if True.
    """

    def __init__(self, panda: Any) -> None:
        """
        Initialize the BBCov plugin.

        - Sets up output files for coverage, trace, and environment data.
        - Loads the filesystem tar archive.
        - Subscribes to the "igloo_shell" event.

        **Parameters:**
        - `panda` (Any): The PANDA instance.

        **Returns:** None
        """
        self.panda = panda
        self.outdir = self.get_arg("outdir")
        self.fs_tar = self.get_arg("fs")
        self.fs_missing_files = set()

        self.read_scripts = {}  # filename -> contents
        self.last_line = None

        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        # initialize outfiles:
        with open(join(self.outdir, outfile_cov), "w") as f:
            f.write("filename,lineno,pid\n")

        with open(join(self.outdir, outfile_trace), "w") as f:
            f.write("filename:lineno,contents\n")

        with open(join(self.outdir, outfile_env), "w") as f:
            f.write("filename,lineno,pid,envs\n")

        self.seen_unknown = set()
        plugins.subscribe(plugins.Events, "igloo_shell", self.igloo_shell_cb)

    def igloo_shell_cb(self, cpu: Any, hc_type: int, argptr: int, length: int) -> None:
        """
        Callback for handling igloo_shell hypercall events.

        **Parameters:**
        - `cpu` (Any): The CPU object.
        - `hc_type` (int): Hypercall type.
        - `argptr` (int): Pointer to arguments in guest memory.
        - `length` (int): Number of arguments.

        **Returns:** None
        """
        hc_type = hc_type & 0xFFFFFFFF
        length = length & 0xFFFFFFFF

        # These events arrive over the portalcall transport, so guest memory
        # must be read with the yielding plugins.mem API (this callback is a
        # generator). A synchronous panda read here returns nothing.
        try:
            argv = yield from plugins.mem.read_ptrlist(argptr, length)
        except ValueError:
            argv = []

        if hc_type == HC_CMD_LOG_LINENO:
            yield from self.log_line_no(cpu, argv)
            return
        elif hc_type == HC_CMD_LOG_ENV_ARGS:
            yield from self.log_env_args(cpu, argv)
            return

        if hc_type not in self.seen_unknown:
            self.seen_unknown.add(hc_type)
            self.logger.debug(f"Shell: unknown hc_type : {hc_type:x}")

    def log_line_no(self, cpu: Any, argv: list) -> None:
        """
        Log coverage information for a shell script line.

        **Parameters:**
        - `cpu` (Any): The CPU object.
        - `argv` (list): List of argument pointers.

        **Returns:** None
        """
        if len(argv) != 3:
            self.logger.warning(f"Invalid argv in log_line_no: {argv}")
            return
        file_str_ptr, lineno_ptr, pid_ptr = argv

        # Shell-coverage scoping happens in the guest: busybox suppresses these
        # hypercalls when IGLOO_NO_SHELL_COV is set (Penguin's infrastructure),
        # so everything reaching here is already firmware-under-analysis.
        pid = yield from self.try_read_int(cpu, pid_ptr)
        filename = yield from self.try_read_string(cpu, file_str_ptr)
        if filename is None:
            filename = f"[error reading guest memory at {file_str_ptr:#x}]"
        lineno = yield from self.try_read_int(cpu, lineno_ptr)

        line = self.script_line(filename, lineno)

        # If we get here and still have a last line, we need to dump it
        self.flush_last_line()

        if line:
            self.last_line = (filename, lineno, line)
        else:
            self.last_line = None

        with open(join(self.outdir, outfile_cov), "a") as f:
            f.write(f"{filename},{lineno},{pid}\n")

    def script_line(self, filename: Optional[str], lineno: Any) -> Optional[str]:
        """
        Return line ``lineno`` (1-based) of guest script ``filename``, read from
        the static filesystem, or None if it cannot be found.

        Busybox reports placeholders such as ``[in-memory string]`` or
        ``[broken /proc/self/fd symlink]`` when it has no path for the script;
        those are never looked up.
        """
        if not filename or filename.startswith("[") or not isinstance(lineno, int):
            return None
        if lineno < 1:
            return None

        # Populate read_scripts or fs_missing_files with this script
        if filename not in self.read_scripts and filename not in self.fs_missing_files:
            f = plugins.static_fs.open(filename)
            if f:
                try:
                    self.read_scripts[filename] = (
                        f.read().decode("latin-1", errors="replace").splitlines()
                    )
                finally:
                    f.close()
            else:
                self.fs_missing_files.add(filename)

        try:
            return self.read_scripts[filename][lineno - 1]
        except (KeyError, IndexError):
            return None

    def flush_last_line(self) -> None:
        """
        Write the pending trace line, if any, to ``shell_cov_trace.csv``.

        A line is held back until the next event so that, if the next event is
        the environment report for the same line, it can be written with its
        variable values filled in. Whatever is still pending is written here.
        """
        if self.last_line is None:
            return
        old_filename, old_lineno, old_line = self.last_line
        self.last_line = None
        with open(join(self.outdir, outfile_trace), "a") as f:
            f.write(f"{old_filename}:{old_lineno},{old_line}\n")

    def uninit(self) -> None:
        """
        Write the last executed line to the trace; otherwise it is only written
        when another line runs, so the final line of a run was always dropped.
        """
        self.flush_last_line()

    def log_env_args(self, cpu: Any, argv: list) -> None:
        """
        Log environment variable information for a shell script line.

        **Parameters:**
        - `cpu` (Any): The CPU object.
        - `argv` (list): List of argument pointers.

        **Returns:** None
        """
        if len(argv) != 6:
            self.logger.warning(f"Invalid argv in log_env_args: {argv}")
            return
        file_str_ptr, lineno_ptr, pid_ptr, envs_ptr, env_vals_ptr, envs_count_ptr = argv

        # Scoped in the guest by busybox (see log_line_no).
        pid = yield from self.try_read_int(cpu, pid_ptr)
        filename = yield from self.try_read_string(cpu, file_str_ptr)
        if filename is None:
            filename = f"[error reading guest memory at {file_str_ptr:#x}]"
        lineno = yield from self.try_read_int(cpu, lineno_ptr)

        try:
            envs_count = yield from plugins.mem.read_int(envs_count_ptr)

            env_str_ptrs = yield from plugins.mem.read_ptrlist(
                envs_ptr, envs_count
            )
            env_vals_ptrs = yield from plugins.mem.read_ptrlist(
                env_vals_ptr, envs_count
            )

            env_names = []
            for ptr in env_str_ptrs:
                env_names.append((yield from self.try_read_string(cpu, ptr)))
            env_vals = []
            for ptr in env_vals_ptrs:
                env_vals.append((yield from self.try_read_string(cpu, ptr)))

            envs = list(zip(env_names, env_vals))
        except ValueError:
            envs = []

        if self.last_line is not None:
            # If we just got env info for the last line, let's write it out with data now
            if (
                self.last_line[2]
                and self.last_line[0] == filename
                and self.last_line[1] == lineno
            ):
                line = self.last_line[2]

                # We want to replace "$anything" with "$anything(=VALUE)" for each env
                for varname, val in envs:
                    if val is None:
                        val = "UNSET"
                    line = line.replace(f"${varname}", f"$({varname}=>{val})")
                    line = line.replace(
                        f"${{{varname}}}", f"${{{varname}=>{val}}}")

                self.last_line = None
                with open(join(self.outdir, outfile_trace), "a") as f:
                    f.write(f"{filename}:{lineno},{line}\n")

        with open(join(self.outdir, outfile_env), "a") as f:
            f.write(f"{filename},{lineno},{pid},{envs}\n")

    def try_read_string(self, cpu: Any, ptr: int) -> Optional[str]:
        """
        Attempt to read a string from guest memory.

        **Parameters:**
        - `cpu` (Any): The CPU object.
        - `ptr` (int): Pointer to the string in guest memory.

        **Returns:**
        - `Optional[str]`: The string read, or None if not available.
        """
        if ptr == 0:
            return None

        try:
            return (yield from plugins.mem.read_str(ptr))
        except ValueError:
            return "[virtual mem read fail]"

    def try_read_int(self, cpu: Any, ptr: int) -> Optional[int]:
        """
        Attempt to read an integer from guest memory.

        **Parameters:**
        - `cpu` (Any): The CPU object.
        - `ptr` (int): Pointer to the integer in guest memory.

        **Returns:**
        - `Optional[int]`: The integer read, or None if not available.
        """
        if ptr == 0:
            return None

        try:
            return (yield from plugins.mem.read_int(ptr))
        except ValueError:
            return "[virtual mem read fail]"
