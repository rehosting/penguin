"""
penguin.manager
===============

Management utilities for running and scoring Penguin emulation experiments.

This module provides functions and classes for calculating experiment scores,
handling subprocess execution and timeouts, and managing Panda emulation runs.

Functions
---------
- calculate_score

Classes
-------
- PandaRunner
"""
import contextlib
import csv
import os
import signal
import subprocess
import sys
import threading
import time
from penguin import getColoredLogger
from .common import (yaml, CoreLoader, END_ERROR_FILE, END_REASON_FILE, HANDLER_ERRORS_FILE, SIGUSR1_DEPRECATED,
                     read_end_error, read_end_reason, record_end)
from .run_summary import guest_setup_failure, load_crash_records, scan_console

logger = getColoredLogger("penguin.manager.calculate_score")

# The three coverage categories (processes_run, modules_loaded, blocks_covered)
# come from coverage.csv. Nothing in this version writes it (the coverage
# plugin is a compat stub), so they are reported only when the file exists:
# a 0 for a measurement that never happened reads as a real result.
COVERAGE_CATEGORIES: tuple[str, ...] = ("processes_run", "modules_loaded", "blocks_covered")

SCORE_CATEGORIES: list[str] = [
    "execs",
    "bound_sockets",
    "devices_accessed",
    "processes_run",
    "modules_loaded",
    "blocks_covered",
    "nopanic",
    "script_lines_covered",
    "blocked_signals",
    "crashes",
]


def calculate_score(result_dir: str, have_console: bool = True,
                    end_reason: str | None = None) -> dict[str, int]:
    """
    Return a dict of the distinct metrics we care about name: value.

    This function loads experiment results and computes a score based on
    various health and coverage metrics. It handles missing or corrupt files
    gracefully by logging warnings. A category that nothing measured is left
    out rather than scored 0, which leaves the total unchanged:

    - ``execs``, ``bound_sockets``, ``devices_accessed`` without a usable
      ``health_final.yaml`` (health plugin);
    - ``script_lines_covered`` without a readable ``shell_cov.csv`` (shell
      plugin);
    - the coverage categories (:data:`COVERAGE_CATEGORIES`) without
      ``coverage.csv``;
    - ``crashes`` without a usable ``crashes.yaml`` (crash reporter);
    - ``nopanic`` when the firmware's init never ran (``end_reason``
      ``setup_error`` or ``emulator_error``) and no panic was seen.

    :param result_dir: Directory containing experiment results.
    :param have_console: Whether console output is available.
    :param end_reason: How the emulation ended, if known.
    :return: Dictionary of score metrics.
    :raises RuntimeError: If the critical .ran file is missing, indicating a failed run.
    """
    # FAIL FAST: This is a critical failure. If .ran isn't there, the results are invalid.
    if not os.path.isfile(os.path.join(result_dir, ".ran")):
        logger.error(
            f"calculate_score: {result_dir} does not have a .ran file - run likely failed."
        )
        return {}

    # None: not measured, so the category is left out of the result.
    config = {}
    health_data = None
    shell_cov = None
    coverage = None  # (processes_run, modules_loaded, blocks_covered) when measured
    blocked_signals = 0

    # Consistently use try/except for all file parsing.
    # --- Load core_config.yaml ---
    try:
        with open(os.path.join(result_dir, "core_config.yaml")) as f:
            # core_config.yaml is written with CoreDumper (YAML 1.2: octal modes
            # 0o..., hex addresses 0x...); read it with the matching 1.2 loader
            # so those parse back as ints (safe_load/1.1 mangles 0o755 to a str).
            config = yaml.load(f, Loader=CoreLoader) or {}  # dict even if empty
    except FileNotFoundError:
        logger.warning(f"Config file not found in {result_dir}. Cannot determine blocked signals.")
    except yaml.YAMLError as e:
        logger.error(f"Error parsing core_config.yaml in {result_dir}: {e}")

    # --- System Health: execs, sockets, devices ---
    try:
        with open(os.path.join(result_dir, "health_final.yaml")) as f:
            health_data = yaml.safe_load(f)
        if not isinstance(health_data, dict):
            logger.warning(f"{result_dir}/health_final.yaml is empty or malformed - no health scores.")
            health_data = None
    except FileNotFoundError:
        logger.warning(f"{result_dir}/health_final.yaml not found - no health scores.")
    except yaml.YAMLError as e:
        logger.error(f"Error parsing health_final.yaml in {result_dir}: {e}")

    # --- Panic or not (nopanic) ---
    # nopanic is 0 for a kernel panic or for init exiting (both stop the
    # guest), and stays 1 when the console could not be checked. The summary
    # reports the two apart and that last case as null (see scan_console).
    console_log_path = os.path.join(result_dir, "console.log")
    panic, init_exit = scan_console(result_dir, have_console)
    if not have_console:
        logger.warning("This run has no serial console log - cannot check for kernel panic.")
    elif not os.path.exists(console_log_path):
        logger.warning(f"{console_log_path} not found - cannot check for kernel panic.")
    if panic:
        logger.error(f"Kernel panic in {console_log_path}")
    if init_exit:
        logger.error(
            f"init (PID 1) exited with exitcode={init_exit}, which stopped the kernel. "
            "This is a userspace exit, not a kernel fault: the init binary may be wrong "
            "(see \"When to change init\" in docs/playbook.md).")

    # --- Userland crashes (crashes.yaml from the crashes plugin) ---
    # De-duplicated records, not total deliveries: a crash-looping service
    # counts once per unique (proc, signal, pc). With no usable report (the
    # reporter was off, or its file is empty or unparseable) nothing measured
    # crashes, so the category is left out, like the coverage categories,
    # rather than scored 0.
    crash_records = load_crash_records(result_dir)
    crashes_score = {"crashes": -len(crash_records)} if crash_records is not None else {}

    # --- Shell coverage ---
    shell_cov_path = os.path.join(result_dir, "shell_cov.csv")
    if os.path.isfile(shell_cov_path):
        try:
            with open(shell_cov_path) as f:
                shell_cov = max(len(f.readlines()) - 1, 0)  # minus the header
        except IOError as e:
            logger.error(f"Could not read {shell_cov_path}: {e}")

    # --- Coverage: processes, modules, blocks ---
    coverage_csv_path = os.path.join(result_dir, "coverage.csv")
    if os.path.isfile(coverage_csv_path):
        try:
            with open(coverage_csv_path, newline="") as f:
                reader = csv.reader(f)
                processes, modules, module_offset_pairs = set(), set(), set()
                for i, row in enumerate(reader):
                    # Handle malformed CSV rows gracefully.
                    if len(row) == 3:
                        process, module, offset = row
                        processes.add(process)
                        modules.add(module)
                        module_offset_pairs.add((module, offset))
                    else:
                        logger.warning(f"Skipping malformed row {i+1} in {coverage_csv_path}: {row}")
            coverage = (len(processes), len(modules), len(module_offset_pairs))
        except (IOError, csv.Error) as e:
            logger.error(f"Could not read or parse {coverage_csv_path}: {e}")

    if config:
        blocked_signals = -len(config.get("blocked_signals", []))

    if panic or init_exit:
        nopanic = {"nopanic": 0}
    elif end_reason in ("setup_error", "emulator_error"):
        nopanic = {}   # no firmware ran, so none could have panicked
    else:
        nopanic = {"nopanic": 1}

    score = {
        **({
            "execs": health_data.get("nexecs", 0),
            "bound_sockets": health_data.get("nbound_sockets", 0),
            "devices_accessed": health_data.get("nuniquedevs", 0),
        } if health_data is not None else {}),
        **(dict(zip(COVERAGE_CATEGORIES, coverage)) if coverage is not None else {}),
        **({"script_lines_covered": shell_cov} if shell_cov is not None else {}),
        **nopanic,
        "blocked_signals": blocked_signals,  # Negative because we want to minimize!
        **crashes_score,  # Negative because we want to minimize!
    }

    for k in score.keys():
        if k not in SCORE_CATEGORIES:
            raise ValueError(f"BUG: score type {k} is unknown")
    return score


def _signal_pid(pid: int, sig: int) -> bool:
    try:
        os.kill(pid, sig)
        return True
    except ProcessLookupError:
        return False


def _kill_group(pid: int) -> bool:
    """SIGKILL the emulation child's process group (its session: the child
    calls setsid, so the group id is its pid), helpers included."""
    try:
        os.killpg(pid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False


#: Blocked in an emulation child from its first instruction; penguin_run
#: installs handlers that keep a stop request until QEMU is up, then unblocks.
CHILD_DEFERRED_SIGNALS = frozenset({signal.SIGTERM, signal.SIGUSR1})

#: Exit status of ``penguin run`` for a run stopped by a signal, the usual
#: 128 + signal number. SIGUSR1 is a deprecated alias for SIGTERM.
STOP_EXIT_CODES = {
    "sigterm": 128 + signal.SIGTERM,
    "sigusr1": 128 + signal.SIGTERM,
    "sigint": 128 + signal.SIGINT,
}


def stop_exit_code(end_reason) -> int | None:
    """The exit status for a run that ended this way, or None for 0."""
    return STOP_EXIT_CODES.get(end_reason)


class EmulationFailed(RuntimeError):
    """An emulation that left no results. ``end_reason`` says how it ended."""

    def __init__(self, message: str, end_reason: str | None) -> None:
        super().__init__(message)
        self.end_reason = end_reason


class GracefulStop:
    """
    Process-wide SIGTERM / SIGINT handling for ``penguin run`` and ``penguin compose``.

    ``docker stop`` / ``penguin down`` send SIGTERM to the container's main
    process, which is this one (PID 1, so without a handler the signal is
    ignored and the container is killed when the grace period ends). Ctrl+C
    sends SIGINT to it. The handler must be installed from the main thread,
    before any preparation starts, and must cover every emulation child the
    process runs: compose starts one per device from worker threads.

    - Emulation children running: each gets SIGTERM, to its own pid only.
      QEMU handles it by shutting down; the run then unloads its plugins
      (writing the final result files) and exits. This works under TCG and
      KVM. The helpers a child started (vsock bridge, VPN, gateways) are not
      signalled; the child stops them after its plugins unload. The process
      then finishes normally.
    - No emulation started yet (config checks, image generation): there are
      no results to keep, so the process exits at once (SystemExit 143 for
      SIGTERM, KeyboardInterrupt for SIGINT) instead of waiting out the
      grace period.
    - Emulations already finished (scoring, summary): SIGTERM lets the
      process finish; SIGINT interrupts it as usual.
    - A second Ctrl+C SIGKILLs every running child's process group. A repeated
      SIGTERM does not escalate.
    - SIGUSR1 is a deprecated alias for SIGTERM: it does the same, and logs a
      warning. (It used to go to the emulation process, where it works only
      under TCG: under KVM QEMU uses SIGUSR1 itself.)

    The first stop signal is kept in :attr:`stop_signal`; :attr:`exit_code`
    is the status ``penguin run`` exits with afterwards (143 for SIGTERM and
    SIGUSR1, 130 for Ctrl+C), also when the results were written.

    Children registered after the stop request get SIGTERM straight away, and
    :meth:`check_not_stopped` keeps new ones from starting. Start children
    with :meth:`spawn`: a SIGTERM that arrives after the child exists but
    before it is registered then counts as "emulation running" and the child
    is stopped when it registers, instead of the process exiting and leaving
    the child (in its own session) running.
    """

    def __init__(self) -> None:
        self.logger = getColoredLogger("penguin.run_manager")
        # Re-entrant: the handler runs on the main thread, possibly while that
        # thread is inside register()/unregister().
        self._lock = threading.RLock()
        self._children: set = set()
        self._spawning = 0
        self.requested = False
        self.stop_signal = None
        self._sigints = 0
        self._started = False
        self.installed = False

    def install(self) -> bool:
        """Install the SIGTERM, SIGINT and SIGUSR1 handlers. Must be called from the main thread."""
        try:
            for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR1):
                signal.signal(sig, self._handler)
        except ValueError:
            return self.installed
        self.installed = True
        return True

    @property
    def exit_code(self) -> int | None:
        """128 + the signal for a stopped run (SIGUSR1 counts as SIGTERM), else None."""
        if self.stop_signal is None:
            return None
        return stop_exit_code(signal.Signals(self.stop_signal).name.lower())

    def _handler(self, signum, frame) -> None:
        if self.stop_signal is None:
            self.stop_signal = signum
        try:
            self._handle(signum)
        finally:
            if signum == signal.SIGUSR1:
                # After the children were told (or the exit was raised).
                self.logger.warning(SIGUSR1_DEPRECATED)

    def _handle(self, signum) -> None:
        # Signals first, logging after: a log write that is interrupted or
        # fails must not keep the children from being told.
        with self._lock:
            children = list(self._children)
            started = self._started
            spawning = self._spawning
        if signum == signal.SIGINT:
            self._sigints += 1
            if self._sigints > 1 and children:
                for pid in children:
                    _kill_group(pid)
                self.logger.error("Second Ctrl+C: killed the emulation(s); final result files are lost")
                return
            if not (children or spawning):
                # Nothing to stop gracefully: interrupt as usual.
                raise KeyboardInterrupt
        repeated = self.requested
        self.requested = True
        if children or spawning:
            if repeated:
                self.logger.warning(f"{signal.Signals(signum).name} received again; graceful stop already requested"
                                    + (" (Ctrl+C again to kill)" if signum == signal.SIGINT else ""))
                return
            for pid in children:
                _signal_pid(pid, signal.SIGTERM)
            if children:
                self.logger.warning(
                    f"{signal.Signals(signum).name} received, stopping {len(children)} emulation(s) gracefully "
                    "(plugins unload, results are written"
                    + ("; Ctrl+C again to kill" if signum == signal.SIGINT else "") + ")")
            if spawning:
                self.logger.warning(
                    f"{signal.Signals(signum).name} received while an emulation is starting; it will be "
                    "stopped gracefully once started")
            return
        name = signal.Signals(signum).name
        if not started:
            self.logger.warning(f"{name} received before the emulation started; exiting")
            raise SystemExit(128 + signal.SIGTERM)
        self.logger.warning(f"{name} received after the emulation ended; finishing up")

    def check_not_stopped(self) -> None:
        """Raise if a stop was requested, so no new emulation starts."""
        if self.requested:
            reason = signal.Signals(self.stop_signal).name.lower() if self.stop_signal else None
            raise EmulationFailed(
                "Stop requested before this emulation started; not starting it", reason)

    @contextlib.contextmanager
    def spawning(self):
        """Wrap spawning an emulation child and :meth:`register`-ing it."""
        with self._lock:
            self._spawning += 1
        try:
            yield
        finally:
            with self._lock:
                self._spawning -= 1

    def spawn(self, cmd, **kwargs) -> subprocess.Popen:
        """Start an emulation child in its own session and register it.

        The child starts with :data:`CHILD_DEFERRED_SIGNALS` blocked (the
        calling thread's signal mask is inherited), so a stop sent while it is
        still starting up stays pending rather than killing it. penguin_run
        then holds the request until QEMU is up (common.EmulationStop).
        """
        with self.spawning():
            old = signal.pthread_sigmask(signal.SIG_BLOCK, CHILD_DEFERRED_SIGNALS)
            try:
                p = subprocess.Popen(cmd, start_new_session=True, **kwargs)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old)
            self.register(p)
        return p

    def register(self, p: subprocess.Popen) -> None:
        with self._lock:
            self._children.add(p.pid)
            self._started = True
        if self.requested:
            # The request came between check_not_stopped() and the spawn.
            _signal_pid(p.pid, signal.SIGTERM)

    def unregister(self, p: subprocess.Popen) -> None:
        with self._lock:
            self._children.discard(p.pid)


#: The one instance per process. ``penguin run`` and ``penguin compose``
#: install it on the main thread before preparing anything.
GRACEFUL_STOP = GracefulStop()


class PandaRunner:
    """
    Wrapper class for running penguin_run in a subprocess.

    This class manages subprocess execution, timeouts, and signal handling
    to ensure robust experiment runs even in the presence of crashes or hangs.
    """

    def __init__(self) -> None:
        """
        Initialize the PandaRunner.
        """
        self.logger = getColoredLogger("penguin.run_manager")

    def run(
        self,
        conf_yaml: str,
        proj_dir: str,
        out_dir: str,
        init: str | None = None,
        timeout: int | None = None,
        show_output: bool = False,
        verbose: bool = False,
        resolved_kernel: str | None = None,
        extra_env: dict | None = None,
    ) -> str:
        """
        Run the penguin emulation experiment in a subprocess.

        Returns how the emulation ended (see ``end_reason`` in
        :mod:`penguin.run_summary`), also kept in :attr:`end_reason` when the
        run raises. :attr:`error` says what went wrong if the run failed.

        :param conf_yaml: Path to configuration YAML file.
        :type conf_yaml: str
        :param proj_dir: Project directory.
        :type proj_dir: str
        :param out_dir: Output directory.
        :type out_dir: str
        :param init: Optional init script.
        :type init: str or None
        :param timeout: Optional timeout in seconds.
        :type timeout: int or None
        :param show_output: Whether to show output.
        :type show_output: bool
        :param verbose: Whether to enable verbose output.
        :type verbose: bool
        :param resolved_kernel: Optional resolved kernel path.
        :type resolved_kernel: str or None

        :raises EmulationFailed: If the run left no results.
        """
        self.end_reason = None
        self.error = None
        # If init or timeout are set they override config
        # penguin_run will run panda directly which might exit (or crash/hang)
        # and definitely will close stdout/stderr which will break subsequent
        # python prints.
        # So we run it in an isolated process through penguin.penguin_run
        # which is a wrapper to call that script with: run_config(config=argv[1], out=argv[2], qcows=argv[3])

        # The run stops itself at its timeout (core plugin). As a backstop, if
        # it is still running 2 minutes later it is asked to stop gracefully
        # (SIGTERM), and 2 minutes after that its process group is killed.
        # (This was `timeout -s SIGUSR1 -k 120`; the stop is now a SIGTERM to
        # the child alone, which QEMU handles under TCG and KVM, and timeout
        # would have signalled the whole group, helpers included.)
        timeout_s = timeout + 120 if timeout else None
        kill_after_s = 120

        # Qemu output goes into out_dir/../qemu_std{out,err}.txt

        # Python subprocess. No pipe (pipes can get full and deadlock the child!)
        assert os.path.isfile(conf_yaml), f"Config file {conf_yaml} not found"
        # Use sys.executable (the interpreter penguin is already running under),
        # not a bare "python3" resolved via PATH. penguin_run must import the
        # penguin package; a PATH-resolved "python3" can land on a different
        # interpreter that lacks it -- e.g. under Nix the console-script wrapper
        # prepends the bare interpreter's bin (no penguin on its path) ahead of
        # the packaged environment. sys.executable is the same interpreter that
        # imported penguin here, so the child always finds it (and this is
        # equally correct on the Docker image).
        cmd = [
            sys.executable,
            "-m",
            "penguin.penguin_run",
            proj_dir,
            conf_yaml,
            out_dir,
        ]

        # CLI arg parsing is gross. Sorry. We add init/None, timeout/None, show/noshow and optionally verbose at the end
        if init:
            cmd.append(init)
        else:
            cmd.append("None")

        if timeout:
            cmd.append(str(timeout))
        else:
            cmd.append("None")

        if show_output:
            cmd.append("show")
        else:
            cmd.append("noshow")

        if verbose:
            cmd.append("verbose")

        # Add resolved kernel if provided to avoid duplicate analysis
        if resolved_kernel:
            cmd.append("--resolved-kernel")
            cmd.append(resolved_kernel)

        start = time.time()
        popen_env = None
        if extra_env:
            popen_env = os.environ.copy()
            popen_env.update({k: str(v) for k, v in extra_env.items()})
        # A SIGTERM (docker stop, penguin down, a harness timeout) becomes a
        # graceful stop of the emulation child, which runs in its own session
        # and would otherwise be killed later without unloading plugins: every
        # result file written in a plugin's uninit (health_final.yaml,
        # env_missing.yaml, the final pseudofiles_failures.yaml, ...) would be
        # lost. The CLI installs the handler before preparation starts; this
        # covers other callers that run on the main thread.
        GRACEFUL_STOP.install()
        GRACEFUL_STOP.check_not_stopped()
        # The emulation process records why it ended here; drop one left by an
        # earlier run into the same directory.
        for name in (END_REASON_FILE, END_ERROR_FILE, HANDLER_ERRORS_FILE):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(out_dir, name))
        p = None
        backstop = False
        try:
            # Without stdout argument, the output will be printed to the console - great
            p = GRACEFUL_STOP.spawn(cmd, env=popen_env)
            try:
                p.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                self.logger.warning(
                    f"{conf_yaml} still running {timeout_s} s after start; stopping it gracefully")
                backstop = True
                _signal_pid(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=kill_after_s)
                except subprocess.TimeoutExpired:
                    self.logger.error(
                        f"{conf_yaml} did not stop within {kill_after_s} s; killing it")
                    _kill_group(p.pid)
                    p.wait()
        finally:
            if p is not None:
                GRACEFUL_STOP.unregister(p)

        elapsed = time.time() - start
        self.logger.info(f"Emulation finishes after {elapsed:.02f} seconds with return code {p.returncode if p else 'N/A'} for {conf_yaml}")
        self.end_reason, self.error = self._how_it_ended(out_dir, backstop, p.returncode)
        self.logger.info(f"Emulation end reason: {self.end_reason}")
        if self.error:
            self.logger.error(f"The run failed: {self.error}")

        ran_file = os.path.join(out_dir, ".ran")
        if not os.path.isfile(ran_file):
            self.logger.error(f"Missing .ran file with {conf_yaml}. This likely means the run was not successful.")
            raise EmulationFailed(
                self.error or f"Missing {out_dir}/.ran after run with config={conf_yaml} proj_dir={proj_dir}",
                self.end_reason)
        return self.end_reason

    @staticmethod
    def _how_it_ended(out_dir: str, backstop: bool, returncode: int) -> tuple[str, str | None]:
        """How the emulation ended, and the error if it failed. What this
        process did comes first (it signalled the child, which then cannot
        tell why QEMU shut down), then what the emulation process recorded (an
        error, its timeout, a stop signal sent to it directly, a plugin's
        shutdown request). With none of those, a process that did not get to
        unload its plugins died, and otherwise the guest ended by itself."""
        if GRACEFUL_STOP.stop_signal is not None:
            return signal.Signals(GRACEFUL_STOP.stop_signal).name.lower(), None
        if backstop:
            # Not a normal timeout: the emulation did not stop when it should.
            reason = "timeout_backstop"
            if returncode == 0 and os.path.isfile(os.path.join(out_dir, ".ran")):
                if error := read_end_error(out_dir):
                    return read_end_reason(out_dir), error
                # It did unload its plugins and end, only late: plugins that
                # take long to write their results, say. Those are complete.
                getColoredLogger("penguin.run_manager").warning(
                    "The emulation was still running 120 s after its timeout, but then ended with "
                    "complete results. A plugin that is slow to unload can cause this.")
                record_end(out_dir, reason, replace=True)
                return reason, None
            error = ("the emulation did not stop at its timeout and had to be "
                     + ("killed" if returncode == -signal.SIGKILL else "stopped with SIGTERM"))
            # It may have recorded its timeout, and then hung.
            for name in (END_REASON_FILE, END_ERROR_FILE):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(out_dir, name))
            record_end(out_dir, reason, error)
            return reason, error
        if reason := read_end_reason(out_dir):
            return reason, read_end_error(out_dir)
        if not os.path.isfile(os.path.join(out_dir, ".ran")):
            how = (f"was killed by signal {-returncode}" if returncode < 0
                   else f"exited with status {returncode}")
            reason = "emulator_error"
            error = (f"the emulation process {how} before the run completed; "
                     "see its output (qemu_stderr.txt if it is not in this log)")
        elif error := guest_setup_failure(out_dir):
            reason = "setup_error"
        else:
            return "guest_exit", None
        record_end(out_dir, reason, error)
        return reason, error
