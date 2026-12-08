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
from .common import yaml, CoreLoader
from .run_summary import load_crash_records, scan_console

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


def calculate_score(result_dir: str, have_console: bool = True) -> dict[str, int]:
    """
    Return a dict of the distinct metrics we care about name: value.

    This function loads experiment results and computes a score based on
    various health and coverage metrics. It handles missing or corrupt files
    gracefully by logging warnings and defaulting scores to 0. The coverage
    categories (:data:`COVERAGE_CATEGORIES`) are left out when ``coverage.csv``
    was not written, since nothing measured them, and ``crashes`` is left out
    when there is no usable ``crashes.yaml`` (reporter off, or the file is
    empty or unparseable).

    :param result_dir: Directory containing experiment results.
    :param have_console: Whether console output is available.
    :return: Dictionary of score metrics.
    :raises RuntimeError: If the critical .ran file is missing, indicating a failed run.
    """
    # FAIL FAST: This is a critical failure. If .ran isn't there, the results are invalid.
    if not os.path.isfile(os.path.join(result_dir, ".ran")):
        logger.error(
            f"calculate_score: {result_dir} does not have a .ran file - run likely failed."
        )
        return {}

    # --- Initialize all potential score values to 0 ---
    # This ensures we always return a full dictionary.
    config = {}
    health_data = {}
    shell_cov = 0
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
            health_data = yaml.safe_load(f) or {}  # Ensure health_data is a dict
    except FileNotFoundError:
        # Instead of returning {}, just log a warning and continue. Scores will default to 0.
        logger.warning(f"{result_dir}/health_final.yaml not found - health scores will be 0.")
    except yaml.YAMLError as e:
        logger.error(f"Error parsing health_final.yaml in {result_dir}: {e}")

    # --- Panic or not (nopanic) ---
    # nopanic is 0 for a kernel panic or for init exiting (both stop the
    # guest), and stays 1 when the console could not be checked. The summary
    # reports the two apart and that last case as null (see scan_console).
    console_log_path = os.path.join(result_dir, "console.log")
    panic, init_exit = scan_console(result_dir, have_console)
    if have_console and not os.path.exists(console_log_path):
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
                shell_cov = len(f.readlines()) - 1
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

    score = {
        "execs": health_data.get("nexecs", 0),
        "bound_sockets": health_data.get("nbound_sockets", 0),
        "devices_accessed": health_data.get("nuniquedevs", 0),
        **(dict(zip(COVERAGE_CATEGORIES, coverage)) if coverage is not None else {}),
        "script_lines_covered": shell_cov,
        "nopanic": 0 if (panic or init_exit) else 1,
        "blocked_signals": blocked_signals,  # Negative because we want to minimize!
        **crashes_score,  # Negative because we want to minimize!
    }

    for k in score.keys():
        if k not in SCORE_CATEGORIES:
            raise ValueError(f"BUG: score type {k} is unknown")
    return score


def _sigusr1_group(pid: int) -> bool:
    """Send SIGUSR1 (the core plugin's graceful stop) to ``pid``'s process group."""
    try:
        os.killpg(os.getpgid(pid), signal.SIGUSR1)
        return True
    except ProcessLookupError:
        return False


class GracefulStop:
    """
    Process-wide SIGTERM handling for ``penguin run`` and ``penguin compose``.

    ``docker stop`` / ``penguin down`` send SIGTERM to the container's main
    process, which is this one (PID 1, so without a handler the signal is
    ignored and the container is killed when the grace period ends). The
    handler must be installed from the main thread, before any preparation
    starts, and must cover every emulation child the process runs: compose
    starts one per device from worker threads.

    - Emulation children running: each gets SIGUSR1, which the core plugin
      handles by unloading plugins (writing the final result files) and
      ending the analysis. The process then finishes normally.
    - No emulation started yet (config checks, image generation): there are
      no results to keep, so the process exits at once (SystemExit 143)
      instead of waiting out the grace period.
    - Emulations already finished (scoring, summary): the process finishes.

    Children registered after the stop request get SIGUSR1 straight away, and
    :meth:`check_not_stopped` keeps new ones from starting. Spawn and
    register inside :meth:`spawning`: a SIGTERM that arrives after the child
    exists but before it is registered then counts as "emulation running"
    and the child is stopped when it registers, instead of the process
    exiting and leaving the child (in its own session) running. A repeated
    SIGTERM does not escalate.
    """

    def __init__(self) -> None:
        self.logger = getColoredLogger("penguin.run_manager")
        # Re-entrant: the handler runs on the main thread, possibly while that
        # thread is inside register()/unregister().
        self._lock = threading.RLock()
        self._children: set = set()
        self._spawning = 0
        self.requested = False
        self._started = False
        self.installed = False

    def install(self) -> bool:
        """Install the SIGTERM handler. Must be called from the main thread."""
        try:
            signal.signal(signal.SIGTERM, self._handler)
        except ValueError:
            return self.installed
        self.installed = True
        return True

    def _handler(self, signum, frame) -> None:
        if self.requested:
            self.logger.warning("SIGTERM received again; graceful stop already requested")
            return
        self.requested = True
        with self._lock:
            children = list(self._children)
            started = self._started
            spawning = self._spawning
        if children:
            self.logger.warning(
                f"SIGTERM received, stopping {len(children)} emulation(s) gracefully "
                "(plugins unload, results are written)")
            for pid in children:
                _sigusr1_group(pid)
        if spawning:
            self.logger.warning(
                "SIGTERM received while an emulation is starting; it will be "
                "stopped gracefully once started")
        if children or spawning:
            return
        if not started:
            self.logger.warning("SIGTERM received before the emulation started; exiting")
            raise SystemExit(128 + signal.SIGTERM)
        self.logger.warning("SIGTERM received after the emulation ended; finishing up")

    def check_not_stopped(self) -> None:
        """Raise if a stop was requested, so no new emulation starts."""
        if self.requested:
            raise RuntimeError("Stop requested (SIGTERM) before this emulation started; not starting it")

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

    def register(self, p: subprocess.Popen) -> None:
        with self._lock:
            self._children.add(p.pid)
            self._started = True
        if self.requested:
            # The request came between check_not_stopped() and the spawn.
            _sigusr1_group(p.pid)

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

    def _send_sigusr1(self, pid: int) -> bool:
        """
        Send SIGUSR1 to the process group of the given PID.

        :param pid: Process ID.
        :type pid: int
        :return: True if successful, False otherwise.
        :rtype: bool
        """
        try:
            os.killpg(os.getpgid(pid), signal.SIGUSR1)
            return True
        except ProcessLookupError:
            self.logger.warning(f"Process {pid} not found when trying to send SIGUSR1")
            return False

    def catch_and_forward_sigint(self, p: subprocess.Popen) -> None:
        """
        Install a SIGINT handler that escalates to SIGKILL on repeated Ctrl+C.

        :param p: Subprocess to forward signals to.
        :type p: subprocess.Popen
        """
        self._sigint_count = 0

        def handler(signum, frame):
            self._sigint_count += 1
            if self._sigint_count == 1:
                self.logger.warning("SIGINT received, forwarding to subprocess group (Ctrl+C again to force kill)...")
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGINT)
                except Exception as e:
                    self.logger.error(f"Failed to send SIGINT to process group: {e}")
            else:
                self.logger.error("Second SIGINT received, force killing subprocess group!")
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except Exception as e:
                    self.logger.error(f"Failed to send SIGKILL to process group: {e}")
        try:
            signal.signal(signal.SIGINT, handler)
        except ValueError:
            # compose runs each device in a worker thread; SIGINT forwarding is only
            # installable from the main thread, so Ctrl+C escalation is skipped there.
            pass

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
    ) -> None:
        """
        Run the penguin emulation experiment in a subprocess.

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

        :raises RuntimeError: If the run was not successful.
        """
        # If init or timeout are set they override config
        # penguin_run will run panda directly which might exit (or crash/hang)
        # and definitely will close stdout/stderr which will break subsequent
        # python prints.
        # So we run it in an isolated process through penguin.penguin_run
        # which is a wrapper to call that script with: run_config(config=argv[1], out=argv[2], qcows=argv[3])

        # Let's call via system instead of subprocess
        timeout_s = None
        timeout_cmd = []

        if timeout:
            # We'll give 3x run time to account for startup and shutdown processing time?
            timeout_s = timeout + 120  # First send singal 2 minutes after timeout
            timeout_ks = 120  # If signal is ignored, kill 2 minutes later
            timeout_cmd = [
                "timeout",
                "-s",
                "SIGUSR1",
                "-k",
                str(timeout_ks),
                str(timeout_s),
            ]

        # SYSTEM() - not my favorite, but we need to kill the subprocess if it hangs.
        # Qemu output goes into out_dir/../qemu_std{out,err}.txt
        # Some initial python output will be returned in the system() call, so let's print it
        # full_cmd = f"{timeout_cmd}python3 -m penguin.penguin_run {conf_yaml} {out_dir} {proj_dir}/qcows"
        # print(system(full_cmd))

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
        cmd = timeout_cmd + [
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
        p = None
        try:
            # Without stdout argument, the output will be printed to the console - great
            with GRACEFUL_STOP.spawning():
                p = subprocess.Popen(cmd, preexec_fn=os.setsid, env=popen_env)
                GRACEFUL_STOP.register(p)
            self.catch_and_forward_sigint(p)
            p.wait(timeout=timeout_s + 10 if timeout_s else None)
        except subprocess.TimeoutExpired:
            self.logger.info(
                f"Timeout expired for {conf_yaml} after {timeout_s} seconds"
            )
            self._send_sigusr1(p.pid)
            p.wait(timeout=10)
            if p:
                p.kill()
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Error running {conf_yaml}: {e}")
        finally:
            if p is not None:
                GRACEFUL_STOP.unregister(p)

        elapsed = time.time() - start
        self.logger.info(f"Emulation finishes after {elapsed:.02f} seconds with return code {p.returncode if p else 'N/A'} for {conf_yaml}")

        ran_file = os.path.join(out_dir, ".ran")
        if not os.path.isfile(ran_file):
            self.logger.error(f"Missing .ran file with {conf_yaml}. This likely means the run was not successful.")
            raise RuntimeError(
                f"Missing {out_dir}/.ran after run with config={conf_yaml} proj_dir={proj_dir}"
            )
