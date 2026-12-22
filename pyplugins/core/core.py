"""
core.py - Core plugin for Penguin
=================================

This module provides the Core plugin, which performs basic sanity checks, configuration management,
and core logic for the penguin emulation environment. It is responsible for:

- Validating required arguments at initialization.
- Writing configuration and loaded plugin information to the output directory.
- Handling SIGUSR1 for graceful shutdown of emulation (deprecated, TCG only;
  `penguin run` stops the emulation with SIGTERM, which QEMU handles, and
  treats a SIGUSR1 sent to it as a SIGTERM).
- Creating a `.ran` file in the output directory after a non-crash shutdown.
- Recording in `.end_reason` why the emulation ended, when this process knows:
  a fatal plugin error, its timeout, a stop signal sent to it directly, or a
  plugin's shutdown request (see
  penguin.manager.PandaRunner, which adds what it knows and puts the result in
  summary.json).
- Optionally enforcing a timeout for emulation and shutting down after the specified period.
- Setting up environment variables for features like root shell, graphics, shared directory, strace, ltrace, and forced WWW.
- Logging information about available services (e.g., root shell, VNC) based on configuration and environment.

Arguments
---------

- timeout (int, optional): Timeout in seconds for automatic shutdown.

Plugin Interface
----------------

This plugin does not provide a direct interface for other plugins, but it writes configuration
and plugin information to files in the output directory, which other plugins or tools may read.
It also sets environment variables in the configuration dictionary that may be used by other
components or plugins.

Overall Purpose
---------------

The Core plugin ensures the emulation environment is correctly set up, manages shutdown
procedures, and records essential information for reproducibility and debugging.
"""

import logging
import os
import shlex
import signal
import socket
import threading
import time
from penguin import Plugin, yaml, plugins, common
from penguin.common import EMULATION_STOP, END_REASON_FILE, SIGUSR1_DEPRECATED
from penguin.defaults import vnc_password


def shared_dir_and_core_dump_env(shared_dir, core_dumps):
    """Map the (normalized) core.shared_dir / core.core_dumps config to guest
    env vars consumed by source.d/40_mount_shared_dir.sh.

    Both features ride the single /igloo/shared 9p mount but are independent.
    Returns ``(env_updates, deprecated_implicit)`` where ``deprecated_implicit``
    is True when core dumps were enabled only because shared_dir was set (the
    pre-split legacy behavior), so the caller can emit a deprecation warning.

    ``shared_dir``/``core_dumps`` are the config values after schema
    normalization: a dict when enabled, or falsy when disabled.
    """
    env = {}

    # Legacy: setting core.shared_dir used to implicitly enable core dumps.
    # Preserve that when core.core_dumps is unset, but an explicit value wins.
    deprecated_implicit = False
    if core_dumps is None and shared_dir:
        core_dumps = {"lock": True}
        deprecated_implicit = True

    if shared_dir or core_dumps:
        env["SHARED_DIR"] = "1"
        if isinstance(shared_dir, dict) and shared_dir.get("msize"):
            env["SHARED_MSIZE"] = str(shared_dir["msize"])

    if core_dumps:
        env["CORE_DUMPS"] = "1"
        cd = core_dumps if isinstance(core_dumps, dict) else {}
        if cd.get("lock", True):
            env["CORE_DUMPS_LOCK"] = "1"
        if cd.get("pattern"):
            env["CORE_DUMP_PATTERN"] = cd["pattern"]

    return env, deprecated_implicit


def guest_shell_command(uds_path) -> str:
    """The command that opens a shell in this run's guest, for the host. It
    names the container, so it works from any directory."""
    # An unnamed container's hostname is its ID, which the engine also takes.
    container = os.environ.get("CONTAINER_NAME") or socket.gethostname()
    argv = ["penguin", "--name", container, "guest"]
    # Set by compose, whose container has a guest per device.
    if os.environ.get("PENGUIN_RUNTIME_METADATA") and uds_path:
        argv += ["--socket", str(uds_path)]
    return shlex.join(argv + ["--shell"])


class Core(Plugin):
    """
    Core plugin for PyPlugins.

    Performs sanity checks, manages configuration, handles shutdown signals,
    and enforces optional timeouts for the emulation environment.

    The shutdown timeout is read from the top-level ``core.timeout`` config
    option (overridable by the ``--timeout`` CLI flag); it is not a plugin arg.
    """

    def __init__(self) -> None:
        """
        Initialize the Core plugin.

        Raises:
            ValueError: If any required argument is missing.
        """
        for arg in "plugins conf fs fw outdir".split():
            if not self.get_arg(arg):
                raise ValueError(f"[core] Missing required argument: {arg}")

        self.outdir = self.get_arg("outdir")
        self._graceful_lock = threading.Lock()
        self._graceful_started = False
        self._end_reason = None
        self.pending_procname = None
        self.pending_sin_addr = None

        plugs = self.get_arg("plugins")
        conf = self.get_arg("conf")

        telnet_port = self.get_arg("telnet_port")
        log_file = conf["core"].get("log_file")
        if log_file:
            try:
                if not os.path.isabs(log_file):
                    log_file = os.path.join(self.outdir, log_file)
                log_dir = os.path.dirname(log_file)
                if log_dir:
                    os.makedirs(log_dir, exist_ok=True)
                fh = logging.FileHandler(log_file)
                fh.setFormatter(common.PathHighlightingFormatter(
                    fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
                    datefmt="%H:%M:%S",
                ))
                common.redirect_logs_to(fh)
                self.logger.info(f"Penguin logs redirected to {log_file}")
            except Exception as e:
                self.logger.error(f"Error during setup of log file. core.log_file: {log_file}\n{e}")

        # Essential plugins are always loaded with core
        essential_plugins = [
            "live_image",
            "igloodriver",
            "kmods",
            "net",
        ]

        for essential_plugin in essential_plugins:
            p = getattr(plugins, essential_plugin)
            if hasattr(p, "ensure_init"):
                p.ensure_init()

        # If we have an option of root_shell we need to add ROOT_SHELL=1 into env
        # so that the init script knows to start a serial root shell. This only
        # applies to the telnet backend; the vsock backend serves the shell
        # on-demand over the guest command channel (no serial bring-up).
        if conf["core"].get("root_shell", False):
            if conf["core"].get("root_shell_backend", "vsock") == "telnet":
                conf["env"]["ROOT_SHELL"] = "1"
                # Print port info
                if container_ip := os.environ.get("CONTAINER_IP", None):
                    self.logger.info(
                        f"Root shell will be available at: {container_ip}:{telnet_port}"
                    )
                    if telnet_port == 23:
                        self.logger.info(f"Connect with: telnet {container_ip}")
                    else:
                        self.logger.info(
                            f"Connect with: telnet {container_ip} {telnet_port}"
                        )
                elif container_name := os.environ.get("CONTAINER_NAME", None):
                    self.logger.info(
                        f"Root shell will be available in container {container_name} on port {telnet_port}"
                    )
                    if telnet_port == 23:
                        self.logger.info(
                            f"Connect with: docker exec -it {container_name} telnet localhost"
                        )
                    else:
                        self.logger.info(
                            f"Connect with: docker exec -it {container_name} telnet localhost {telnet_port}"
                        )
                else:
                    self.logger.info(
                        f"Root shell enabled. Connect with docker exec -it [your_container_name] telnet localhost {telnet_port}"
                    )
            else:
                self.logger.info(
                    "Root shell enabled over vsock (ttyS1 free); run connect.sh in this "
                    "run's results directory, or: "
                    f"{guest_shell_command(self.get_arg('uds_path'))}"
                )

        if conf["core"].get("graphics", False):
            if container_ip := os.environ.get("CONTAINER_IP", None):
                self.logger.info(
                    f"VNC @ {container_ip}:5900 with password '{vnc_password}'"
                )

        # Shared directory and core dumps both ride the single /igloo/shared 9p
        # mount, but are independent features (see the helper for the mapping).
        cd_env, deprecated_implicit = shared_dir_and_core_dump_env(
            conf["core"].get("shared_dir"), conf["core"].get("core_dumps")
        )
        if deprecated_implicit:
            self.logger.warning(
                "core.shared_dir implicitly enabled core dumps; this is "
                "deprecated. Set core.core_dumps explicitly (true/false)."
            )
        conf["env"].update(cd_env)

        if conf["core"].get("strace", False) is True:
            conf["env"]["STRACE"] = "1"

        if conf["core"].get("ltrace", False) is True:
            conf["env"]["IGLOO_LTRACE"] = "1"

        if conf["core"].get("force_www", False):
            if conf.get("static_files", {}).get(
                    "/igloo/utils/www_cmds", None) is None:
                self.logger.warning(
                    "Force WWW unavailable - no webservers were statically identified (/igloo/utils/www_cmds is empty)"
                )
            else:
                conf["env"]["WWW"] = "1"

        # Add PROJ_NAME into env based on dirname of config
        if proj_name := self.get_arg("proj_name"):
            conf["env"]["PROJ_NAME"] = proj_name

        # Record loaded plugins
        with open(os.path.join(self.outdir, "core_plugins.yaml"), "w") as f:
            f.write(yaml.dump(plugs))  # Names and args

        # Record config in outdir, rendered like dump_config (octal modes, hex
        # addresses); read back with CoreLoader (see manager.py).
        with open(os.path.join(self.outdir, "core_config.yaml"), "w") as f:
            f.write(yaml.dump(common.style_config_for_dump(self.get_arg("conf").args),
                              sort_keys=False, default_flow_style=False, width=None,
                              Dumper=common.CoreDumper))

        # SIGTERM is not handled here: `penguin run` stops the emulation with a
        # SIGTERM, which QEMU's own handler (installed by qemu_init) turns into
        # a shutdown, and penguin_run defers one that arrives before that.
        # SIGUSR1 is the older stop request; QEMU uses it as SIG_IPI under
        # KVM, so it works only with TCG.
        signal.signal(signal.SIGUSR1, self.graceful_shutdown)
        self._start_signal_watcher()

        # Load the "timeout" plugin which is a misnomer - it's just going
        # to report the number of blocks executed at shutdown.
        # XXX bb_limit / unique_bbs break our pypanda based analyses
        # because end_analysis is never called

        core_timeout = conf["core"].get("timeout")
        if core_timeout is not None:
            # If a timeout is provided, enforce it
            timeout = int(core_timeout)

            # Not supported in ng.
            # Simple plugin that just counts the number of blocks executed
            # Log info on how many blocks get executed
            # log_path = self.outdir + "/core_shutdown.csv"
            # panda.load_plugin(
            #     "timeout",
            #     {
            #         # "bb_limit": BB_MAX,
            #         # 'unique_bbs': UNIQUE,
            #         "log": log_path
            #     },
            # )

            self.shutdown_event = threading.Event()
            self.shutdown_thread = threading.Thread(
                target=self.shutdown_after_timeout,
                args=(timeout, self.shutdown_event),
            )
            self.shutdown_thread.start()

    def shutdown_after_timeout(
        self,
        timeout: int,
        shutdown_event: threading.Event
    ) -> None:
        """
        Shutdown the emulation after a specified timeout.

        Args:
            panda (Panda): The Panda emulation object.
            timeout (int): Timeout in seconds before shutdown.
            shutdown_event (threading.Event): Event to signal early shutdown.
        """
        wait_time = 0
        while wait_time < timeout:
            # Check if the event is set
            if shutdown_event.is_set():
                try:
                    self.logger.info(
                        f"Run ended before its {timeout}s timeout: {self._describe_end()}"
                    )
                except OSError:
                    pass  # Can't print but it's not important
                return

            # Sleep briefly
            time.sleep(1)
            wait_time += 1

        try:
            self.logger.warning(
                f"Shutdown thread: execution timed out after {timeout}s - shutting down guest"
            )
        except OSError:
            # During shutdown, stdout might be closed!
            pass

        if not (EMULATION_STOP.requested or getattr(plugins, "shutdown_requested_by", None)):
            # Unless the run was already ending. Read by uninit(), which writes it.
            self._end_reason = "timeout"

        # Unload all plugins explicitly before ending analysis to ensure our
        # uninit methods are called. End the run whatever happens in them, and
        # mark it as run only after they have written their files.
        try:
            plugins.unload_all()
            open(os.path.join(self.outdir, ".ran"), "w").close()
            time.sleep(1)
        finally:
            self.panda.end_analysis()

    def _start_signal_watcher(self) -> None:
        """
        Act on SIGUSR1 from a helper thread.

        Python runs signal handlers only on the main thread, between bytecodes.
        Here the main thread sits inside the emulator's C main loop, so for a
        guest that triggers no Python callbacks the handler would not run until
        the emulation ended by other means, and a stop request did nothing.
        set_wakeup_fd makes the interpreter's C-level handler write the signal
        number to a pipe straight away; this thread reads it and runs the
        graceful shutdown (as the timeout thread already does off the main
        thread).
        """
        self._watcher = None
        try:
            r, w = os.pipe()
        except OSError as e:
            self.logger.debug(f"Signal watcher not started: {e}")
            return
        try:
            os.set_blocking(w, False)
            signal.set_wakeup_fd(w, warn_on_full_buffer=False)
        except (ValueError, OSError) as e:
            # Not the main thread: the plain handler still applies.
            os.close(r)
            os.close(w)
            self.logger.debug(f"Signal watcher not started: {e}")
            return

        def watch():
            while True:
                try:
                    data = os.read(r, 64)
                except OSError:
                    return
                if not data:
                    return
                for signum in data:
                    if signum == signal.SIGUSR1:
                        try:
                            self.graceful_shutdown(signum, None)
                        except Exception as e:
                            # Keep watching: a later request must still work.
                            self.logger.exception(f"Graceful stop failed: {e}")

        thread = threading.Thread(target=watch, name="core-signal-watcher", daemon=True)
        thread.start()
        self._watcher = (thread, r, w)

    def _stop_signal_watcher(self) -> None:
        """Stop the watcher thread and close its pipe. Main thread only."""
        watcher, self._watcher = getattr(self, "_watcher", None), None
        if watcher is None:
            return
        thread, r, w = watcher
        old = signal.set_wakeup_fd(-1)
        if old not in (w, -1):
            # Someone else's fd was installed after ours: put it back and
            # leave ours open, as their owner may restore it later.
            signal.set_wakeup_fd(old)
            self._watcher = watcher
            return
        os.close(w)  # the reader sees EOF
        thread.join(timeout=5)
        os.close(r)

    def graceful_shutdown(self, sig: int, frame) -> None:
        """
        Handle SIGUSR1 for graceful shutdown.

        Asks QEMU to shut down; its main loop then returns and the run's
        pre-shutdown callback unloads every plugin on the main thread (plugin
        uninit writes the final result files, this plugin's writes ``.ran``).
        A request while plugins are still loading is kept until QEMU is up
        (see penguin.common.EmulationStop), so unloading never races loading.

        Acts at most once: it can be reached both from the signal watcher
        thread and, later, from the Python-level handler on the main thread.

        Args:
            sig (int): Signal number.
            frame: Current stack frame.
        """
        with self._graceful_lock:
            if self._graceful_started:
                return
            self._graceful_started = True
        EMULATION_STOP.request(signal.Signals(sig).name)
        self.logger.info(f"Caught {signal.Signals(sig).name} - gracefully shutdown emulation")
        if sig == signal.SIGUSR1:
            self.logger.warning(SIGUSR1_DEPRECATED)

    def _describe_end(self) -> str:
        """Why the run ended before its timeout, for the log."""
        reason = self._ended_by()
        if reason == "plugin_request":
            why = getattr(plugins, "shutdown_reason", None)
            return f"requested by {plugins.shutdown_requested_by}" + (f" ({why})" if why else "")
        if reason:
            return reason
        # SIGTERM goes to QEMU itself, so this process can't tell the two apart;
        # end_reason in summary.json does.
        return "the guest shut down, or penguin run stopped it"

    def _ended_by(self) -> str | None:
        """
        Why the run is ending, if this process knows (``end_reason`` in
        summary.json). A guest that powers off, or a SIGTERM that QEMU handled
        itself, is not seen here: ``penguin run`` sent the SIGTERM and knows.
        """
        if getattr(self.panda, "_pending_exception", None) is not None:
            return "plugin_error"
        if self._end_reason:
            return self._end_reason
        if EMULATION_STOP.reason:
            return EMULATION_STOP.reason.lower()
        if getattr(plugins, "shutdown_requested_by", None):
            return "plugin_request"
        return None

    def uninit(self) -> None:
        """
        Perform cleanup and signal shutdown event if running.
        """
        # Create .ran
        open(os.path.join(self.outdir, ".ran"), "w").close()

        reason = self._ended_by()
        if reason:
            with open(os.path.join(self.outdir, END_REASON_FILE), "w") as f:
                f.write(reason + "\n")

        plugins = self.get_arg("plugins")
        # Record loaded plugins
        with open(os.path.join(self.outdir, "core_plugins.yaml"), "w") as f:
            f.write(yaml.dump(plugins))  # Names and args

        # Record config in outdir, rendered like dump_config (octal modes, hex
        # addresses); read back with CoreLoader (see manager.py).
        with open(os.path.join(self.outdir, "core_config.yaml"), "w") as f:
            f.write(yaml.dump(common.style_config_for_dump(self.get_arg("conf").args),
                              sort_keys=False, default_flow_style=False, width=None,
                              Dumper=common.CoreDumper))

        if hasattr(self, "shutdown_event") and not self.shutdown_event.is_set():
            # Tell the shutdown thread to exit if it was started
            self.shutdown_event.set()
