"""A run that failed says so: it ends at once, records why, and is not
reported as a success.

- The emulation process records a failed setup or emulator (``.end_reason``,
  ``.end_error``); the first record is kept.
- Exceptions in plugins' handlers are recorded, and make the run fail only
  with ``core.on_plugin_error: fail``.
- ``penguin run`` adds what only it can see: the process died, or the guest
  gave up before the firmware's init.
- ``penguin run`` then exits with status 1, and the run gets no ``nopanic``
  point if no firmware ran.
"""
import importlib.util
import json
import signal
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

import test_kvm_runner_final as kvm_runner
from penguin import __main__ as penguin_main
from penguin import common, manager, penguin_run
from penguin.manager import calculate_score
from penguin.testing import load_pyplugin
from test_run_teardown import initialised_core  # noqa: F401 (fixture)

PYPLUGINS = Path(__file__).resolve().parents[2] / "pyplugins"


def _recorded(out_dir):
    return common.read_end_reason(out_dir), common.read_end_error(out_dir)


# --------------------------------------------------------------------------- #
# The emulation process


def test_the_first_end_reason_is_kept(tmp_path):
    out = tmp_path / "made" / "if-missing"
    common.record_end(out, "setup_error", "no such plugin")
    common.record_end(out, "timeout")
    common.record_end(out, "plugin_error", "later")
    assert _recorded(out) == ("setup_error", "no such plugin")


@pytest.mark.parametrize("failure, error", [
    ("raise ValueError('Failed to load plugin: nope')", "ValueError: Failed to load plugin: nope"),
    ("sys.exit(3)", "setup exited with status 3; the log says why"),
])
def test_a_failed_setup_ends_the_process_at_once(tmp_path, failure, error):
    # Core's timeout thread is running when a later plugin fails to load.
    # The interpreter waits for such threads, so the run hung until then.
    child = textwrap.dedent(f"""
        import atexit, sys, threading, time
        from penguin import penguin_run

        def run_config(*args, **kwargs):
            threading.Thread(target=time.sleep, args=(60,)).start()
            atexit.register(print, "helpers stopped")
            {failure}

        penguin_run.run_config = run_config
        sys.argv = ["penguin_run", "proj", "config.yaml", {str(tmp_path)!r}]
        penguin_run.main()
    """)
    proc = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True, timeout=45)
    assert proc.returncode == 1, proc.stderr
    assert _recorded(tmp_path) == ("setup_error", error)
    assert "helpers stopped" in proc.stdout
    if "raise" in failure:
        assert "Traceback" in proc.stderr


def test_an_emulator_that_cannot_run_is_recorded(monkeypatch):
    case = kvm_runner.TestKVMRunnerSelection()
    case.setUp()
    try:
        qemu = case._configure("qemu")
        qemu.run.side_effect = RuntimeError("no main loop")
        case.mock_plugins.initialize.side_effect = None      # go on to the launch
        monkeypatch.setitem(sys.modules, "apis", MagicMock())
        monkeypatch.setitem(sys.modules, "apis.hypercall", MagicMock())
        record = MagicMock()
        monkeypatch.setattr(penguin_run, "record_end", record)
        penguin_run.run_config("/fake/proj", "/fake/config.yaml", "/fake/out")
    finally:
        case.doCleanups()
    record.assert_called_once_with("/fake/out", "emulator_error", "RuntimeError: no main loop")


def _live_image(tmp_path, static_files):
    return load_pyplugin(str(PYPLUGINS / "core" / "live_image.py"), outdir=tmp_path,
                         args={"proj_dir": str(tmp_path),
                               "conf": {"core": {"arch": "armel"}, "static_files": static_files}})


def test_guest_files_that_cannot_be_staged_are_a_setup_error(tmp_path):
    lp = _live_image(tmp_path, {"/etc/x": {"type": "host_file", "host_path": "nope"}})
    with pytest.raises(FileNotFoundError):
        lp.plugin._get_gen_live_image_script_bytes()
    reason, error = _recorded(tmp_path)
    assert reason == "setup_error"
    assert "/etc/x" in error and "nope" in error


def test_a_failed_guest_setup_script_is_a_setup_error(tmp_path):
    lp = _live_image(tmp_path, {})
    lp.plugin._on_report_error(12)
    reason, error = _recorded(tmp_path)
    assert reason == "setup_error"
    assert "line 12" in error


def test_core_keeps_the_failure_and_says_so(initialised_core, tmp_path):  # noqa: F811
    core = initialised_core.core
    common.record_end(tmp_path, "setup_error", "no filesystem")
    core._end_reason = "timeout"
    core.uninit()
    assert _recorded(tmp_path) == ("setup_error", "no filesystem")
    assert core._describe_end() == "it failed (no filesystem)"


@pytest.mark.parametrize("fail, error", [
    (False, None),       # no error: the run did not fail
    (True, "AttributeError: 'Ptr' has no attribute 'comm'"),
])
def test_core_records_a_handler_error_as_a_failure_only_if_asked(
        initialised_core, tmp_path, monkeypatch, fail, error):  # noqa: F811
    core = initialised_core.core
    monkeypatch.setattr(type(core).uninit.__globals__["plugins"], "fail_on_plugin_error", fail, raising=False)
    core.panda._pending_exception = AttributeError("'Ptr' has no attribute 'comm'")
    core.uninit()
    assert _recorded(tmp_path) == ("plugin_error", error)


class _Panda:
    def __init__(self):
        self.stopped_by = []
        self._record_callback_exception = self.stopped_by.append
        self._current_retval = 0


def _plugin_manager(tmp_path, **core):
    from penguin.plugin_manager import ArgsBox, IGLOOPluginManager
    mgr = IGLOOPluginManager()
    mgr.initialize(_Panda(), {"outdir": str(tmp_path), "conf": ArgsBox({"core": core})})
    return mgr


def _raised(message="bad handler"):
    try:
        raise TypeError(message)
    except TypeError as e:
        return e


def _handler_errors(tmp_path):
    path = tmp_path / common.HANDLER_ERRORS_FILE
    return yaml.safe_load(path.read_text()) if path.exists() else None


@pytest.mark.parametrize("policy, stop, stops", [
    ({}, True, True),                              # as before: the guest can't go on
    ({}, False, False),
    ({"on_plugin_error": "log"}, False, False),
    ({"on_plugin_error": "fail"}, False, True),
    ({"on_plugin_error": "fail"}, True, True),
])
def test_a_handler_error_is_recorded_and_the_policy_applied(tmp_path, policy, stop, stops):
    mgr = _plugin_manager(tmp_path, **policy)
    exc = _raised()
    mgr.handler_failed(exc, stop=stop)
    assert mgr.panda.stopped_by == ([exc] if stops else [])
    [entry] = _handler_errors(tmp_path)
    assert (entry["error"], entry["count"]) == ("TypeError: bad handler", 1)
    assert entry["where"].startswith("test_run_failure.py:") and entry["where"].endswith("in _raised")


def test_repeated_handler_errors_are_counted(tmp_path):
    from penguin import plugin_manager
    mgr = _plugin_manager(tmp_path)
    for _ in range(3):
        mgr.handler_failed(_raised())
    for i in range(plugin_manager.MAX_HANDLER_ERRORS + 5):
        mgr.handler_failed(_raised(f"error {i}"))
    mgr.unload_all()          # writes the final counts
    errors = _handler_errors(tmp_path)
    assert errors[0]["count"] == 3
    assert len(errors) == plugin_manager.MAX_HANDLER_ERRORS + 1
    assert (errors[-1]["error"], errors[-1]["count"]) == ("more errors, see the log", 6)


def test_handler_errors_that_cannot_be_written_do_not_raise(tmp_path):
    mgr = _plugin_manager(tmp_path / "missing")
    mgr.handler_failed(_raised())


def test_a_handler_that_fails_while_plugins_unload_is_not_why_the_run_ended(tmp_path):
    # At a timeout the plugins unload while the guest still runs, so it can
    # call one that has closed its files. The run still timed out.
    mgr = _plugin_manager(tmp_path, on_plugin_error="fail")
    mgr.unload_all()
    mgr.handler_failed(_raised(), stop=True)
    assert mgr.panda.stopped_by == [] and _handler_errors(tmp_path) is None


def _logged(mgr, monkeypatch):
    errors = []
    monkeypatch.setattr(mgr.logger, "error", errors.append)
    return errors


def test_the_log_does_not_call_a_failed_run_fine(tmp_path, monkeypatch):
    # live_image records a setup error, then its hypercall handler raises.
    mgr = _plugin_manager(tmp_path)
    errors = _logged(mgr, monkeypatch)
    mgr.handler_failed(_raised("fine"), stop=True)
    common.record_end(tmp_path, "setup_error", "no such file")
    mgr.handler_failed(_raised("not fine"), stop=True)
    assert "does not count as failed" in errors[0]
    assert "The run has failed" in errors[1] and "does not count" not in errors[1]


@pytest.mark.parametrize("policy, before, ends_as", [
    ("log", ("timeout",), ("timeout", None)),
    ("fail", ("timeout",), ("plugin_error", "BadUninit.uninit(): TypeError: bad uninit")),
    ("fail", None, ("plugin_error", "BadUninit.uninit(): TypeError: bad uninit")),
    ("fail", ("setup_error", "earlier"), ("setup_error", "earlier")),
])
def test_an_exception_in_uninit_follows_the_policy(tmp_path, policy, before, ends_as):
    from penguin.plugin_manager import Plugin
    unloaded = []

    class BadUninit(Plugin):
        load_time = 2

        def uninit(self):
            raise TypeError("bad uninit")

    class Other(Plugin):
        load_time = 1

        def uninit(self):
            unloaded.append(self)

    mgr = _plugin_manager(tmp_path, on_plugin_error=policy)
    mgr.plugins = {"bad": BadUninit.__new__(BadUninit), "other": Other.__new__(Other)}
    if before:
        common.record_end(tmp_path, *before)
    mgr.unload_all()
    assert _recorded(tmp_path) == ends_as
    assert len(unloaded) == 1
    [entry] = _handler_errors(tmp_path)
    assert entry["error"] == "TypeError: bad uninit" and entry["where"].endswith("in uninit")


def test_the_timeout_is_real_time(initialised_core, monkeypatch):  # noqa: F811
    # It counted one-second sleeps, which end late when other threads are busy.
    import threading
    import time
    core = initialised_core.core
    sleep = time.sleep
    monkeypatch.setattr(time, "sleep", lambda s: sleep(s + 0.5))
    start = time.monotonic()
    core.shutdown_after_timeout(3, threading.Event())
    assert 3 <= time.monotonic() - start < 5.2     # 1.5 of it is the pause after unloading


def test_the_hypercall_dispatcher_reports_a_failed_handler(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "hypercall_under_test", PYPLUGINS / "apis" / "hypercall.py")
    hypercall = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hypercall)
    failed = []
    monkeypatch.setattr(hypercall, "plugins", SimpleNamespace(
        unloading=False, handler_failed=lambda exc, stop=False: failed.append((exc, stop))))
    plugin = hypercall.Hypercall.__new__(hypercall.Hypercall)
    plugin.logger = MagicMock()
    plugin.panda = _Panda()
    plugin._pre_dispatch, plugin._pre_skip = [], set()
    exc = _raised()

    def handler(cpu):
        raise exc
    plugin.handlers = {7: [handler]}
    plugin.dispatch(None, 7, [0])
    assert failed == [(exc, True)]
    assert plugin.logger.exception.call_count == 1

    # The guest may go on calling it while plugins unload: no traceback each time.
    hypercall.plugins.unloading = True
    plugin.dispatch(None, 7, [0])
    assert plugin.logger.exception.call_count == 1


def test_the_config_option_defaults_to_log():
    from penguin.penguin_config import structure
    option = structure.Core.model_fields["on_plugin_error"]
    assert option.default == "log"
    assert option.annotation.__args__ == ("log", "fail")


# --------------------------------------------------------------------------- #
# penguin run


def _run_child(tmp_path, monkeypatch, returncode=0, ran=True, recorded=None, console=None, hangs=0):
    """PandaRunner over a child that leaves these behind."""
    stop = manager.GracefulStop()
    monkeypatch.setattr(stop, "install", lambda: True)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)

    waits = []
    monkeypatch.setattr(manager.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(manager.os, "killpg", lambda pgid, sig: None)

    class Child:
        pid = 42

        def wait(self, timeout=None):
            waits.append(timeout)
            if len(waits) <= hangs:
                raise subprocess.TimeoutExpired("penguin_run", timeout)
            self.returncode = returncode
            if recorded:
                common.record_end(tmp_path, *recorded)
            if console is not None:
                (tmp_path / "console.log").write_text(console)
            if ran:
                (tmp_path / ".ran").touch()

    monkeypatch.setattr(manager.subprocess, "Popen", lambda cmd, **kw: Child())
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    runner = manager.PandaRunner()
    try:
        runner.run(str(conf), str(tmp_path), str(tmp_path), timeout=30)
        raised = None
    except manager.EmulationFailed as e:
        raised = e
    return runner, raised


@pytest.mark.parametrize("hangs, returncode, ran, how", [
    (1, -signal.SIGTERM, False, "stopped with SIGTERM"),
    (1, 0, False, "stopped with SIGTERM"),        # gone without its results
    (2, -signal.SIGKILL, False, "killed"),
    (2, -signal.SIGKILL, True, "killed"),         # a plugin still unloading
])
def test_a_run_that_ignores_its_timeout_fails(tmp_path, monkeypatch, hangs, returncode, ran, how):
    # It recorded its timeout, then did not end.
    runner, raised = _run_child(tmp_path, monkeypatch, returncode, ran=ran,
                                recorded=("timeout",), hangs=hangs)
    assert runner.end_reason == "timeout_backstop"
    assert how in runner.error
    assert _recorded(tmp_path) == ("timeout_backstop", runner.error)
    assert (raised is None) == ran


@pytest.mark.parametrize("recorded, ends_as", [
    (("timeout",), ("timeout_backstop", None)),
    (None, ("timeout_backstop", None)),
    (("plugin_error", "TypeError: x"), ("plugin_error", "TypeError: x")),   # had failed before
])
def test_a_run_that_ends_late_with_complete_results_has_not_failed(tmp_path, monkeypatch, recorded, ends_as):
    # Plugins that took more than two minutes to unload.
    runner, raised = _run_child(tmp_path, monkeypatch, 0, recorded=recorded, hangs=1)
    assert raised is None
    assert (runner.end_reason, runner.error) == ends_as == _recorded(tmp_path)


@pytest.mark.parametrize("returncode, says", [
    (1, "exited with status 1"),
    (0, "exited with status 0"),     # gone without unloading its plugins
    (-signal.SIGKILL, "was killed by signal 9"),
])
def test_a_process_that_died_is_an_emulator_error(tmp_path, monkeypatch, returncode, says):
    runner, raised = _run_child(tmp_path, monkeypatch, returncode, ran=False)
    assert runner.end_reason == raised.end_reason == "emulator_error"
    assert says in runner.error and str(raised) == runner.error
    assert _recorded(tmp_path) == ("emulator_error", runner.error)


def test_a_failed_setup_is_reported_with_its_error(tmp_path, monkeypatch):
    runner, raised = _run_child(tmp_path, monkeypatch, 1, ran=False,
                                recorded=("setup_error", "no such plugin"))
    assert (runner.end_reason, runner.error) == ("setup_error", "no such plugin")
    assert str(raised) == "no such plugin"


PANIC = "Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000100\n"


@pytest.mark.parametrize("line, reason", [
    ("[IGLOO INIT] FATAL: igloo.ko failed to load (kernel/driver mismatch?).", "setup_error"),
    ("[IGLOO INIT] ERROR: gen_live_image.sh failed. See the log.", "setup_error"),
    ("[IGLOO INIT] ERROR: no interface has MAC 1; network.external is not set up", "guest_exit"),
    ("", "guest_exit"),      # the firmware's own init exited
])
def test_a_guest_that_gave_up_before_init_is_a_setup_error(tmp_path, monkeypatch, line, reason):
    runner, raised = _run_child(tmp_path, monkeypatch, console=f"boot\n{line}\n{PANIC}")
    assert raised is None
    assert runner.end_reason == reason
    assert runner.error == (line if reason == "setup_error" else None)


def test_an_error_left_by_an_earlier_run_is_dropped(tmp_path, monkeypatch):
    common.record_end(tmp_path, "setup_error", "old")
    runner, raised = _run_child(tmp_path, monkeypatch)
    assert (runner.end_reason, runner.error, raised) == ("guest_exit", None, None)
    assert common.read_end_error(tmp_path) is None


def test_a_docs_build_without_a_guest_is_not_a_failure(tmp_path, monkeypatch):
    # doc_generator records this, then exits the process without booting.
    runner, raised = _run_child(tmp_path, monkeypatch, ran=False, recorded=("plugin_request",))
    assert raised is not None and runner.error is None
    assert _exit_code(monkeypatch, tmp_path, "plugin_request", None, ran=False) == 0


@pytest.mark.parametrize("received, end_reasons, status", [
    (None, ("setup_error",), 1),
    (None, ("timeout", "emulator_error"), 1),          # one compose device failed
    (None, ("emulator_error", "sigterm"), 143),        # stop signals keep their status
    (signal.SIGINT, ("setup_error",), 130),
])
def test_exit_status_of_a_failed_run(monkeypatch, received, end_reasons, status):
    stop = manager.GracefulStop()
    stop.stop_signal = received
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)
    assert penguin_main._exit_status(*end_reasons, failed=True) == status


@pytest.mark.parametrize("end_reason, console, nopanic", [
    ("setup_error", "", None),
    ("setup_error", PANIC, 0),
    ("emulator_error", "", None),
    ("plugin_error", "", 1),         # the guest ran
    ("timeout", "", 1),
    (None, "", 1),
])
def test_no_nopanic_point_without_a_guest(tmp_path, end_reason, console, nopanic):
    (tmp_path / ".ran").touch()
    (tmp_path / "console.log").write_text(console)
    assert calculate_score(str(tmp_path), end_reason=end_reason).get("nopanic") == nopanic


def _exit_code(monkeypatch, tmp_path, end_reason, error, ran=True, plugin_errors=None):
    """What `penguin run` exits with after a run that ended like this."""
    config = {"core": {"kernel": "k"}, "env": {"igloo_init": "/init"}}
    monkeypatch.setattr(penguin_main, "_validate_project", lambda *a: config)
    stop = manager.GracefulStop()
    monkeypatch.setattr(stop, "install", lambda: True)
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)

    class Runner:
        def run(self, *a, **kw):
            self.end_reason, self.error = end_reason, error
            if not ran:
                raise manager.EmulationFailed(error or "Missing .ran", end_reason)
            (tmp_path / ".ran").touch()
            (tmp_path / "console.log").write_text("booting\n")
            if plugin_errors:
                (tmp_path / common.HANDLER_ERRORS_FILE).write_text(yaml.safe_dump(plugin_errors))
            return end_reason

    monkeypatch.setattr(penguin_main, "PandaRunner", Runner)
    try:
        penguin_main._run_then_exit(
            lambda: [penguin_main.run_from_config("proj", "config.yaml", str(tmp_path), timeout=1)], "run")
    except SystemExit as e:
        return e.code
    return 0


@pytest.mark.parametrize("end_reason, error, status", [
    ("setup_error", "host_path missing", 1),
    ("timeout_backstop", "did not stop at its timeout", 1),
    ("plugin_error", "TypeError: x", 1),       # core.on_plugin_error: fail
    ("plugin_error", None, 0),                 # log
    ("timeout", None, 0),
    ("guest_exit", None, 0),
])
def test_exit_status_and_summary(tmp_path, monkeypatch, end_reason, error, status):
    assert _exit_code(monkeypatch, tmp_path, end_reason, error) == status
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert (summary["end_reason"], summary["error"]) == (end_reason, error)
    assert summary["plugin_errors"] == []
    assert summary["score"] == (0 if end_reason == "setup_error" else 1)


def test_a_run_without_results_that_failed_exits_1_without_a_summary(tmp_path, monkeypatch):
    assert _exit_code(monkeypatch, tmp_path, "emulator_error", "died", ran=False) == 1
    assert not (tmp_path / "summary.json").exists()


def test_logged_handler_errors_are_in_the_summary(tmp_path, monkeypatch):
    errors = [{"error": "TypeError: x", "where": "p.py:9 in on_exec", "count": 2}]
    assert _exit_code(monkeypatch, tmp_path, "timeout", None, plugin_errors=errors) == 0
    assert json.loads((tmp_path / "summary.json").read_text())["plugin_errors"] == errors
