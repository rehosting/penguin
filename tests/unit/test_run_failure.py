"""A run that failed says so: it ends at once, records why, and is not
reported as a success.

- The emulation process records a failed setup, emulator or plugin callback
  (``.end_reason``, ``.end_error``); the first record is kept.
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


def test_core_records_the_exception_of_a_plugin_callback(initialised_core, tmp_path):  # noqa: F811
    core = initialised_core.core
    core.panda._pending_exception = AttributeError("'Ptr' has no attribute 'comm'")
    core.uninit()
    assert _recorded(tmp_path) == ("plugin_error", "AttributeError: 'Ptr' has no attribute 'comm'")


@pytest.mark.parametrize("unloading", [False, True])
def test_a_callback_that_fails_while_plugins_unload_is_not_why_the_run_ended(monkeypatch, unloading):
    # At a timeout the plugins unload while the guest still runs, so it can
    # call one that has closed its files. The run still timed out.
    spec = importlib.util.spec_from_file_location(
        "hypercall_under_test", PYPLUGINS / "apis" / "hypercall.py")
    hypercall = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hypercall)

    recorded = []
    plugin = hypercall.Hypercall.__new__(hypercall.Hypercall)
    plugin.logger = MagicMock()
    plugin.panda = SimpleNamespace(_record_callback_exception=recorded.append, _current_retval=0)
    plugin._pre_dispatch, plugin._pre_skip = [], set()
    exc = ValueError("write to closed file")

    def handler(cpu):
        raise exc
    plugin.handlers = {7: [handler]}
    monkeypatch.setattr(hypercall, "plugins", SimpleNamespace(unloading=unloading))
    plugin.dispatch(None, 7, [0])
    assert recorded == ([] if unloading else [exc])


def test_unload_all_marks_the_run_as_over():
    from penguin.plugin_manager import IGLOOPluginManager
    mgr = IGLOOPluginManager()
    mgr.initialize(MagicMock(), {})
    assert mgr.unloading is False
    mgr.unload_all()
    assert mgr.unloading is True


# --------------------------------------------------------------------------- #
# penguin run


def _run_child(tmp_path, monkeypatch, returncode=0, ran=True, recorded=None, console=None):
    """PandaRunner over a child that leaves these behind."""
    stop = manager.GracefulStop()
    monkeypatch.setattr(stop, "install", lambda: True)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)

    class Child:
        pid = 42

        def wait(self, timeout=None):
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
    assert raised is not None
    assert penguin_main._exit_status(runner.end_reason) == 0


@pytest.mark.parametrize("received, end_reasons, status", [
    (None, ("setup_error",), 1),
    (None, ("emulator_error",), 1),
    (None, ("plugin_error",), 1),
    (None, ("timeout", "emulator_error"), 1),          # one compose device failed
    (None, ("emulator_error", "sigterm"), 143),        # stop signals keep their status
    (signal.SIGINT, ("setup_error",), 130),
])
def test_exit_status_of_a_failed_run(monkeypatch, received, end_reasons, status):
    stop = manager.GracefulStop()
    stop.stop_signal = received
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)
    assert penguin_main._exit_status(*end_reasons) == status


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


def test_a_failed_setup_is_in_the_summary_and_the_exit_status(tmp_path, monkeypatch):
    config = {"core": {"kernel": "k"}, "env": {"igloo_init": "/init"}}
    monkeypatch.setattr(penguin_main, "_validate_project", lambda *a: config)
    stop = manager.GracefulStop()
    monkeypatch.setattr(stop, "install", lambda: True)
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)

    class Runner:
        def run(self, *a, **kw):
            (tmp_path / ".ran").touch()
            (tmp_path / "console.log").write_text("booting\n")
            self.error = "host_path missing"
            return "setup_error"

    monkeypatch.setattr(penguin_main, "PandaRunner", Runner)
    with pytest.raises(SystemExit) as e:
        penguin_main._run_then_exit(
            lambda: [penguin_main.run_from_config("proj", "config.yaml", str(tmp_path), timeout=1)], "run")
    assert e.value.code == 1
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["end_reason"] == "setup_error"
    assert summary["error"] == "host_path missing"
    assert summary["score"] == 0
