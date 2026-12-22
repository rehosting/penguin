"""A run that failed says so: it ends at once, records why, and is not
reported as a success.

- The emulation process records a failed setup, emulator or plugin callback
  (``.end_reason``, ``.end_error``); the first record is kept.
"""
import importlib.util
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import test_kvm_runner_final as kvm_runner
from penguin import common, penguin_run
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
