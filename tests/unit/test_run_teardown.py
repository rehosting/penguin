"""A run that is stopped (not killed) still unloads its plugins.

- ``penguin run`` turns SIGTERM and the first Ctrl+C into a SIGTERM to the
  emulation child alone, once; QEMU shuts down on it. A second Ctrl+C kills.
- The emulation child starts with the stop signals blocked and holds a stop
  request until QEMU is up.
- A run with no timeout says how to stop it without losing results.
- The wrapper's ``down`` stops the container gracefully before removing it.
- SIGUSR1 is a deprecated alias for SIGTERM.
- A stopped run exits 143 (SIGTERM, SIGUSR1) or 130 (Ctrl+C), and the run
  records how it ended (``end_reason`` in summary.json).
"""
import logging
import os
import shutil
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin import __main__ as penguin_main
from penguin import manager

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "penguin"


def _stop(monkeypatch):
    """A GracefulStop whose signals are recorded: (pid, sig) for a signal to
    one process, (-pgid, sig) for one to a process group."""
    sent = []
    monkeypatch.setattr(manager.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    monkeypatch.setattr(manager.os, "killpg", lambda pgid, sig: sent.append((-pgid, sig)))
    return manager.GracefulStop(), sent


def test_sigterm_is_forwarded_once_to_every_running_emulation(monkeypatch):
    # compose runs one emulation per device, from worker threads. Each child
    # alone gets SIGTERM (QEMU's shutdown, TCG and KVM); its helpers in the
    # same process group are left to it.
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop.register(SimpleNamespace(pid=43))
    stop._handler(signal.SIGTERM, None)
    stop._handler(signal.SIGTERM, None)   # a second TERM does not escalate
    assert sorted(sent) == [(42, signal.SIGTERM), (43, signal.SIGTERM)]


def test_ctrl_c_stops_gracefully_and_a_second_one_kills(monkeypatch):
    # Review found that Ctrl+C sent SIGINT to the child's whole group, so the
    # helpers (vsock bridge, VPN, gateways) died before plugin uninit().
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop._handler(signal.SIGINT, None)
    assert sent == [(42, signal.SIGTERM)]
    stop._handler(signal.SIGINT, None)
    assert sent == [(42, signal.SIGTERM), (-42, signal.SIGKILL)]


def test_ctrl_c_after_sigterm_still_needs_a_second_one_to_kill(monkeypatch):
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop._handler(signal.SIGTERM, None)
    stop._handler(signal.SIGINT, None)
    assert sent == [(42, signal.SIGTERM)]
    stop._handler(signal.SIGINT, None)
    assert sent[-1] == (-42, signal.SIGKILL)


def test_ctrl_c_with_no_emulation_running_interrupts(monkeypatch):
    stop, sent = _stop(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        stop._handler(signal.SIGINT, None)
    p = SimpleNamespace(pid=42)
    stop.register(p)
    stop.unregister(p)
    with pytest.raises(KeyboardInterrupt):   # scoring: Ctrl+C works as usual
        stop._handler(signal.SIGINT, None)
    assert sent == []


def test_signals_are_sent_before_anything_is_logged(monkeypatch):
    # Review: a log write in the handler that fails or is interrupted must
    # not keep the children from being told.
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))

    def boom(*a, **kw):
        raise OSError("stderr gone")
    monkeypatch.setattr(stop.logger, "warning", boom)
    with pytest.raises(OSError):
        stop._handler(signal.SIGTERM, None)
    assert sent == [(42, signal.SIGTERM)]


def test_sigterm_before_any_emulation_exits_at_once(monkeypatch):
    # config checks / image generation: nothing to save, so do not make
    # `penguin down` wait out its grace period
    stop, sent = _stop(monkeypatch)
    with pytest.raises(SystemExit) as e:
        stop._handler(signal.SIGTERM, None)
    assert e.value.code == 143 and sent == []


def test_sigterm_after_the_emulation_lets_scoring_finish(monkeypatch):
    stop, sent = _stop(monkeypatch)
    p = SimpleNamespace(pid=42)
    stop.register(p)
    stop.unregister(p)
    stop._handler(signal.SIGTERM, None)
    assert sent == []


def test_sigusr1_does_what_sigterm_does_and_warns(monkeypatch, caplog):
    stop, sent = _stop(monkeypatch)
    # Attach caplog to this logger itself: a parent penguin logger that an
    # earlier test configured may not propagate to the root.
    monkeypatch.setattr(stop.logger, "handlers", [*stop.logger.handlers, caplog.handler])
    monkeypatch.setattr(stop.logger, "level", logging.NOTSET)
    stop.register(SimpleNamespace(pid=42))
    with caplog.at_level(logging.WARNING):
        stop._handler(signal.SIGUSR1, None)
        stop._handler(signal.SIGUSR1, None)   # does not escalate either
    assert sent == [(42, signal.SIGTERM)]
    assert stop.requested and stop.exit_code == 143
    assert any("deprecated" in r.getMessage() for r in caplog.records)
    with pytest.raises(RuntimeError):
        stop.check_not_stopped()


def test_sigusr1_before_any_emulation_exits_like_sigterm(monkeypatch):
    stop, sent = _stop(monkeypatch)
    with pytest.raises(SystemExit) as e:
        stop._handler(signal.SIGUSR1, None)
    assert e.value.code == 143 and sent == []


def test_install_covers_sigusr1(monkeypatch):
    stop, sent = _stop(monkeypatch)
    handlers = {}
    monkeypatch.setattr(manager.signal, "signal", lambda sig, h: handlers.__setitem__(sig, h))
    assert stop.install()
    assert set(handlers) == {signal.SIGTERM, signal.SIGINT, signal.SIGUSR1}


@pytest.mark.parametrize("signals, code", [
    ([], None),
    ([signal.SIGTERM], 143),
    ([signal.SIGUSR1], 143),
    ([signal.SIGINT], 130),
    ([signal.SIGTERM, signal.SIGINT], 143),   # the first stop signal counts
    ([signal.SIGINT, signal.SIGINT], 130),    # graceful, then kill
])
def test_exit_code_of_a_stopped_run(monkeypatch, signals, code):
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    for sig in signals:
        stop._handler(sig, None)
    assert stop.exit_code == code


def test_exit_code_after_the_emulation_ended(monkeypatch):
    # A stop during scoring: the results are complete, but the run was still
    # asked to stop, and Ctrl+C interrupts.
    stop, sent = _stop(monkeypatch)
    p = SimpleNamespace(pid=42)
    stop.register(p)
    stop.unregister(p)
    stop._handler(signal.SIGTERM, None)
    assert stop.exit_code == 143
    stop2, _ = _stop(monkeypatch)
    stop2.register(p)
    stop2.unregister(p)
    with pytest.raises(KeyboardInterrupt):
        stop2._handler(signal.SIGINT, None)
    assert stop2.exit_code == 130


def test_after_a_stop_request_no_emulation_starts(monkeypatch):
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop._handler(signal.SIGTERM, None)
    with pytest.raises(RuntimeError):
        stop.check_not_stopped()
    # one spawned in the window between the check and the request still stops
    stop.register(SimpleNamespace(pid=50))
    assert (50, signal.SIGTERM) in sent


GRACEFUL_CHILD = r"""
import os, signal, subprocess, sys, threading, time
from penguin.manager import GRACEFUL_STOP
out, mode = sys.argv[1], sys.argv[2]
GRACEFUL_STOP.install()
open(os.path.join(out, "ready"), "w").close()
if mode == "prep":
    time.sleep(60)
    sys.exit(0)
# a stand-in emulation per device: on SIGTERM it writes its final file. It
# starts with SIGTERM blocked (GracefulStop.spawn) and unblocks it once its
# handler is in place, as penguin_run does.
emu = ("import signal, sys, time\n"
       "def h(s, f):\n"
       "    open(sys.argv[1], 'w').write('done')\n"
       "    sys.exit(0)\n"
       "signal.signal(signal.SIGTERM, h)\n"
       "open(sys.argv[1] + '.up', 'w').close()\n"
       "signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})\n"
       "time.sleep(60)\n")
def device(i):
    GRACEFUL_STOP.check_not_stopped()
    p = GRACEFUL_STOP.spawn([sys.executable, "-c", emu, os.path.join(out, f"final{i}")])
    p.wait()
    GRACEFUL_STOP.unregister(p)
threads = [threading.Thread(target=device, args=(i,)) for i in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
open(os.path.join(out, "summary"), "w").close()
sys.exit(GRACEFUL_STOP.exit_code or 0)
"""


def _wait_for(path, seconds=20):
    import time
    deadline = time.monotonic() + seconds
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    return path.exists()


def _graceful_child(tmp_path, mode):
    import sys
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src") + os.pathsep + os.environ.get("PYTHONPATH", ""))
    return subprocess.Popen([sys.executable, "-c", GRACEFUL_CHILD, str(tmp_path), mode], env=env)


def test_sigterm_stops_compose_style_workers_gracefully(tmp_path):
    """Real signals: emulations started from worker threads (compose) each get
    the graceful stop and the main process still writes its summary."""
    proc = _graceful_child(tmp_path, "devices")
    try:
        assert _wait_for(tmp_path / "final0.up") and _wait_for(tmp_path / "final1.up")
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=20) == 143
    finally:
        proc.kill()
    assert (tmp_path / "final0").read_text() == "done"
    assert (tmp_path / "final1").read_text() == "done"
    assert (tmp_path / "summary").exists()


def test_ctrl_c_stops_compose_style_workers_gracefully(tmp_path):
    proc = _graceful_child(tmp_path, "devices")
    try:
        assert _wait_for(tmp_path / "final0.up") and _wait_for(tmp_path / "final1.up")
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=20) == 130
    finally:
        proc.kill()
    assert (tmp_path / "final0").read_text() == "done"
    assert (tmp_path / "final1").read_text() == "done"
    assert (tmp_path / "summary").exists()


def test_sigusr1_is_an_alias_for_sigterm(tmp_path):
    """The deprecated SIGUSR1, sent to the process that runs the emulations,
    does what SIGTERM does: every emulation gets the graceful stop, the
    results are written and the status is SIGTERM's."""
    proc = _graceful_child(tmp_path, "devices")
    try:
        assert _wait_for(tmp_path / "final0.up") and _wait_for(tmp_path / "final1.up")
        proc.send_signal(signal.SIGUSR1)
        assert proc.wait(timeout=20) == 143
    finally:
        proc.kill()
    assert (tmp_path / "final0").read_text() == "done"
    assert (tmp_path / "final1").read_text() == "done"
    assert (tmp_path / "summary").exists()


def test_sigterm_during_preparation_exits_promptly(tmp_path):
    proc = _graceful_child(tmp_path, "prep")
    try:
        assert _wait_for(tmp_path / "ready")
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 143
    finally:
        proc.kill()


def test_no_timeout_warns(caplog, monkeypatch):
    monkeypatch.setattr(penguin_main.logger, "propagate", True)
    with caplog.at_level(logging.WARNING):
        assert penguin_main._warn_if_no_timeout(None, {"core": {}}) is True
        assert penguin_main._warn_if_no_timeout(60, {"core": {}}) is False
        assert penguin_main._warn_if_no_timeout(None, {"core": {"timeout": 60}}) is False
    warnings = {r.getMessage() for r in caplog.records if r.levelno == logging.WARNING}
    assert len(warnings) == 1 and "penguin down" in warnings.pop()


FAKE_ENGINE = """#!/bin/sh
echo "$*" >> "{log}"
case "$1" in
  ps) echo "proj-ctr" ;;
  inspect) [ -z "$FAKE_ENGINE_NO_CONTAINER" ] || exit 1 ;;
esac
exit 0
"""

needs_wrapper = pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                                   reason="needs the penguin wrapper and bash")


def _plain_down(tmp_path, stop_timeout="7", exists=True):
    log = tmp_path / "engine.log"
    engine = tmp_path / "bin" / "fake-engine"
    engine.parent.mkdir()
    engine.write_text(FAKE_ENGINE.format(log=log))
    engine.chmod(0o755)
    env = dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine),
               PATH=f"{engine.parent}:{os.environ['PATH']}", PENGUIN_STOP_TIMEOUT=stop_timeout,
               FAKE_ENGINE_NO_CONTAINER="" if exists else "1")
    proc = subprocess.run(["bash", str(WRAPPER), "--name", "proj-ctr", "down"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    calls = log.read_text().splitlines() if log.exists() else []
    return proc, calls


@needs_wrapper
def test_down_stops_gracefully_before_removing(tmp_path):
    proc, calls = _plain_down(tmp_path)
    assert proc.returncode == 0, proc.stderr
    stop = calls.index("stop -t 7 proj-ctr")
    rm = calls.index("rm -f proj-ctr")
    assert stop < rm
    assert "Stopping container: proj-ctr (up to 7 s)" in proc.stdout
    assert "Removed container: proj-ctr" in proc.stdout


@needs_wrapper
def test_down_does_not_claim_to_remove_a_missing_container(tmp_path):
    # `rm -f` exits 0 for a container that does not exist.
    proc, calls = _plain_down(tmp_path, exists=False)
    assert proc.returncode == 0, proc.stderr
    assert "Removed container" not in proc.stdout
    assert "No container named proj-ctr." in proc.stdout
    assert not any(c.startswith(("stop", "rm")) for c in calls)


@needs_wrapper
def test_down_rejects_a_non_numeric_stop_timeout(tmp_path):
    # Review: `stop -t abc` failed silently and `rm -f` then killed the run.
    proc, calls = _plain_down(tmp_path, stop_timeout="60s")
    assert proc.returncode == 2
    assert "PENGUIN_STOP_TIMEOUT must be a whole number" in proc.stderr
    assert not any(c.startswith(("stop", "rm")) for c in calls)


@needs_wrapper
@pytest.mark.parametrize("status", [0, 130, 143])
def test_wrapper_run_exits_with_the_containers_status(tmp_path, status):
    # A stopped run exits 143 or 130 in the container. With --dev the wrapper
    # ended with the status of its temp-dir cleanup (0) instead.
    log = tmp_path / "engine.log"
    engine = tmp_path / "bin" / "fake-engine"
    engine.parent.mkdir()
    engine.write_text(f"""#!/bin/sh
echo "$*" >> "{log}"
case "$1" in
  run) exit {status} ;;
  inspect) exit 1 ;;
esac
exit 0
""")
    engine.chmod(0o755)
    (tmp_path / "proj" / "base").mkdir(parents=True)
    env = dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine),
               PATH=f"{engine.parent}:{os.environ['PATH']}")
    proc = subprocess.run(["bash", str(WRAPPER), "--image", "fake:img", "run", "proj"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL)
    assert any(c.startswith("run ") for c in log.read_text().splitlines())
    assert proc.returncode == status, proc.stderr


class _Conf(dict):
    """The run config as core sees it: subscriptable, plus ``.args``."""

    @property
    def args(self):
        return dict(self)


@pytest.fixture
def initialised_core(tmp_path, monkeypatch):
    """The core plugin after its real __init__ (no timeout), with the run's
    end and unload recorded instead of performed, and a fresh stop request.
    Stops the watcher thread and restores the process's signal handlers and
    wakeup fd afterwards."""
    import threading
    from penguin.common import EmulationStop
    from penguin.testing import load_pyplugin

    saved = {s: signal.getsignal(s) for s in (signal.SIGUSR1, signal.SIGTERM)}
    fds_before = set(os.listdir("/proc/self/fd"))
    core = None
    try:
        lp = load_pyplugin(str(REPO_ROOT / "pyplugins" / "core" / "core.py"),
                           outdir=tmp_path,
                           args={"plugins": {"core": {}}, "conf": _Conf(core={}, env={}),
                                 "fs": "fs.tar.gz", "fw": "fw"})
        core = lp.plugin
        ended, unloads = [], []
        core.panda = SimpleNamespace(end_analysis=lambda: ended.append(True))
        g = type(core).graceful_shutdown.__globals__
        stop = EmulationStop()
        monkeypatch.setitem(g, "EMULATION_STOP", stop)
        monkeypatch.setattr(g["plugins"], "unload_all", lambda: unloads.append(True), raising=False)
        yield SimpleNamespace(core=core, ended=ended, unloads=unloads, stop=stop)
    finally:
        if core is not None:
            core._stop_signal_watcher()
        for s, h in saved.items():
            signal.signal(s, h)
    assert not any(t.name == "core-signal-watcher" for t in threading.enumerate())
    assert set(os.listdir("/proc/self/fd")) <= fds_before


def _wait_until(cond, seconds=5):
    import time
    deadline = time.monotonic() + seconds
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.02)
    return cond()


def test_core_init_handles_sigusr1_and_leaves_sigterm_to_qemu(initialised_core):
    # SIGTERM is QEMU's (installed by qemu_init, it would replace core's
    # handler anyway); before that penguin_run holds it.
    assert signal.getsignal(signal.SIGUSR1) == initialised_core.core.graceful_shutdown
    assert signal.getsignal(signal.SIGTERM) != initialised_core.core.graceful_shutdown


def test_core_stops_on_sigusr1_without_the_main_thread(initialised_core, tmp_path):
    """The emulation's main thread sits in C, so the Python-level handler may
    never run; the watcher thread that core's __init__ starts must request
    the stop on its own. The stop is QEMU's shutdown: plugins unload in its
    pre-shutdown callback on the main thread, not here."""
    t = initialised_core
    t.stop.machine_up(lambda: t.ended.append(True))
    # Stand in for a main thread that never gets to run Python handlers: a
    # no-op handler keeps the C-level wakeup write but does nothing itself.
    signal.signal(signal.SIGUSR1, lambda s, f: None)
    os.kill(os.getpid(), signal.SIGUSR1)
    assert _wait_until(lambda: t.ended), "no graceful stop within 5 s without the main-thread handler"
    assert t.ended == [True] and t.unloads == []
    assert t.stop.reason == "SIGUSR1"
    # A second delivery (e.g. the main-thread handler, late) is a no-op.
    t.core.graceful_shutdown(signal.SIGUSR1, None)
    assert t.ended == [True]


def test_core_holds_a_stop_until_qemu_is_up(initialised_core):
    # Review: a stop while plugins were still loading ran unload_all()
    # concurrently with the loading.
    t = initialised_core
    t.core.graceful_shutdown(signal.SIGUSR1, None)
    assert t.ended == [] and t.unloads == []
    t.stop.machine_up(lambda: t.ended.append(True))
    assert t.ended == [True]


def test_core_timeout_ends_the_run_even_if_unloading_raises(initialised_core, tmp_path, monkeypatch):
    # Review: the timeout path ran unload_all() and end_analysis() with no
    # try/finally, and wrote .ran before unloading.
    import threading
    t = initialised_core

    def unload_all():
        raise RuntimeError("uninit failed")
    monkeypatch.setattr(type(t.core).graceful_shutdown.__globals__["plugins"], "unload_all", unload_all)
    with pytest.raises(RuntimeError):
        t.core.shutdown_after_timeout(0, threading.Event())
    assert t.ended == [True]
    assert not (tmp_path / ".ran").exists()


def test_core_records_a_timeout_as_the_end_reason(initialised_core, tmp_path):
    import threading
    t = initialised_core
    t.core.shutdown_after_timeout(0, threading.Event())
    t.core.uninit()   # unload_all is recorded, not performed
    assert (tmp_path / ".end_reason").read_text() == "timeout\n"


def test_core_records_sigusr1_and_warns_it_is_deprecated(initialised_core, tmp_path, caplog, monkeypatch):
    t = initialised_core
    # see test_sigusr1_does_what_sigterm_does_and_warns
    monkeypatch.setattr(t.core.logger, "handlers", [*t.core.logger.handlers, caplog.handler])
    monkeypatch.setattr(t.core.logger, "level", logging.NOTSET)
    t.stop.machine_up(lambda: t.ended.append(True))
    with caplog.at_level(logging.WARNING):
        t.core.graceful_shutdown(signal.SIGUSR1, None)
    assert t.ended == [True]
    assert any("deprecated" in r.getMessage() for r in caplog.records)
    t.core.uninit()
    assert (tmp_path / ".end_reason").read_text() == "sigusr1\n"


def test_core_records_a_plugin_request(initialised_core, tmp_path, monkeypatch):
    import threading
    t = initialised_core
    g = type(t.core).graceful_shutdown.__globals__
    monkeypatch.setattr(g["plugins"], "shutdown_requested_by", "verifier", raising=False)
    # The timeout fires while the request waits for pending work: the request
    # came first.
    t.core.shutdown_after_timeout(0, threading.Event())
    t.core.uninit()
    assert (tmp_path / ".end_reason").read_text() == "plugin_request\n"


@pytest.mark.parametrize("requester, says", [
    ("verifier", "requested by verifier (all tests passed)"),
    (None, "the guest shut down, or penguin run stopped it"),
])
def test_core_says_why_the_run_ended_before_its_timeout(initialised_core, monkeypatch, requester, says):
    # It used to warn "Guest shutdown detected" when a plugin ended the run.
    import threading
    t = initialised_core
    g = type(t.core).graceful_shutdown.__globals__
    monkeypatch.setattr(g["plugins"], "shutdown_requested_by", requester, raising=False)
    monkeypatch.setattr(g["plugins"], "shutdown_reason", "all tests passed", raising=False)
    infos, warnings = [], []
    monkeypatch.setattr(t.core.logger, "info", infos.append)
    monkeypatch.setattr(t.core.logger, "warning", warnings.append)
    ended = threading.Event()
    ended.set()
    t.core.shutdown_after_timeout(300, ended)
    assert infos == [f"Run ended before its 300s timeout: {says}"]
    assert warnings == []


def test_core_records_a_plugin_error(initialised_core, tmp_path):
    t = initialised_core
    t.core.panda._pending_exception = AssertionError("callback raised")
    t.core.uninit()
    assert (tmp_path / ".end_reason").read_text() == "plugin_error\n"


def test_core_records_nothing_it_does_not_know(initialised_core, tmp_path):
    # Guest exit, or a SIGTERM that QEMU handled: `penguin run` decides.
    initialised_core.core.uninit()
    assert (tmp_path / ".ran").exists()
    assert not (tmp_path / ".end_reason").exists()


def test_emulation_stop_before_and_after_the_machine_is_up():
    from penguin.common import EmulationStop
    ends = []
    early = EmulationStop()
    early.request("SIGTERM")
    early.request("SIGUSR1")
    assert early.reason == "SIGTERM" and ends == []
    early.machine_up(lambda: ends.append("early"))
    late = EmulationStop()
    late.machine_up(lambda: ends.append("late"))
    assert ends == ["early"]
    late.request("SIGTERM")
    assert ends == ["early", "late"]


def test_vpn_uninit_survives_a_vpn_that_ignores_sigterm(monkeypatch):
    # Review: host_vpn.wait(timeout=2) raised TimeoutExpired out of uninit().
    import types
    import sys
    import importlib.util
    sys.modules.setdefault("jc", types.ModuleType("jc"))
    spec = importlib.util.spec_from_file_location(
        "vpn_plugin_uninit", str(REPO_ROOT / "pyplugins" / "actuation" / "vpn.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    stubborn = subprocess.Popen(["sh", "-c", 'trap "" TERM; while :; do sleep 0.1; done'])
    bridge = subprocess.Popen(["sleep", "30"])
    try:
        import time
        time.sleep(0.2)   # let sh install its trap
        vpn = mod.VPN.__new__(mod.VPN)
        vpn.logger = logging.getLogger("test-vpn")
        vpn.host_vpn, vpn.host_vsock_bridge = stubborn, bridge
        monkeypatch.setattr(mod, "running_vpns", [stubborn, bridge])
        vpn.uninit()
        assert stubborn.poll() == -signal.SIGKILL
        assert mod.running_vpns == []
    finally:
        for p in (stubborn, bridge):
            p.kill()
            p.wait()


def test_pid1_exits_on_sigterm_until_the_graceful_handler_is_installed(monkeypatch):
    import penguin
    handlers = {}
    monkeypatch.setattr(penguin._signal, "signal", lambda sig, h: handlers.__setitem__(sig, h))
    assert penguin._exit_on_sigterm_while_starting(pid=4242) is False
    assert handlers == {}
    assert penguin._exit_on_sigterm_while_starting(pid=1) is True
    with pytest.raises(SystemExit) as e:
        handlers[signal.SIGTERM](signal.SIGTERM, None)
    assert e.value.code == 143


def test_pid1_import_from_a_thread_does_not_fail(monkeypatch):
    import penguin

    def not_main_thread(sig, h):
        raise ValueError("signal only works in main thread of the main interpreter")
    monkeypatch.setattr(penguin._signal, "signal", not_main_thread)
    assert penguin._exit_on_sigterm_while_starting(pid=1) is False


def test_sigterm_while_spawning_stops_the_child_once_registered(monkeypatch):
    # Review found: a SIGTERM after Popen() returned but before register()
    # took the "nothing started" branch, exited 143, and left the emulation
    # child (in its own session) running.
    stop, sent = _stop(monkeypatch)
    with stop.spawning():
        p = SimpleNamespace(pid=42)       # the child exists...
        stop._handler(signal.SIGTERM, None)  # ...and the stop arrives: no exit
        stop.register(p)
    assert sent == [(42, signal.SIGTERM)]


def test_sigterm_after_a_failed_spawn_still_exits(monkeypatch):
    stop, sent = _stop(monkeypatch)
    with pytest.raises(OSError):
        with stop.spawning():
            raise OSError("spawn failed")
    with pytest.raises(SystemExit):
        stop._handler(signal.SIGTERM, None)


def test_run_spawns_and_registers_inside_the_guard(tmp_path, monkeypatch):
    """PandaRunner.run with a SIGTERM landing right after Popen returns: the
    runner must not exit, and the child gets the graceful stop."""
    stop, sent = _stop(monkeypatch)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)
    monkeypatch.setattr(stop, "install", lambda: True)

    class FakeChild:
        pid = 42
        returncode = 0

        def wait(self, timeout=None):
            (tmp_path / ".ran").touch()
            return 0

    def popen(cmd, **kw):
        child = FakeChild()
        stop._handler(signal.SIGTERM, None)  # docker stop arrives now
        return child

    monkeypatch.setattr(manager.subprocess, "Popen", popen)
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    assert manager.PandaRunner().run(str(conf), str(tmp_path), str(tmp_path)) == "sigterm"
    assert sent == [(42, signal.SIGTERM)]


def test_run_backstop_stops_then_kills_the_group(tmp_path, monkeypatch):
    # Review: in the old timeout branch the second wait could raise uncaught,
    # and p.kill() missed the helpers in the child's group.
    stop, sent = _stop(monkeypatch)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)
    monkeypatch.setattr(stop, "install", lambda: True)
    waits = []

    class HungChild:
        pid = 42
        returncode = -9

        def wait(self, timeout=None):
            waits.append(timeout)
            if timeout is not None:
                raise subprocess.TimeoutExpired("penguin_run", timeout)
            return -9

    monkeypatch.setattr(manager.subprocess, "Popen", lambda cmd, **kw: HungChild())
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    runner = manager.PandaRunner()
    with pytest.raises(RuntimeError, match="Missing"):
        runner.run(str(conf), str(tmp_path), str(tmp_path), timeout=30)
    assert waits == [150, 120, None]
    assert sent == [(42, signal.SIGTERM), (-42, signal.SIGKILL)]
    assert runner.end_reason == "timeout_backstop"


def _run_with_child_record(tmp_path, monkeypatch, recorded, stale=None):
    """PandaRunner.run with a child that ends by itself after writing
    ``recorded`` (None: nothing) as its end reason."""
    stop, sent = _stop(monkeypatch)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)
    monkeypatch.setattr(stop, "install", lambda: True)
    if stale is not None:
        (tmp_path / manager.END_REASON_FILE).write_text(stale + "\n")

    class Child:
        pid = 42
        returncode = 0

        def wait(self, timeout=None):
            if recorded is not None:
                (tmp_path / manager.END_REASON_FILE).write_text(recorded + "\n")
            (tmp_path / ".ran").touch()
            return 0

    monkeypatch.setattr(manager.subprocess, "Popen", lambda cmd, **kw: Child())
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    return manager.PandaRunner().run(str(conf), str(tmp_path), str(tmp_path), timeout=30)


@pytest.mark.parametrize("recorded, expected", [
    ("timeout", "timeout"),     # core.timeout ran out
    ("sigusr1", "sigusr1"),     # the deprecated stop, sent to the emulation itself
    (None, "guest_exit"),       # nothing asked it to stop
])
def test_run_reports_how_the_emulation_ended(tmp_path, monkeypatch, recorded, expected):
    assert _run_with_child_record(tmp_path, monkeypatch, recorded) == expected


def test_run_ignores_an_end_reason_left_by_an_earlier_run(tmp_path, monkeypatch):
    assert _run_with_child_record(tmp_path, monkeypatch, None, stale="timeout") == "guest_exit"


@pytest.mark.parametrize("received, end_reason, status", [
    (None, "guest_exit", 0),
    (None, "timeout", 0),
    (None, "timeout_backstop", 0),
    (None, None, 0),
    (signal.SIGTERM, "sigterm", 143),
    (signal.SIGINT, "sigint", 130),
    (signal.SIGUSR1, "sigusr1", 143),
    (None, "sigusr1", 143),          # sent to the emulation process directly
    (signal.SIGTERM, "timeout", 143),  # during scoring, after a timeout
])
def test_penguin_run_exit_status(monkeypatch, received, end_reason, status):
    stop = manager.GracefulStop()
    stop.stop_signal = received
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)
    assert penguin_main._exit_status(end_reason) == status


@pytest.mark.parametrize("received, end_reasons, status", [
    (None, (), 0),
    (None, ("timeout", "guest_exit"), 0),
    (None, ("timeout", "sigint", "sigterm"), 130),  # the first stopped device counts
    (None, (None, "sigusr1"), 143),                   # a device that failed, one stopped directly
    (signal.SIGTERM, ("sigint",), 143),               # the signal penguin received comes first
])
def test_compose_exit_status_over_devices(monkeypatch, received, end_reasons, status):
    stop = manager.GracefulStop()
    stop.stop_signal = received
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)
    assert penguin_main._exit_status(*end_reasons) == status


def _invoke_run(monkeypatch, outcome):
    import click
    stop = manager.GracefulStop()
    monkeypatch.setattr(stop, "install", lambda: True)
    monkeypatch.setattr(penguin_main, "GRACEFUL_STOP", stop)

    def fake_run(*a, **kw):
        return outcome(stop)
    monkeypatch.setattr(penguin_main, "_run", fake_run)
    ctx = click.Context(penguin_main.run, obj={"VERBOSE": False})
    with pytest.raises(SystemExit) as e:
        with ctx:
            ctx.invoke(penguin_main.run, project_dir="proj", config=None, output=None, force=False,
                       timeout=None, auto=False, from_snapshot=None, ignore_saved_config=False)
        raise SystemExit(0)
    return e.value.code


def test_run_command_exits_143_after_a_graceful_sigterm(monkeypatch):
    def stopped(stop):
        stop.stop_signal = signal.SIGTERM
        return "sigterm"
    assert _invoke_run(monkeypatch, stopped) == 143
    assert _invoke_run(monkeypatch, lambda stop: "timeout") == 0


def test_run_command_exits_130_on_ctrl_c_with_nothing_running(monkeypatch):
    def interrupted(stop):
        raise KeyboardInterrupt
    assert _invoke_run(monkeypatch, interrupted) == 130


def test_run_command_has_no_timeout_wrapper(tmp_path, monkeypatch):
    # The backstop is in PandaRunner, so the child it signals is penguin_run
    # itself (coreutils timeout would have passed SIGTERM to the whole group).
    stop, sent = _stop(monkeypatch)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", stop)
    monkeypatch.setattr(stop, "install", lambda: True)
    cmds = []

    class Child:
        pid = 42
        returncode = 0

        def wait(self, timeout=None):
            (tmp_path / ".ran").touch()
            return 0

    def popen(cmd, **kw):
        cmds.append((cmd, kw))
        return Child()
    monkeypatch.setattr(manager.subprocess, "Popen", popen)
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    manager.PandaRunner().run(str(conf), str(tmp_path), str(tmp_path), timeout=30)
    (cmd, kw), = cmds
    assert cmd[1:3] == ["-m", "penguin.penguin_run"]
    assert kw.get("start_new_session") is True


SPAWNED = r"""
import os, signal, sys, time
blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
print(sorted(int(s) for s in blocked), flush=True)
time.sleep(1)   # a stop sent now must not kill this process...
from penguin.penguin_run import _defer_stop_signals
from penguin.common import EMULATION_STOP
_defer_stop_signals()
time.sleep(0.2)
print(EMULATION_STOP.reason, flush=True)   # ...it is held for QEMU
"""


def test_emulation_child_holds_a_stop_sent_while_it_starts(monkeypatch):
    """Review: a stop that reached the child before its handler was installed
    killed it (default action), and the run then exited 0 with no results."""
    import sys
    stop = manager.GracefulStop()
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src") + os.pathsep + os.environ.get("PYTHONPATH", ""))
    before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    p = stop.spawn([sys.executable, "-c", SPAWNED], env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == before
        os.kill(p.pid, signal.SIGTERM)
        out, _ = p.communicate(timeout=60)
    finally:
        p.kill()
    assert p.returncode == 0
    blocked, reason = out.split("\n")[:2]
    assert {int(signal.SIGTERM), int(signal.SIGUSR1)} <= set(eval(blocked))
    assert reason == "SIGTERM"


# The core plugin's older graceful stop is a SIGUSR1, which callers may send to
# the emulation's whole process group (e.g. coreutils timeout signals its
# group). Review found that the helpers the emulation spawns took SIGUSR1's
# default action and died before plugin uninit(), so the VPN's pcap/log could
# not flush. They now start with SIGUSR1 ignored and are stopped by their owners.

def _alive_after_sigusr1(proc):
    import time
    os.kill(proc.pid, signal.SIGUSR1)
    time.sleep(0.3)
    return proc.poll() is None


def test_helper_wrapper_ignores_the_graceful_stop_signal():
    from penguin.common import ignoring_graceful_stop
    plain = subprocess.Popen(["sleep", "30"])
    wrapped = subprocess.Popen(ignoring_graceful_stop(["sleep", "30"]))
    try:
        assert not _alive_after_sigusr1(plain)   # what the helpers did before
        assert _alive_after_sigusr1(wrapped)
        wrapped.terminate()                      # their owners still stop them
        assert wrapped.wait(timeout=5) == -signal.SIGTERM
    finally:
        for p in (plain, wrapped):
            p.kill()
            p.wait()


def test_vpn_helpers_start_ignoring_the_graceful_stop(tmp_path, monkeypatch):
    import importlib.util
    import sys
    import types

    from penguin.common import ignoring_graceful_stop
    sys.modules.setdefault("jc", types.ModuleType("jc"))
    spec = importlib.util.spec_from_file_location(
        "vpn_plugin_teardown", str(REPO_ROOT / "pyplugins" / "actuation" / "vpn.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    launched = []
    monkeypatch.setattr(mod.subprocess, "Popen",
                        lambda cmd, **kw: launched.append(cmd) or SimpleNamespace(pid=0))
    monkeypatch.setattr(mod, "running_vpns", [])
    vpn = mod.VPN.__new__(mod.VPN)
    vpn.outdir = str(tmp_path)
    vpn.logger = logging.getLogger("test-vpn")
    vpn.launch_host_vpn(3, str(tmp_path / "vsock"), str(tmp_path / "uds"), log=True, pcap=True)
    prefix = ignoring_graceful_stop([])
    assert len(launched) == 2
    assert all(cmd[:len(prefix)] == prefix for cmd in launched)


def test_gateway_survives_the_graceful_stop(tmp_path):
    from penguin.penguin_run import _launch_gateway, _terminate_gateway
    gateway = tmp_path / "gateway.py"
    gateway.write_text("import time\ntime.sleep(30)\n")
    proc = _launch_gateway("telnet", str(gateway), 0, str(tmp_path / "uds"), 1, out_dir=str(tmp_path))
    try:
        assert proc is not None
        assert _alive_after_sigusr1(proc)
    finally:
        _terminate_gateway(proc)


# A container engine with state: containers and the networks attached to
# them, network labels, and a log of every call. With "podman3" set, a
# `network inspect --format` template prints an error and nothing, exits 0
# (podman 3.4 has no .Containers). "busy" maps a network to how many more
# `network rm` calls fail, as while the daemon detaches an endpoint.
STATEFUL_ENGINE = r'''import json, sys
state_path = sys.argv[0] + ".json"
st = json.load(open(state_path))
a = sys.argv[1:]
st["log"].append(" ".join(a))
out, rc = "", 0
def save():
    json.dump(st, open(state_path, "w"))
def attached(nw):
    return [c for c, nets in st["containers"].items() if nw in nets]
def opt(name):
    return a[a.index(name) + 1] if name in a else None
if a[:1] == ["ps"]:
    f = opt("--filter") or ""
    if f.startswith("network="):
        out = "".join(c + "\n" for c in attached(f[len("network="):]))
elif a[:1] == ["inspect"]:
    rest = [x for i, x in enumerate(a[1:], 1)
            if not x.startswith("-") and a[i - 1] not in ("--type", "--format")]
    name, fmt = rest[0], opt("--format") or ""
    if name not in st["containers"]:
        rc = 1
    elif "State.Running" in fmt:
        out = ("false" if name in st.get("stopped", []) else "true") + "\n"
    elif "Config.Cmd" in fmt:
        out = st.get("cmds", {}).get(name, "penguin") + "\n"
    else:
        out = "".join(n + "\n" for n in st["containers"][name])
elif a[:1] == ["exec"]:
    # Run the command here, against the test's stand-in /proc only.
    import os, subprocess
    assert os.environ.get("PENGUIN_PROC_ROOT"), "exec needs a stand-in proc root"
    st["log"][-1] = "exec " + a[1] + " " + a[2]
    save()
    rc = subprocess.run(a[2:]).returncode
    st = json.load(open(state_path))
elif a[:2] == ["network", "ls"]:
    f = opt("--filter")
    for nw, labels in st["networks"].items():
        if f is None:
            out += nw + "\n"
        else:
            k, _, v = f[len("label="):].partition("=")
            if k in labels and (not v or labels[k] == v):
                out += nw + "\n"
elif a[:2] == ["network", "inspect"]:
    if a[2] not in st["networks"]:
        rc = 1
    elif "--format" not in a:
        out = "[]\n"
    elif st.get("podman3"):
        sys.stderr.write("Error: template: inspect:1: can't evaluate field Containers\n")
    else:
        out = f"{len(attached(a[2]))}\n"
elif a[:2] == ["network", "rm"]:
    busy = st.setdefault("busy", {})
    for nw in a[2:]:
        if busy.get(nw, 0) > 0:
            busy[nw] -= 1
            rc = 1
        elif nw in st["networks"] and not attached(nw):
            del st["networks"][nw]
        else:
            rc = 1
elif a[:1] in (["stop"], ["rm"]):
    rc = 0 if st["containers"].pop(a[-1], None) is not None else 1
save()
sys.stdout.write(out)
sys.exit(rc)
'''


def _down(tmp_path, state, *args, **env_extra):
    import json
    engine = tmp_path / "bin" / "fake-engine"
    engine.parent.mkdir(exist_ok=True)
    import sys
    # this interpreter, not /usr/bin/env (absent in the nix check sandbox)
    engine.write_text(f"#!{sys.executable}\n" + STATEFUL_ENGINE)
    engine.chmod(0o755)
    state.setdefault("log", [])
    (tmp_path / "bin" / "fake-engine.json").write_text(json.dumps(state))
    env = dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine),
               PATH=f"{engine.parent}:{os.environ['PATH']}", PENGUIN_STOP_TIMEOUT="1")
    env.update(env_extra)
    proc = subprocess.run(["bash", str(WRAPPER), *args], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    return json.loads((tmp_path / "bin" / "fake-engine.json").read_text()), proc.stdout + proc.stderr


OWNED = {"penguin.network": "1"}

# Review (podman 3.4): `network inspect --format '{{len .Containers}}'` printed
# nothing there, so down waited 10 s per network and removed none, and the
# sweep found nothing. Each network test also runs against that engine.
ENGINE_FLAVOURS = pytest.mark.parametrize("podman3", [False, True], ids=["docker", "podman3"])


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@ENGINE_FLAVOURS
def test_down_removes_only_this_runs_networks(tmp_path, podman3):
    state = {
        "containers": {"proj-ctr": ["nw_1"], "other-ctr": ["nw_2"]},
        "networks": {
            "nw_1": dict(OWNED, **{"penguin.container": "proj-ctr"}),    # attached
            "nw_9": dict(OWNED, **{"penguin.container": "proj-ctr"}),    # leaked by an earlier run
            "nw_2": dict(OWNED, **{"penguin.container": "other-ctr"}),   # another run, attached
            "nw_3": dict(OWNED, **{"penguin.container": "starting-ctr"}),  # another run, not attached yet
            "nw_4": dict(OWNED),                                          # unlabelled, dangling
        },
    }
    state["podman3"] = podman3
    after, out = _down(tmp_path, state, "--name", "proj-ctr", "down")
    assert sorted(after["networks"]) == ["nw_2", "nw_3", "nw_4"]
    assert list(after["containers"]) == ["other-ctr"]
    assert "Removed network: nw_1" in out and "Removed network: nw_9" in out
    assert "2 dangling penguin network(s) remain; `penguin down --all-dangling` removes them" in out
    assert "still has attached containers" not in out


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@ENGINE_FLAVOURS
def test_down_waits_for_the_endpoint_to_detach(tmp_path, podman3):
    # After a stop the daemon detaches the endpoint asynchronously, and
    # `network rm` is refused until it has.
    state = {"containers": {"proj-ctr": ["nw_1"]}, "busy": {"nw_1": 2}, "podman3": podman3,
             "networks": {"nw_1": dict(OWNED, **{"penguin.container": "proj-ctr"})}}
    after, out = _down(tmp_path, state, "--name", "proj-ctr", "down")
    assert after["networks"] == {}
    assert "Removed network: nw_1" in out
    assert [c for c in after["log"] if c.startswith("network rm")] == ["network rm nw_1"] * 3


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_leaves_a_network_another_container_holds(tmp_path):
    import time
    state = {"containers": {"proj-ctr": ["nw_1"], "other-ctr": ["nw_1"]},
             "networks": {"nw_1": dict(OWNED, **{"penguin.container": "proj-ctr"})}}
    start = time.monotonic()
    after, out = _down(tmp_path, state, "--name", "proj-ctr", "down")
    assert time.monotonic() - start < 30
    assert list(after["networks"]) == ["nw_1"]
    assert "Network nw_1 still has attached containers; left in place." in out


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@ENGINE_FLAVOURS
def test_down_without_a_container_points_to_the_sweep(tmp_path, podman3):
    # Review: a plain `down` finds the run by its container's penguin.root
    # label. With the container already gone it removed none of the run's
    # leaked networks (the old global sweep did), and with a fixed subnet the
    # next run then failed. It still removes nothing, but says what is left.
    state = {"containers": {}, "networks": {"nw_5": dict(OWNED, **{"penguin.container": "gone-ctr"})}}
    state["podman3"] = podman3
    after, out = _down(tmp_path, state, "down")
    assert "No penguin container found to remove." in out
    assert "1 dangling penguin network(s) remain; `penguin down --all-dangling` removes them" in out
    assert list(after["networks"]) == ["nw_5"]


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@ENGINE_FLAVOURS
def test_no_hint_without_dangling_networks(tmp_path, podman3):
    state = {"containers": {"other-ctr": ["nw_2"]}, "networks": {"nw_2": dict(OWNED)}}
    state["podman3"] = podman3
    after, out = _down(tmp_path, state, "down")
    assert "dangling" not in out


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_subnet_in_use_error_points_to_the_sweep():
    # The subnet error itself: the wrapper calls the hint right after it.
    text = WRAPPER.read_text()
    err = text.index("could not create a network for requested subnet")
    assert text.index("dangling_networks_hint >&2", err) - err < 200


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@ENGINE_FLAVOURS
def test_down_all_dangling_is_the_explicit_sweep(tmp_path, podman3):
    state = {
        "containers": {"other-ctr": ["nw_2"]},
        "networks": {"nw_2": dict(OWNED), "nw_3": dict(OWNED), "nw_4": {}},
    }
    state["podman3"] = podman3
    after, out = _down(tmp_path, state, "--name", "gone-ctr", "down", "--all-dangling")
    # nw_4 has no label but the legacy nw_ prefix, so it is swept too
    assert sorted(after["networks"]) == ["nw_2"]
    assert "Reaped 2 dangling penguin network(s)." in out


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_name_gets_the_ci_name_suffix(tmp_path):
    # Review: run, compose, guest_cmd and shell append PENGUIN_NAME_SUFFIX to
    # --name, but down did not, so `--name X down` missed the container.
    state = {"containers": {"proj-ctr-pod7": [], "proj-ctr": []}, "networks": {}}
    after, out = _down(tmp_path, state, "--name", "proj-ctr", "down", PENGUIN_NAME_SUFFIX="pod7")
    assert list(after["containers"]) == ["proj-ctr"]
    assert "Removed container: proj-ctr-pod7" in out


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_rejects_an_unknown_option(tmp_path):
    # Review: a typo such as --all-danglin was silently ignored.
    import json
    state = {"containers": {"proj-ctr": []}, "networks": {}}
    with pytest.raises(AssertionError, match="unknown option for down: --all-danglin"):
        _down(tmp_path, state, "--name", "proj-ctr", "down", "--all-danglin")
    after = json.loads((tmp_path / "bin" / "fake-engine.json").read_text())
    assert list(after["containers"]) == ["proj-ctr"]
    assert after["log"] == []


# A stand-in for `penguin run` typed into a shell session: on SIGTERM it takes
# a moment to write its final results, then exits.
SESSION_RUN = r"""
import signal, sys, time
def h(s, f):
    time.sleep(0.5)
    open(sys.argv[1], "w").write("done")
    sys.exit(0)
signal.signal(signal.SIGTERM, h)
open(sys.argv[1] + ".up", "w").close()
time.sleep(60)
"""


def _proc_entry(root, pid, *argv):
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_on_a_shell_session_stops_penguin_in_it_and_removes_at_once(tmp_path):
    # Review found: a `penguin shell` session's PID 1 is an interactive bash,
    # which ignores SIGTERM, so `stop -t` always waited the full grace period,
    # and a penguin run inside the session never got the signal anyway.
    import sys
    import time
    final = tmp_path / "final"
    run = subprocess.Popen([sys.executable, "-c", SESSION_RUN, str(final)])
    bystanders = [subprocess.Popen(["sleep", "30"]) for _ in range(4)]
    # Reap it as soon as it exits, as its parent in the session would: an
    # unreaped zombie still answers kill -0.
    import threading
    threading.Thread(target=run.wait, daemon=True).start()
    try:
        assert _wait_for(tmp_path / "final.up")
        root = tmp_path / "proc"
        _proc_entry(root, 1, "bash")
        _proc_entry(root, run.pid, "/usr/bin/python3", "/usr/local/bin/penguin", "run", "proj")
        _proc_entry(root, bystanders[0].pid, "bash")
        _proc_entry(root, bystanders[1].pid, "/usr/bin/python3", "-m", "penguin.penguin_run", "proj")
        # Review: anything with a `penguin` argv[1] was signalled.
        _proc_entry(root, bystanders[2].pid, "vim", "penguin")
        _proc_entry(root, bystanders[3].pid, "/usr/bin/tee", "/tmp/penguin")
        state = {"containers": {"shell-ctr": []}, "cmds": {"shell-ctr": "bash"}, "networks": {}}
        start = time.monotonic()
        after, _ = _down(tmp_path, state, "--name", "shell-ctr", "down",
                         PENGUIN_PROC_ROOT=str(root), PENGUIN_STOP_TIMEOUT="20")
        elapsed = time.monotonic() - start
        assert final.read_text() == "done"
        assert run.wait(timeout=5) == 0
        assert elapsed < 15
        assert all(b.poll() is None for b in bystanders)
        assert not any(c.startswith("stop") for c in after["log"])
        assert after["log"].index("exec shell-ctr sh") < after["log"].index("rm -f shell-ctr")
        assert after["containers"] == {}
    finally:
        for p in [run, *bystanders]:
            p.kill()
            p.wait()


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_on_a_shell_session_finds_each_form_of_penguin(tmp_path):
    # The image runs the nix wrapper's .penguin-wrapped under python3.13; a
    # plain install runs `penguin` itself or under an interpreter.
    import sys
    forms = [("/nix/store/x-python3/bin/python3.13", "/nix/store/y-penguin/bin/.penguin-wrapped", "run"),
             ("/usr/local/bin/penguin", "run", "proj"),
             ("bash", "/usr/local/bin/penguin", "run")]
    runs = [subprocess.Popen([sys.executable, "-c", SESSION_RUN, str(tmp_path / f"final{i}")])
            for i in range(len(forms))]
    import threading
    for r in runs:
        threading.Thread(target=r.wait, daemon=True).start()
    try:
        assert all(_wait_for(tmp_path / f"final{i}.up") for i in range(len(forms)))
        root = tmp_path / "proc"
        _proc_entry(root, 1, "bash")
        for r, argv in zip(runs, forms):
            _proc_entry(root, r.pid, *argv)
        state = {"containers": {"shell-ctr": []}, "cmds": {"shell-ctr": "bash"}, "networks": {}}
        after, out = _down(tmp_path, state, "--name", "shell-ctr", "down",
                           PENGUIN_PROC_ROOT=str(root), PENGUIN_STOP_TIMEOUT="20")
        assert all((tmp_path / f"final{i}").read_text() == "done" for i in range(len(forms)))
        assert "up to 20 s" in out
    finally:
        for r in runs:
            r.kill()
            r.wait()


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_on_an_idle_shell_session_does_not_wait(tmp_path):
    import time
    root = tmp_path / "proc"
    _proc_entry(root, 1, "bash")
    state = {"containers": {"shell-ctr": []}, "cmds": {"shell-ctr": "/bin/bash"}, "networks": {}}
    start = time.monotonic()
    after, _ = _down(tmp_path, state, "--name", "shell-ctr", "down",
                     PENGUIN_PROC_ROOT=str(root), PENGUIN_STOP_TIMEOUT="20")
    assert time.monotonic() - start < 10
    assert not any(c.startswith("stop") for c in after["log"])
    assert after["containers"] == {}


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_on_a_run_container_still_stops_gracefully(tmp_path):
    state = {"containers": {"run-ctr": []}, "cmds": {"run-ctr": "penguin"}, "networks": {}}
    after, _ = _down(tmp_path, state, "--name", "run-ctr", "down")
    assert after["log"].index("stop -t 1 run-ctr") < after["log"].index("rm -f run-ctr")
    assert not any(c.startswith("exec") for c in after["log"])


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
@pytest.mark.parametrize("name", ["proj-ctr", ""], ids=["named", "unnamed"])
def test_new_networks_are_labelled_with_their_container(tmp_path, name):
    # down finds a run's leftover networks by this label. With no container
    # name there is no label, and the empty option list must still expand
    # under `set -u` (bash before 4.4, e.g. macOS /bin/bash, treats a bare
    # "${arr[@]}" of an empty array as unbound).
    log = tmp_path / "engine.log"
    engine = tmp_path / "fake-engine"
    engine.write_text(FAKE_ENGINE.format(log=log))
    engine.chmod(0o755)
    script = (
        "set -eu\n"
        'eval "$(sed -n -e "/^generate_network_name() {/,/^}/p" '
        '-e "/^create_subnet_network() {/,/^}/p" "$1")"\n'
        'ENGINE=$2 container_name=$3\n'
        "create_subnet_network 10.9.8.0/24\n"
    )
    proc = subprocess.run(["bash", "-c", script, "bash", str(WRAPPER), str(engine), name],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    (create,) = [c for c in log.read_text().splitlines() if c.startswith("network create")]
    assert "--label penguin.network=1" in create
    if name:
        assert f"--label penguin.container={name}" in create
    else:
        assert "penguin.container" not in create


@needs_wrapper
def test_all_dangling_leaves_containers_alone(tmp_path):
    # Review: the hint after a failed `run --subnet` says to use it, from the
    # directory whose own run may be what holds the subnet. It stopped that run.
    state = {"containers": {"proj-ctr": ["nw_1"]}, "networks": {"nw_1": dict(OWNED), "nw_2": dict(OWNED)}}
    after, out = _down(tmp_path, state, "--name", "proj-ctr", "down", "--all-dangling")
    assert list(after["containers"]) == ["proj-ctr"]
    assert list(after["networks"]) == ["nw_1"]
    assert "Reaped 1 dangling penguin network(s)." in out


@needs_wrapper
def test_all_dangling_says_when_there_are_none(tmp_path):
    _, out = _down(tmp_path, {"containers": {}, "networks": {}}, "down", "--all-dangling")
    assert "No dangling penguin networks." in out


@needs_wrapper
def test_down_accepts_the_full_name_with_the_ci_suffix(tmp_path):
    # Review: the name `docker ps` shows got the suffix a second time, and the
    # container that main's `down` removed was not found.
    state = {"containers": {"proj-ctr-pod7": [], "proj-ctr": []}, "networks": {}}
    after, out = _down(tmp_path, state, "--name", "proj-ctr-pod7", "down", PENGUIN_NAME_SUFFIX="pod7")
    assert list(after["containers"]) == ["proj-ctr"]
    assert "Removed container: proj-ctr-pod7" in out


@needs_wrapper
def test_down_rejects_a_path_that_does_not_exist(tmp_path):
    # Review: a mistyped project path was ignored, and the current
    # directory's run was stopped instead.
    state = {"containers": {"proj-ctr": []}, "networks": {}}
    with pytest.raises(AssertionError, match="down: no such file or directory: projcets/x"):
        _down(tmp_path, state, "down", "projcets/x")


@needs_wrapper
def test_down_on_a_stopped_shell_session_prints_no_engine_error(tmp_path):
    state = {"containers": {"shell-ctr": []}, "cmds": {"shell-ctr": "bash"}, "networks": {}, "stopped": ["shell-ctr"]}
    after, out = _down(tmp_path, state, "--name", "shell-ctr", "down", PENGUIN_PROC_ROOT=str(tmp_path))
    assert after["containers"] == {}
    assert not any(c.startswith("exec") for c in after["log"])
