"""A run that is stopped (not killed) still unloads its plugins.

- ``penguin run`` turns SIGTERM into the existing graceful SIGUSR1 stop of the
  emulation child, once.
- A run with no timeout says how to stop it without losing results.
- The wrapper's ``down`` stops the container gracefully before removing it.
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
    sent = []
    monkeypatch.setattr(manager.os, "getpgid", lambda pid: pid + 1000)
    monkeypatch.setattr(manager.os, "killpg", lambda pgid, sig: sent.append((pgid, sig)))
    return manager.GracefulStop(), sent


def test_sigterm_is_forwarded_once_to_every_running_emulation(monkeypatch):
    # compose runs one emulation per device, from worker threads
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop.register(SimpleNamespace(pid=43))
    stop._handler(signal.SIGTERM, None)
    stop._handler(signal.SIGTERM, None)   # a second TERM does not escalate
    assert sorted(sent) == [(1042, signal.SIGUSR1), (1043, signal.SIGUSR1)]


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


def test_after_a_stop_request_no_emulation_starts(monkeypatch):
    stop, sent = _stop(monkeypatch)
    stop.register(SimpleNamespace(pid=42))
    stop._handler(signal.SIGTERM, None)
    with pytest.raises(RuntimeError):
        stop.check_not_stopped()
    # one spawned in the window between the check and the request still stops
    stop.register(SimpleNamespace(pid=50))
    assert (1050, signal.SIGUSR1) in sent


GRACEFUL_CHILD = r"""
import os, signal, subprocess, sys, threading, time
from penguin.manager import GRACEFUL_STOP
out, mode = sys.argv[1], sys.argv[2]
GRACEFUL_STOP.install()
open(os.path.join(out, "ready"), "w").close()
if mode == "prep":
    time.sleep(60)
    sys.exit(0)
# a stand-in emulation per device: on SIGUSR1 it writes its final file
emu = ("import signal, sys, time\n"
       "def h(s, f):\n"
       "    open(sys.argv[1], 'w').write('done')\n"
       "    sys.exit(0)\n"
       "signal.signal(signal.SIGUSR1, h)\n"
       "open(sys.argv[1] + '.up', 'w').close()\n"
       "time.sleep(60)\n")
def device(i):
    GRACEFUL_STOP.check_not_stopped()
    p = subprocess.Popen([sys.executable, "-c", emu, os.path.join(out, f"final{i}")],
                         preexec_fn=os.setsid)
    GRACEFUL_STOP.register(p)
    p.wait()
    GRACEFUL_STOP.unregister(p)
threads = [threading.Thread(target=device, args=(i,)) for i in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
open(os.path.join(out, "summary"), "w").close()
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
        assert proc.wait(timeout=20) == 0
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
esac
exit 0
"""


@pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                    reason="needs the penguin wrapper and bash")
def test_down_stops_gracefully_before_removing(tmp_path):
    log = tmp_path / "engine.log"
    engine = tmp_path / "bin" / "fake-engine"
    engine.parent.mkdir()
    engine.write_text(FAKE_ENGINE.format(log=log))
    engine.chmod(0o755)
    env = dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine),
               PATH=f"{engine.parent}:{os.environ['PATH']}", PENGUIN_STOP_TIMEOUT="7")
    proc = subprocess.run(["bash", str(WRAPPER), "--name", "proj-ctr", "down"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text().splitlines()
    stop = calls.index("stop -t 7 proj-ctr")
    rm = calls.index("rm -f proj-ctr")
    assert stop < rm
    assert "Removed container: proj-ctr" in proc.stdout


class _Conf(dict):
    """The run config as core sees it: subscriptable, plus ``.args``."""

    @property
    def args(self):
        return dict(self)


@pytest.fixture
def initialised_core(tmp_path, monkeypatch):
    """The core plugin after its real __init__ (no timeout), with the run's
    end and unload recorded instead of performed. Restores the process's
    signal handlers and wakeup fd afterwards."""
    from penguin.testing import load_pyplugin

    saved = {s: signal.getsignal(s) for s in (signal.SIGUSR1, signal.SIGTERM)}
    try:
        lp = load_pyplugin(str(REPO_ROOT / "pyplugins" / "core" / "core.py"),
                           outdir=tmp_path,
                           args={"plugins": {"core": {}}, "conf": _Conf(core={}, env={}),
                                 "fs": "fs.tar.gz", "fw": "fw"})
        core = lp.plugin
        ended, unloads = [], []
        core.panda = SimpleNamespace(end_analysis=lambda: ended.append(True))
        monkeypatch.setattr(type(core).graceful_shutdown.__globals__["plugins"], "unload_all",
                            lambda: unloads.append(True), raising=False)
        yield core, ended, unloads
    finally:
        signal.set_wakeup_fd(-1)
        for s, h in saved.items():
            signal.signal(s, h)


def test_core_init_handles_sigusr1_and_sigterm(initialised_core):
    core, _, _ = initialised_core
    assert signal.getsignal(signal.SIGUSR1) == core.graceful_shutdown
    assert signal.getsignal(signal.SIGTERM) == core.graceful_shutdown


@pytest.mark.parametrize("sig", [signal.SIGUSR1, signal.SIGTERM], ids=["SIGUSR1", "SIGTERM"])
def test_core_stops_on_signal_without_the_main_thread(initialised_core, tmp_path, sig):
    """The emulation's main thread sits in C, so the Python-level handler may
    never run; the watcher thread that core's __init__ starts must do the
    graceful stop on its own."""
    import time

    core, ended, unloads = initialised_core
    # Stand in for a main thread that never gets to run Python handlers: a
    # no-op handler keeps the C-level wakeup write but does nothing itself.
    signal.signal(sig, lambda s, f: None)
    os.kill(os.getpid(), sig)
    deadline = time.monotonic() + 5
    while not ended and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ended == [True], "no graceful stop within 5 s without the main-thread handler"
    assert unloads == [True]
    assert (tmp_path / ".ran").exists()

    # A second delivery (e.g. the main-thread handler, late) is a no-op.
    core.graceful_shutdown(signal.SIGTERM, None)
    assert ended == [True] and unloads == [True]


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


def test_sigterm_while_spawning_stops_the_child_once_registered(monkeypatch):
    # Review found: a SIGTERM after Popen() returned but before register()
    # took the "nothing started" branch, exited 143, and left the emulation
    # child (in its own session) running.
    stop, sent = _stop(monkeypatch)
    with stop.spawning():
        p = SimpleNamespace(pid=42)       # the child exists...
        stop._handler(signal.SIGTERM, None)  # ...and the stop arrives: no exit
        stop.register(p)
    assert sent == [(1042, signal.SIGUSR1)]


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
    monkeypatch.setattr(manager.PandaRunner, "catch_and_forward_sigint", lambda self, p: None)
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    manager.PandaRunner().run(str(conf), str(tmp_path), str(tmp_path))
    assert sent == [(1042, signal.SIGUSR1)]


# The graceful stop is a SIGUSR1 to the emulation's whole process group
# (penguin run's forwarder, and coreutils timeout, which signals its group).
# Review found that the helpers the emulation spawns took SIGUSR1's default
# action and died before plugin uninit(), so the VPN's pcap/log could not
# flush. They now start with SIGUSR1 ignored and are stopped by their owners.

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
