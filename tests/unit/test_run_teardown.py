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


def test_sigterm_is_forwarded_once_as_sigusr1(monkeypatch):
    handlers = {}
    sent = []
    monkeypatch.setattr(manager.signal, "signal", lambda sig, h: handlers.__setitem__(sig, h))
    monkeypatch.setattr(manager.os, "getpgid", lambda pid: pid + 1000)
    monkeypatch.setattr(manager.os, "killpg", lambda pgid, sig: sent.append((pgid, sig)))

    runner = manager.PandaRunner()
    runner.forward_sigterm_as_graceful_stop(SimpleNamespace(pid=42))
    handlers[signal.SIGTERM](signal.SIGTERM, None)
    handlers[signal.SIGTERM](signal.SIGTERM, None)   # a second TERM does not escalate
    assert sent == [(1042, signal.SIGUSR1)]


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


def test_core_acts_on_sigusr1_without_the_main_thread(tmp_path, monkeypatch):
    """The emulation's main thread sits in C, so the Python-level handler may
    never run; the watcher thread must do the graceful stop on its own."""
    import threading
    import time

    from penguin.testing import load_pyplugin

    lp = load_pyplugin(str(REPO_ROOT / "pyplugins" / "core" / "core.py"),
                       outdir=tmp_path, call_init=False)
    core = lp.plugin
    core.outdir = str(tmp_path)
    core._graceful_lock = threading.Lock()
    core._graceful_started = False
    ended = []
    core.panda = SimpleNamespace(end_analysis=lambda: ended.append(True))
    unloads = []
    monkeypatch.setattr(type(core).graceful_shutdown.__globals__["plugins"], "unload_all",
                        lambda: unloads.append(True), raising=False)

    # In the real run graceful_shutdown is also the Python-level handler; a
    # no-op one here shows the watcher does not depend on it running.
    old_handler = signal.signal(signal.SIGUSR1, lambda s, f: None)
    try:
        core._start_signal_watcher()
        os.kill(os.getpid(), signal.SIGUSR1)
        deadline = time.monotonic() + 5
        while not ended and time.monotonic() < deadline:
            time.sleep(0.05)
        # A second delivery (e.g. the main-thread handler) is a no-op.
        core.graceful_shutdown(signal.SIGTERM, None)
    finally:
        signal.set_wakeup_fd(-1)
        signal.signal(signal.SIGUSR1, old_handler)
    assert ended == [True] and unloads == [True]
    assert (tmp_path / ".ran").exists()
