"""Shutdown requests wait for pending work (#947).

``request_shutdown()`` ends the run only once no work registered with ``begin_work()``
is left, so a plugin finishing does not cut off another plugin's work in progress.
"""
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from penguin import plugin_manager
from penguin.plugin_manager import IGLOOPluginManager
from penguin.testing import load_pyplugin

PYPLUGINS = Path(__file__).resolve().parents[2] / "pyplugins" / "actuation"
BIND = ("tcp", "192.168.0.1", 80, 8080, "127.0.0.1", "httpd")


class FakePanda:
    ended = 0

    def end_analysis(self):
        self.ended += 1


@pytest.fixture
def manager():
    mgr = IGLOOPluginManager()
    mgr.initialize(FakePanda(), {})
    yield mgr
    if mgr._shutdown_thread is not None:
        mgr._shutdown_thread.join(timeout=5)


def ended_after(manager, seconds):
    """How many times the run was ended, after waiting up to ``seconds`` for the request."""
    deadline = time.monotonic() + seconds
    while manager._shutdown_thread is None and time.monotonic() < deadline:
        time.sleep(0.01)
    if manager._shutdown_thread is not None:
        manager._shutdown_thread.join(timeout=max(0, deadline - time.monotonic()))
    return manager.panda.ended


def test_with_no_pending_work_the_run_ends_at_once(manager):
    manager.request_shutdown("test", "done")
    assert ended_after(manager, 5) == 1


def test_the_run_waits_for_pending_work(manager):
    work = manager.begin_work("busy")
    manager.request_shutdown("test", "done")
    assert ended_after(manager, 0.5) == 0

    work.done()
    assert ended_after(manager, 5) == 1


def test_stuck_work_is_given_up_on(manager, monkeypatch):
    monkeypatch.setattr(plugin_manager, "SHUTDOWN_WAIT", 0.3)
    manager.begin_work("stuck")
    manager.request_shutdown("test", "done")
    assert ended_after(manager, 5) == 1


def test_work_that_says_it_takes_longer_is_waited_for(manager, monkeypatch):
    monkeypatch.setattr(plugin_manager, "SHUTDOWN_WAIT", 0.3)
    manager.begin_work("slow fetch", expected_s=1.5)
    manager.request_shutdown("test", "done")
    assert ended_after(manager, 1.0) == 0, "cut off before its expected end"
    assert ended_after(manager, 5) == 1, "stuck work must still be given up on"


def test_work_started_after_the_request_does_not_extend_the_wait(manager, monkeypatch):
    monkeypatch.setattr(plugin_manager, "SHUTDOWN_WAIT", 0.5)
    manager.begin_work("stuck")
    manager.request_shutdown("test", "done")
    time.sleep(0.1)
    manager.begin_work("late", expected_s=60)
    assert ended_after(manager, 5) == 1


def test_fetch_web_says_how_long_its_queue_takes(tmp_path, manager):
    # A fetch_delay over SHUTDOWN_WAIT used to be cut off mid-delay, and binds
    # are fetched one at a time.
    release = threading.Event()
    lp = load_fetch_web(tmp_path, manager, lambda *a: release.wait(5), fetch_delay=300)
    try:
        now = time.monotonic()
        lp.dispatch("on_bind", *BIND)
        lp.dispatch("on_bind", "tcp", "192.168.0.2", 443, 8443, "127.0.0.1", "httpd")
        first, second = [w.due - now for w in manager._pending_work]
        assert first >= 330
        assert second >= 660
    finally:
        release.set()


def test_the_first_request_wins(manager):
    manager.request_shutdown("test", "first")
    manager.request_shutdown("test", "second")
    assert ended_after(manager, 5) == 1


def test_the_requester_is_recorded(manager):
    # The core plugin reports the run's end reason as "plugin_request".
    assert manager.shutdown_requested_by is None
    manager.request_shutdown(SimpleNamespace(name="verifier"), "all tests passed")
    manager.request_shutdown("other", "later")
    assert manager.shutdown_requested_by == "verifier"
    assert manager.shutdown_reason == "all tests passed"
    ended_after(manager, 5)


def load_fetch_web(tmp_path, manager, fetch, **args):
    lp = load_pyplugin(str(PYPLUGINS / "fetch_web.py"), outdir=tmp_path,
                       args={"fetch_delay": 0, **args},
                       doubles={"begin_work": manager.begin_work,
                                "request_shutdown": manager.request_shutdown})
    lp.plugin.fetch = fetch
    return lp


def test_fetch_web_releases_queued_binds_when_it_stops(tmp_path, manager):
    """With shutdown_after_www, binds still queued after the first fetch are released
    rather than holding the run until the wait gives up."""
    release = threading.Event()
    lp = load_fetch_web(tmp_path, manager, lambda *a: release.wait(5), shutdown_after_www=True)
    try:
        lp.dispatch("on_bind", *BIND)
        lp.dispatch("on_bind", "tcp", "192.168.0.2", 443, 8443, "127.0.0.1", "httpd")
    finally:
        release.set()

    assert ended_after(manager, 5) == 1
    assert manager._pending_work == []


def test_run_on_bind_finishing_does_not_cut_off_a_fetch(tmp_path, manager):
    """#947: run_on_bind's commands succeed while fetch_web is still fetching."""
    release = threading.Event()
    lp = load_fetch_web(tmp_path, manager, lambda *a: release.wait(5))
    run = load_pyplugin(str(PYPLUGINS / "run_on_bind.py"), outdir=tmp_path,
                        args={"commands": [{"mode": "host", "run": "true"}], "delay": 0,
                              "shutdown_after_cmd": True},
                        doubles={"request_shutdown": manager.request_shutdown})
    run.plugin.run_commands = lambda *a: True

    try:
        lp.dispatch("on_bind", *BIND)
        run.plugin._run_attempt("192.168.0.1:80", "127.0.0.1", 8080, time.time())
        assert ended_after(manager, 0.5) == 0, "the run ended while fetch_web was fetching"
    finally:
        release.set()

    assert ended_after(manager, 5) == 1


def test_unload_runs_uninit_once(manager):
    # unload_all() is reached from several shutdown paths in one run; each
    # plugin's uninit() must still run only once.
    calls = []

    class P(plugin_manager.Plugin):
        def uninit(self):
            calls.append(self)

    p = P.__new__(P)
    manager.unload(p)
    manager.unload(p)
    assert calls == [p]


def test_unload_all_runs_unload_last_plugins_after_the_rest(manager):
    # Reverse load order, except unload_last plugins go after every other one.
    import datetime
    order = []

    class Normal(plugin_manager.Plugin):
        def uninit(self):
            order.append(self.tag)

    class Late(Normal):
        unload_last = True

    plugins = {}
    for i, (cls, tag) in enumerate([(Normal, "a"), (Late, "late"), (Normal, "b")]):
        p = cls.__new__(cls)
        p.tag = tag
        p.load_time = datetime.datetime(2026, 1, 1, 0, 0, i)
        plugins[tag] = p
    manager.plugins = plugins
    manager.unload_all()
    manager.unload_all()
    assert order == ["b", "a", "late"]


def test_drain_finishes_before_unload_and_never_retries_after_cleanup(manager):
    order = []

    class Publisher(plugin_manager.Plugin):
        load_time = 1

        def drain_before_unload(self):
            order.append("start")
            manager.unload_all()  # re-entry must not wait or close the subscriber
            order.append("finish")
            raise RuntimeError("drain failed")

    class Subscriber(plugin_manager.Plugin):
        load_time = 2

        def uninit(self):
            order.append("unload")

    manager.plugins = dict(source=Publisher(), observer=Subscriber())
    manager.unload_all()
    manager.unload_all()  # run-loop finally, after QEMU cleanup
    assert order == ["start", "finish", "unload"]


def test_drain_first_drains_before_a_plugin_loaded_later(manager):
    order = []

    class Report(plugin_manager.Plugin):
        load_time = 1
        drain_first = True

        def drain_before_unload(self):
            order.append("report")

    class Ring(plugin_manager.Plugin):
        load_time = 2

        def drain_before_unload(self):
            order.append("ring")

    manager.plugins = dict(report=Report(), ring=Ring())
    manager.unload_all()
    assert order == ["report", "ring"]


def test_concurrent_unload_all_waits_for_the_drain_then_unloads(manager):
    """A second shutdown path on another thread (PANDA pre-shutdown, the
    signal watcher) must not return before the final files exist."""
    in_drain, release, uninit = threading.Event(), threading.Event(), []

    class Publisher(plugin_manager.Plugin):
        load_time = 1

        def drain_before_unload(self):
            in_drain.set()
            release.wait(5)

    class Subscriber(plugin_manager.Plugin):
        load_time = 2

        def uninit(self):
            uninit.append("files written")
    manager.plugins = dict(a=Publisher(), b=Subscriber())
    first = threading.Thread(target=manager.unload_all)
    first.start()
    assert in_drain.wait(5)
    second = threading.Thread(target=manager.unload_all)
    second.start()
    second.join(0.2)
    assert second.is_alive() and uninit == []   # waiting, not returned
    release.set()
    second.join(5)
    first.join(5)
    assert not second.is_alive() and uninit == ["files written"]


def test_waiting_for_another_threads_drain_is_bounded(manager, monkeypatch):
    """A drain that hangs (a consumer stuck, or one that needs the BQL this
    caller holds) must not hang shutdown."""
    monkeypatch.setattr(plugin_manager, "UNINIT_WAIT", 0.1)
    in_drain, release, uninit = threading.Event(), threading.Event(), []

    class Publisher(plugin_manager.Plugin):
        load_time = 1

        def drain_before_unload(self):
            in_drain.set()
            release.wait(5)

    class Subscriber(plugin_manager.Plugin):
        load_time = 2

        def uninit(self):
            uninit.append("files written")
    manager.plugins = dict(a=Publisher(), b=Subscriber())
    manager.logger = Mock()
    first = threading.Thread(target=manager.unload_all, daemon=True)
    first.start()
    assert in_drain.wait(5)
    manager.unload_all()                 # returns after UNINIT_WAIT
    assert uninit == ["files written"]
    assert "still running" in str(manager.logger.warning.call_args)
    release.set()
    first.join(5)
    assert uninit == ["files written"]   # once


def test_unload_all_continues_past_an_uninit_that_raises(manager, monkeypatch):
    # Review found that one raising uninit() (e.g. the VPN's wait timing out)
    # stopped unload_all() there: later plugins lost their final files and
    # the caller never ended the run.
    import datetime
    order = []

    class Ok(plugin_manager.Plugin):
        def uninit(self):
            order.append(self.tag)

    class Broken(Ok):
        def uninit(self):
            order.append(self.tag)
            raise RuntimeError("uninit failed")

    plugins = {}
    for i, (tag, cls) in enumerate([("a", Ok), ("broken", Broken), ("c", Ok)]):
        p = cls.__new__(cls)
        p.tag = tag
        p.load_time = datetime.datetime(2026, 1, 1, 0, 0, i)
        plugins[tag] = p
    manager.plugins = plugins
    logged = []
    monkeypatch.setattr(manager.logger, "exception", logged.append)
    manager.unload_all()
    assert order == ["c", "broken", "a"]
    assert len(logged) == 1 and "Broken.uninit() failed" in logged[0]


def _in_uninit_on_thread(manager, release):
    """Start unload() of a plugin whose uninit() blocks until ``release`` is set,
    on another thread; return once that uninit() is running."""
    started = threading.Event()

    class Slow(plugin_manager.Plugin):
        def uninit(self):
            started.set()
            release.wait(10)

    p = Slow.__new__(Slow)
    t = threading.Thread(target=manager.unload, args=(p,))
    t.start()
    assert started.wait(5)
    return p, t


def test_second_unload_waits_for_an_uninit_still_running(manager):
    # Two shutdown paths can call unload_all() at once (e.g. the core signal
    # watcher and PANDA's pre-shutdown). The second must not move past a
    # plugin whose uninit() the first is still running.
    release = threading.Event()
    p, t = _in_uninit_on_thread(manager, release)
    threading.Timer(0.3, release.set).start()
    start = time.monotonic()
    manager.unload(p)
    assert release.is_set(), "unload() returned while uninit() was still running"
    assert time.monotonic() - start >= 0.25
    t.join(5)


def test_wait_for_a_stuck_uninit_is_bounded(manager, monkeypatch):
    monkeypatch.setattr(plugin_manager, "UNINIT_WAIT", 0.3)
    release = threading.Event()
    p, t = _in_uninit_on_thread(manager, release)
    try:
        start = time.monotonic()
        manager.unload(p)
        assert time.monotonic() - start < 3
    finally:
        release.set()
        t.join(5)


def test_reentrant_unload_from_uninit_does_not_wait(manager, monkeypatch):
    monkeypatch.setattr(plugin_manager, "UNINIT_WAIT", 5)
    calls = []

    class P(plugin_manager.Plugin):
        def uninit(self):
            calls.append(1)
            manager.unload(self)  # e.g. uninit() ending the run

    start = time.monotonic()
    manager.unload(P.__new__(P))
    assert calls == [1]
    assert time.monotonic() - start < 2
