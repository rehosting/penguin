"""VM snapshots, host side: how a save is run and how a failed one ends the run."""
import threading
from types import SimpleNamespace

import cffi
import pytest

from penguin import __main__ as penguin_main
from penguin import snapshots
from penguin.snapshots import SnapshotError
from pyplugins.compat import qemu_compat


@pytest.mark.parametrize("tag", ["", "../x", "a/b", "-S", ".x", "a\nb", "x" * 201])
def test_bad_tags_are_refused(tag):
    with pytest.raises(SnapshotError):
        snapshots.check_tag(tag)


def test_usual_tags_are_accepted():
    for tag in ("boot", "after login", "v1.2-rc_3"):
        snapshots.check_tag(tag)


# --- QEMU main loop ---------------------------------------------------------

class Engine:
    def __init__(self, ffi):
        self.ffi, self.running, self.queue, self.log, self.fail = ffi, True, [], [], None

    def qemu_get_aio_context(self):
        return self.ffi.cast("struct AioContext *", 1)

    def aio_bh_schedule_oneshot_full(self, ctx, cb, opaque, name):
        self.queue.append(lambda: cb(opaque))

    def runstate_is_running(self):
        return self.running

    def _set(self, errp, running, name):
        self.log.append(name)
        if self.fail == name:
            errp[0] = self.ffi.cast("struct Error *", 1)
        else:
            self.running = running

    def qmp_stop(self, errp):
        self._set(errp, False, "stop")

    def qmp_cont(self, errp):
        self._set(errp, True, "cont")

    def error_get_pretty(self, err):
        self.text = self.ffi.new("char[]", b"rejected")
        return self.text

    def error_free(self, err):
        self.log.append("free")


@pytest.fixture
def compat():
    q = object.__new__(qemu_compat.QemuCompat)
    q.ffi = cffi.FFI()
    q.ffi.cdef("\n".join(qemu_compat._STOPPED_CDEF.values()))
    q.lib = Engine(q.ffi)
    q._lib_symbol = lambda name: getattr(q.lib, name, None)
    q._stopped_work = q._stopped_bh = None
    q._stopped_lock = threading.Lock()
    return q


def test_stopped_work_runs_with_the_vm_stopped(compat):
    lib, seen = compat.lib, []
    compat.schedule_stopped(lambda: seen.append(lib.running), lambda e: seen.append((e, lib.running)))
    with pytest.raises(RuntimeError, match="pending"):
        compat.schedule_stopped(lambda: None, lambda e: None)
    assert seen == [] and lib.running
    lib.queue.pop(0)()
    assert seen == [False, (None, True)]
    compat.schedule_stopped(lambda: 1 / 0, seen.append)   # the VM still goes on
    lib.queue.pop(0)()
    assert isinstance(seen[-1], ZeroDivisionError) and lib.running


def test_stopped_work_on_a_vm_that_was_stopped_and_qemu_errors(compat):
    lib, seen = compat.lib, []
    lib.running = False
    compat.schedule_stopped(lambda: None, seen.append)
    lib.queue.pop(0)()
    assert seen == [None] and lib.log == [] and not lib.running
    lib.running, lib.fail = True, "cont"
    compat.schedule_stopped(lambda: None, seen.append)
    lib.queue.pop(0)()
    assert "qmp_cont failed: rejected" in str(seen[-1]) and lib.log[-1] == "free"
    compat._lib_symbol = lambda name: None
    with pytest.raises(RuntimeError, match="lacks"):
        compat.schedule_stopped(lambda: None, seen.append)


# --- penguin run -------------------------------------------------------------

@pytest.mark.parametrize("reason, raises", [("guest_exit", True), ("sigterm", False)])
def test_run_fails_when_its_snapshot_did(tmp_path, monkeypatch, reason, raises):
    (tmp_path / "base").mkdir()
    (tmp_path / "config.yaml").write_text("")
    out = tmp_path / "out"
    out.mkdir()
    marker = out / snapshots.FAILED_FILE
    marker.write_text("from an earlier run")

    def emulate(*a, **kw):
        assert not marker.exists()
        if kw["from_snapshot"] is None:
            marker.write_text("snapshot 'warm' was not saved: disk full\n")
        return reason
    monkeypatch.setattr(penguin_main, "run_from_config", emulate)
    monkeypatch.setattr(penguin_main, "_startup_checks", lambda v: None)
    ctx = SimpleNamespace(obj={"VERBOSE": False})

    def run(from_snapshot):
        return penguin_main._run(ctx, str(tmp_path), None, str(out), False, 1, from_snapshot, False)
    if raises:
        with pytest.raises(penguin_main.click.ClickException, match="disk full") as e:
            run(None)
        assert e.value.exit_code == 1
    else:
        assert run(None) == reason
    assert run("warm") == reason
