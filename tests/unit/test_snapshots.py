"""VM snapshots, host side: the files in qcows/ (penguin.snapshots), the core
snapshot plugin's save and restore handling, QemuCompat.schedule_stopped and
`penguin pack --with-snapshot`. The guest side is
tests/integration/basic_target/snapshot_safety_test.py.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import cffi
import pytest

from penguin import __main__ as penguin_main
from penguin import snapshots
from penguin.snapshots import SnapshotDisk, SnapshotError
from penguin.testing import load_pyplugin
from pyplugins.compat import qemu_compat

REPO_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = REPO_ROOT / "pyplugins" / "core" / "snapshot.py"

# Enough of qemu-img for machines without it: the image is a JSON file.
FAKE_QEMU_IMG = """#!%s
import json, sys
cmd, *a = sys.argv[1:]
path = a[-1]
def load():
    try:
        return json.load(open(path))
    except ValueError:
        sys.exit("not an image")
if cmd == "create":
    d = {"backing-filename": a[a.index("-b") + 1], "snapshots": []} if "-b" in a else {}
elif cmd == "info":
    print(json.dumps(load())); sys.exit()
elif cmd == "rebase":
    d = load(); d["backing-filename"] = a[a.index("-b") + 1]
elif a[0] == "-c":
    d = load(); d["snapshots"].append({"name": a[1]})
elif a[0] == "-d":
    d = load(); d["snapshots"] = [s for s in d["snapshots"] if s["name"] != a[1]]
json.dump(d, open(path, "w"))
""" % sys.executable


@pytest.fixture(params=["fake", "real"])
def qcows(request, tmp_path, monkeypatch):
    """A project's qcows/ with a base image, using a fake or the real qemu-img."""
    if request.param == "real":
        if not shutil.which("qemu-img"):
            pytest.skip("no qemu-img")
    else:
        tool = tmp_path / "bin" / "qemu-img"
        tool.parent.mkdir()
        tool.write_text(FAKE_QEMU_IMG)
        tool.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tool.parent}:{os.environ['PATH']}")
    qcows = tmp_path / "proj" / "qcows"
    qcows.mkdir(parents=True)
    base = qcows / "image_abc.qcow2"
    if request.param == "real":
        subprocess.check_output(["qemu-img", "create", "-f", "qcow2", base, "1M"])
    else:
        subprocess.check_output(["qemu-img", "create", base])
    monkeypatch.setattr(snapshots, "RESERVE", 4096)
    return qcows


def _new(qcows, version="v1"):
    return SnapshotDisk.create(str(qcows), str(qcows / "image_abc.qcow2"),
                               {"fingerprint": version}, f"config: {version}\n")


def _savevm(disk, tag):
    if tag in disk.tags():
        subprocess.check_output(["qemu-img", "snapshot", "-d", tag, disk.path])
    subprocess.check_output(["qemu-img", "snapshot", "-c", tag, disk.path])


def _save(disk, tag, state="{}"):
    disk.prepare(tag)
    _savevm(disk, tag)
    disk.release()
    disk.commit(tag, state)


def _names(qcows):
    return sorted(p.name for p in qcows.iterdir() if not p.name.startswith("image_"))


def _bundle(*names):
    return sorted(f"snapshot_{n}{s}" for n in names for s in (".qcow2", ".meta.json", ".config.yaml"))


# --- files ------------------------------------------------------------------

def test_a_run_that_saves_nothing_leaves_the_old_snapshot(qcows):
    _save(_new(qcows), "warm")
    before = {p.name: p.read_bytes() for p in qcows.iterdir()}
    disk = _new(qcows, "v2")
    assert os.path.exists(disk.path)
    assert {p.name: p.read_bytes() for p in qcows.iterdir() if p.name in before} == before
    disk.close()
    assert {p.name: p.read_bytes() for p in qcows.iterdir()} == before


def test_a_saved_snapshot_replaces_the_old_one_with_its_sidecars(qcows):
    _save(_new(qcows), "warm", '{"old": 1}')
    disk = _new(qcows, "v2")
    _save(disk, "warm", None)
    disk.close()
    # No host state this time: the old one must not be paired with the new VM.
    assert _names(qcows) == _bundle("warm")
    assert json.loads((qcows / "snapshot_warm.meta.json").read_text())["fingerprint"] == "v2"
    assert (qcows / "snapshot_warm.config.yaml").read_text() == "config: v2\n"
    assert stat.S_IMODE((qcows / "snapshot_warm.meta.json").stat().st_mode) == 0o644


def test_other_tags_in_a_replaced_file_are_kept(qcows):
    disk = _new(qcows)
    _save(disk, "warm")
    _save(disk, "warm2", '{"p": 2}')
    disk.close()
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm", "warm2"]}
    disk = _new(qcows, "v2")
    _save(disk, "warm")
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm"], "warm2": ["warm2"]}
    # warm2 goes with what it was made from.
    assert json.loads((qcows / "snapshot_warm2.meta.json").read_text())["fingerprint"] == "v1"
    assert (qcows / "snapshot_warm2.host.json").read_text() == '{"p": 2}'
    # And once this run saves a warm2 as well, there is one of each again.
    _save(disk, "warm2")
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm", "warm2"]}


def test_first_save_under_another_tag_keeps_the_configured_one(qcows):
    _save(_new(qcows), "warm")
    disk = _new(qcows)
    _save(disk, "early")
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm"], "early": ["early"]}
    _save(disk, "warm")
    assert snapshots.snapshot_files(str(qcows)) == {"early": ["early", "warm"]}
    assert snapshots.find(str(qcows), "warm") == "early"


def test_failed_resave_in_a_saved_file_keeps_the_old_snapshot(qcows):
    _save(_new(qcows), "warm")
    disk = SnapshotDisk.open(str(qcows), "warm")   # a restored run
    inode = os.stat(disk.path).st_ino
    disk.prepare("warm")
    assert os.stat(disk.path).st_ino == inode      # still the file QEMU has open
    subprocess.check_output(["qemu-img", "snapshot", "-d", "warm", disk.path])  # save failed here
    disk.release()
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm"]}
    # The next save in this run works, and lands in the right place.
    _save(disk, "warm")
    assert snapshots.snapshot_files(str(qcows)) == {"warm": ["warm"]}
    assert os.stat(qcows / "snapshot_warm.qcow2").st_ino == inode
    disk.close()
    assert _names(qcows) == sorted([*_bundle("warm"), "snapshot_warm.host.json"])


def test_no_space_for_the_copy_or_the_reserve(qcows, monkeypatch):
    _save(_new(qcows), "warm")
    before = _names(qcows)
    disk = SnapshotDisk.open(str(qcows), "warm")

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(snapshots.shutil, "copyfile", full)
    with pytest.raises(SnapshotError, match="No space left"):
        disk.prepare("warm")
    assert disk.saved and _names(qcows) == before
    monkeypatch.setattr(snapshots.os, "posix_fallocate", full)
    with pytest.raises(SnapshotError, match="No space left"):
        disk.prepare("other")
    assert _names(qcows) == before


def test_commit_checks_that_the_tag_is_there(qcows):
    _save(_new(qcows), "warm")
    disk = _new(qcows)
    with pytest.raises(SnapshotError, match="not in"):
        disk.commit("warm", "{}")
    disk.close()
    assert _names(qcows) == sorted([*_bundle("warm"), "snapshot_warm.host.json"])


def test_files_of_killed_runs_are_removed_and_live_ones_kept(qcows):
    dead, live = _new(qcows), _new(qcows)
    dead._lock.close()   # what the kernel does when a process dies
    third = _new(qcows)
    assert not os.path.exists(dead.path)
    assert os.path.exists(live.path) and os.path.exists(third.path)


def test_find_names_the_tags_there_are(qcows):
    with pytest.raises(SnapshotError, match="no snapshots at all"):
        snapshots.find(str(qcows), "boot")
    disk = _new(qcows)
    _save(disk, "early")
    _save(disk, "late")
    (qcows / "snapshot_broken.qcow2").write_text("not an image")
    assert snapshots.find(str(qcows), "late") == "early"
    with pytest.raises(SnapshotError, match="Available: early, late"):
        snapshots.find(str(qcows), "boot")


def test_find_tells_a_damaged_file_from_a_missing_tag(qcows):
    _save(_new(qcows), "warm")
    overlay = qcows / "snapshot_warm.qcow2"
    overlay.write_bytes(b'{"snapshots": [{"name": ""}]}')    # what is left when the end is missing
    with pytest.raises(SnapshotError, match="snapshot_warm.qcow2 is damaged"):
        snapshots.find(str(qcows), "warm")
    # It can have held other tags too
    with pytest.raises(SnapshotError, match="no snapshot 'cold' .*Damaged, .*snapshot_warm.qcow2$"):
        snapshots.find(str(qcows), "cold")
    overlay.unlink()
    _save(_new(qcows), "warm")
    with pytest.raises(SnapshotError, match="Available: warm$"):
        snapshots.find(str(qcows), "cold")
    for path in qcows.glob("snapshot_*"):
        path.unlink()
    with pytest.raises(SnapshotError, match="no snapshots at all"):
        snapshots.find(str(qcows), "cold")


def _based(qcows):
    base = qcows / "image_abc.qcow2"
    disk = SnapshotDisk.create(str(qcows), str(base), {"base": snapshots.image_id(str(base))}, "core: {}\n")
    _save(disk, "warm")
    return base


def test_the_image_under_a_snapshot_must_be_the_same(qcows):
    base = _based(qcows)
    snapshots.check_base(str(qcows), "warm")
    good = base.read_bytes()
    base.write_bytes(good + b" ")
    with pytest.raises(SnapshotError, match="is not the one"):
        snapshots.check_base(str(qcows), "warm")
    base.write_bytes(good)
    snapshots.check_base(str(qcows), "warm")
    base.unlink()
    with pytest.raises(SnapshotError, match="image_abc.qcow2, which is gone"):
        snapshots.check_base(str(qcows), "warm")


def test_a_snapshot_from_before_the_image_was_recorded_still_restores(qcows):
    _save(_new(qcows), "warm")
    snapshots.check_base(str(qcows), "warm")


@pytest.mark.parametrize("text", ['{"tag": "wa', "[1]", ""])
def test_damaged_meta(qcows, text):
    _save(_new(qcows), "warm")
    assert snapshots.read_meta(str(qcows), "warm") == {"fingerprint": "v1"}
    (qcows / "snapshot_warm.meta.json").write_text(text)
    with pytest.raises(SnapshotError, match="meta.json is damaged"):
        snapshots.read_meta(str(qcows), "warm")
    (qcows / "snapshot_warm.meta.json").unlink()
    assert snapshots.read_meta(str(qcows), "warm") == {}


@pytest.mark.parametrize("text", ["", "core: {a: [\n", "core:\n", "plugins: {}\n"])
def test_damaged_saved_config(tmp_path, text):
    path = tmp_path / "snapshot_warm.config.yaml"
    path.write_text("core: {arch: armel}\n")
    assert snapshots.load_config(str(path)) == {"core": {"arch": "armel"}}
    path.write_text(text)
    with pytest.raises(SnapshotError, match="damaged.*--ignore-saved-config"):
        snapshots.load_config(str(path))


@pytest.mark.parametrize("tag", ["", "../x", "a/b", "-S", ".x", "a\nb", "x" * 201])
def test_bad_tags_are_refused(tag):
    with pytest.raises(SnapshotError):
        snapshots.check_tag(tag)


def test_usual_tags_are_accepted():
    for tag in ("boot", "after login", "v1.2-rc_3"):
        snapshots.check_tag(tag)


# --- the plugin -------------------------------------------------------------

class Panda:
    """Runs scheduled work when told to, like QEMU's main loop."""

    def __init__(self, disk, save_ok=True):
        self.disk, self.save_ok, self.work, self.ended = disk, save_ok, None, False

    def schedule_stopped(self, work, done):
        self.work = work, done

    def pump(self):
        (work, done), self.work = self.work, None
        error = None
        try:
            work()
        except Exception as e:
            error = e
        done(error)

    def save_snapshot(self, tag):
        if self.save_ok:
            _savevm(self.disk, tag)
        return self.save_ok

    def end_analysis(self):
        self.ended = True


def _plugin(qcows, tmp_path, save_ok=True, disk=None, core={}, **snapshot):
    snapshot = {"tag": "warm", "save_at": "manual", **snapshot}
    disk = disk or _new(qcows)
    out = tmp_path / "out"
    lp = load_pyplugin(str(SNAPSHOT), outdir=out, args={
        "conf": {"core": {"snapshot": snapshot, **core}}, "proj_dir": str(qcows.parent),
        "snapshot_disk": disk})
    lp.plugin.panda = Panda(disk, save_ok)
    return lp, out


def _events(lp):
    return [event for _, event, _, _ in lp.published]


@pytest.mark.parametrize("snapshot, events", [
    ({"save_at": None}, set()),
    ({"save_at": None, "boot_from": "warm"}, {"snapshot_save", "snapshot_load"}),
    ({"save_at": "manual"}, {"snapshot_save", "snapshot_load"}),
    ({"save_at": "readiness"}, {"snapshot_save", "snapshot_load", "ready"}),
])
def test_plugin_listens_for_what_the_config_asks_for(qcows, tmp_path, snapshot, events):
    lp, _out = _plugin(qcows, tmp_path, **snapshot)
    hypercalls = {args[0] for name, args, _ in lp.calls if name == "plugins.send_hypercall.subscribe"}
    assert {event for _, event, _ in lp.subscriptions} | hypercalls == events


def test_plugin_reports_a_save_only_once_it_is_done(qcows, tmp_path):
    lp, out = _plugin(qcows, tmp_path, stop_after_save=True)
    assert lp.plugin.request_save(when="now")
    assert not (out / "snapshot.yaml").exists() and "on_snapshot" not in _events(lp)
    assert not list(qcows.glob("snapshot_*"))
    assert not lp.plugin.request_save("other", when="now")   # one at a time
    lp.plugin.panda.pump()
    assert (out / "snapshot.yaml").exists() and "on_snapshot" in _events(lp)
    assert snapshots.find(str(qcows), "warm") == "warm"
    assert lp.plugin.wait(0) is None and lp.plugin.panda.ended
    lp.plugin.uninit()
    assert not (out / snapshots.FAILED_FILE).exists()


@pytest.mark.parametrize("stop", [False, True])
def test_plugin_reports_a_failed_save(qcows, tmp_path, stop):
    lp, out = _plugin(qcows, tmp_path, save_ok=False, stop_after_save=stop)
    lp.plugin.request_save(when="now")
    lp.plugin.panda.pump()
    lp.plugin.uninit()
    assert not (out / "snapshot.yaml").exists() and "on_snapshot" not in _events(lp)
    assert not list(qcows.glob("snapshot_*"))
    assert "QEMU could not write it" in lp.plugin.wait(0)
    assert lp.plugin.panda.ended == stop
    assert (out / snapshots.FAILED_FILE).exists() == stop
    if stop:
        assert "'warm' was not saved: QEMU" in (out / snapshots.FAILED_FILE).read_text()


def test_run_that_ends_before_its_save_has_failed(qcows, tmp_path):
    lp, out = _plugin(qcows, tmp_path, stop_after_save=True)
    lp.plugin.uninit()
    assert "ended before" in (out / snapshots.FAILED_FILE).read_text()
    # Scheduled, but the main loop ended first: nothing may be saved after that.
    lp, out = _plugin(qcows, tmp_path / "2", stop_after_save=True)
    lp.plugin.request_save(when="now")
    lp.plugin.uninit()
    assert (out / snapshots.FAILED_FILE).exists()
    lp.plugin.panda.pump()
    assert not list(qcows.glob("snapshot_*")) and "on_snapshot" not in _events(lp)


def test_restored_run_with_stop_after_save_in_its_config_is_fine(qcows, tmp_path):
    _save(_new(qcows), "warm")
    lp, out = _plugin(qcows, tmp_path, disk=SnapshotDisk.open(str(qcows), "warm"),
                      stop_after_save=True, boot_from="warm")
    lp.plugin.uninit()
    assert not (out / snapshots.FAILED_FILE).exists()


def test_bad_tag_and_missing_tag_requests(qcows, tmp_path):
    lp, _ = _plugin(qcows, tmp_path)
    assert not lp.plugin.request_save("../../x", when="now")
    assert not lp.plugin.request_restore("nope")
    assert lp.plugin.panda.work is None


def test_damaged_host_state_is_named(qcows, tmp_path):
    lp, _ = _plugin(qcows, tmp_path, boot_from="warm")
    (qcows / "snapshot_warm.host.json").write_text('{"VPN": ')
    with pytest.raises(SnapshotError, match="snapshot_warm.host.json is damaged"):
        lp.plugin.dispatch_restore()


def test_restored_run_refuses_to_wait_for_a_hook(qcows, tmp_path):
    lp, _ = _plugin(qcows, tmp_path, boot_from="warm")
    assert not lp.plugin.request_save(when="next_syscall")
    assert lp.plugin.request_save(when="now")


def test_restore_warning_names_the_plugins(qcows, tmp_path):
    class Ticket:
        name = "Ticket"

        def hook(self):
            pass

        def on_exec(self):
            pass

    ticket, execs = Ticket(), type("Execs", (), {"name": "Execs"})()

    def wrapper():
        pass
    wrapper._original_func = SimpleNamespace(__qualname__="Execs.on_exec")   # class-body decorator
    apis = [SimpleNamespace(name="Syscalls", _pending_hooks=[({}, wrapper), ("unregister", 5)]),
            SimpleNamespace(name="Uprobes", _pending_uprobes=[({}, ticket.hook)]),
            SimpleNamespace(name="Proc", _pending_procs=[("/proc/x", None)]),
            SimpleNamespace(name="Devfs", _pending_devfs=[("/dev/y", None, 1, 2)])]
    lp, _ = _plugin(qcows, tmp_path, boot_from="warm", core={"shared_dir": True})
    p = lp.plugin
    p._iter_plugins = lambda: [ticket, execs, *apis]
    p.plugins = SimpleNamespace(plugin_cbs={execs: {"exec_event": [ticket.on_exec, SimpleNamespace(
        __qualname__="Processes.on_exec")]}})
    lost = p._lost_by_restore()
    assert lost == ["syscall hooks: Execs", "uprobes: Ticket",
                    "events from those plugins: Processes", "all 2 modelled files: /dev/y, /proc/x",
                    "/igloo/shared (core.shared_dir): the guest gets 'Protocol error'"]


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


def test_machine_up_is_reported_once_qemu_has_started(compat):
    order = []
    compat.lib.qemu_init = lambda *a: order.append("init")

    def up():
        order.append("up")
        raise KeyError      # far enough
    compat.on_machine_up, compat.lib_path, compat.panda_args = up, "lib", ["qemu"]
    with pytest.raises(KeyError):
        compat.run()
    assert order == ["init", "up"]


# --- penguin run, penguin pack ----------------------------------------------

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


def test_run_says_why_a_snapshot_did_not_load(tmp_path, monkeypatch):
    """QEMU exits when it can't load it; the run that then raises is explained."""
    (tmp_path / "base").mkdir()
    (tmp_path / "config.yaml").write_text("")

    def emulate(proj, config, out, **kw):
        Path(out).mkdir()
        Path(out, snapshots.FAILED_FILE).write_text("QEMU could not load snapshot 'warm'\n")
        raise RuntimeError("the emulation process exited")
    monkeypatch.setattr(penguin_main, "run_from_config", emulate)
    monkeypatch.setattr(penguin_main, "_startup_checks", lambda v: None)
    errors = []
    monkeypatch.setattr(penguin_main.logger, "error", errors.append)
    with pytest.raises(RuntimeError):
        penguin_main._run(SimpleNamespace(obj={"VERBOSE": False}), str(tmp_path), None,
                          str(tmp_path / "out"), False, 1, "warm", False)
    assert errors == ["QEMU could not load snapshot 'warm'"]


def test_pack_takes_the_file_that_holds_the_tag(qcows, tmp_path):
    disk = _new(qcows)
    _save(disk, "warm")
    _save(disk, "warm2")
    penguin_main._stage_snapshots(str(qcows.parent), ["warm2", "warm"], str(tmp_path / "stage"))
    stage = tmp_path / "stage" / "qcows"
    assert sorted(p.name for p in stage.iterdir()) == sorted(
        [*_bundle("warm"), "snapshot_warm.host.json", "snapshot_warm2.host.json", "image_abc.qcow2"])
    assert snapshots.image_info(str(stage / "snapshot_warm.qcow2"))["backing-filename"] == "image_abc.qcow2"
    # Unpacked elsewhere, both can be found.
    assert snapshots.find(str(stage), "warm2") == "warm"


def test_pack_fails_when_a_snapshot_cant_be_included(qcows, tmp_path):
    _save(_new(qcows), "warm")
    with pytest.raises(SnapshotError, match="Available: warm"):
        penguin_main._stage_snapshots(str(qcows.parent), ["warm", "nope"], str(tmp_path / "s"))
    (qcows / "image_abc.qcow2").unlink()
    with pytest.raises(SnapshotError, match="base image image_abc.qcow2"):
        penguin_main._stage_snapshots(str(qcows.parent), ["warm"], str(tmp_path / "s"))
