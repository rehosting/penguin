"""In-place harness coverage for the MountTracker intervention plugin
(pyplugins/interventions/mount.py), driven host-side with no PANDA/guest.

MountTracker logs mount attempts, and can fake or skip them. The exec-driven
path is plain host logic; the syscall hooks are driven with a `mem` double.
"""
import csv
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MOUNT = REPO_ROOT / "pyplugins" / "interventions" / "mount.py"


def _mount_exec(src="/dev/sda1", tgt="/mnt", fs="ext4"):
    return {"procname": "/bin/mount", "argv": ["mount", "-t", fs, src, tgt]}


def test_mount_tracker_logs_mount_exec(tmp_path):
    lp = load_pyplugin(str(MOUNT), outdir=tmp_path)
    lp.dispatch("exec_event", _mount_exec())
    rows = (tmp_path / "mounts.csv").read_text().splitlines()
    assert rows == ["/dev/sda1,/mnt,ext4,-1,exec"]


def test_mount_tracker_dedupes_identical_mounts(tmp_path):
    lp = load_pyplugin(str(MOUNT), outdir=tmp_path)
    lp.dispatch("exec_event", _mount_exec())
    lp.dispatch("exec_event", _mount_exec())
    rows = (tmp_path / "mounts.csv").read_text().splitlines()
    assert len(rows) == 1


def test_mount_tracker_ignores_non_mount_exec(tmp_path):
    lp = load_pyplugin(str(MOUNT), outdir=tmp_path)
    lp.dispatch("exec_event", {"procname": "/bin/ls", "argv": ["ls", "-l"]})
    assert not (tmp_path / "mounts.csv").exists()  # nothing logged


class FakeMem:
    """Pointers are the strings themselves; NULL reads as an empty string."""

    def read_str(self, ptr, required=False):
        return ptr or ""
        yield


CONF = {
    "pseudofiles": {"/dev/foo": {}, "/dev/pts/0": {}, "/dev/net/bar": {}, "/devices": {}, "/proc/baz": {}},
    "static_files": {
        "/var/cert.pem": {"type": "inline_file", "contents": ""},
        "/var/gone": {"type": "delete"},
        "/var/run": {"type": "dir"},
        "/var/run/nvramd.pid": {"type": "inline_file", "contents": ""},
        "/tmp/var": {"type": "dir"},
        "/igloo/utils/x": {"type": "inline_file", "contents": ""},
    },
}


def _load(tmp_path, **args):
    return load_pyplugin(str(MOUNT), outdir=tmp_path, args={"conf": CONF, **args},
                         doubles={"mem": FakeMem()})


def _mount(lp, retval, src="none", tgt="/mnt", fs="tmpfs", flags=0, on_return=True, data=""):
    sc = SimpleNamespace(retval=retval, skip_syscall=False)
    lp.dispatch_syscall("mount", None, None, sc, src, tgt, fs, flags, data,
                        on_return=on_return)
    return sc


def _umount(lp, tgt):
    sc = SimpleNamespace(retval=-38, skip_syscall=False)
    lp.dispatch_syscall("umount", None, None, sc, tgt, 0, on_return=False)
    return sc.skip_syscall, sc.retval


def _rows(tmp_path):
    with open(tmp_path / "mounts.csv", newline="") as f:
        return list(csv.reader(f))


def _hidden(tmp_path):
    p = tmp_path / "mounts_hidden.yaml"
    return yaml.safe_load(p.read_text()) if p.exists() else {}


@pytest.mark.parametrize("args,retval,seen,result", [
    ({}, 0, 0, "real"),
    ({}, -22, -22, "real"),
    ({}, -16, 0, "faked"),                          # EBUSY always succeeds
    ({"fake_mounts": ["/mnt"]}, -22, 0, "faked"),
    ({"fake_mounts": ["/other"]}, -22, -22, "real"),
    ({"fake_mounts": ["//mnt/"]}, -22, 0, "faked"),
    ({"all_succeed": True}, -22, 0, "faked"),
    ({"all_succeed": True}, 0, 0, "real"),
])
def test_result_column(tmp_path, args, retval, seen, result):
    lp = _load(tmp_path, **args)
    assert _mount(lp, retval).retval == seen
    assert _rows(tmp_path) == [["none", "/mnt", "tmpfs", str(retval), result]]


def test_csv_fields_are_quoted(tmp_path):
    lp = _load(tmp_path)
    _mount(lp, 0, src="a,b", tgt='/mnt/"x"')
    assert _rows(tmp_path) == [["a,b", '/mnt/"x"', "tmpfs", "0", "real"]]


def test_exec_row_does_not_hide_the_syscall_result(tmp_path):
    lp = _load(tmp_path, fake_mounts=["/mnt"])
    lp.dispatch("exec_event", _mount_exec())
    _mount(lp, -19, src="/dev/sda1", fs="ext4")
    assert [r[3:] for r in _rows(tmp_path)] == [["-1", "exec"], ["-19", "faked"]]


def test_no_enter_hook_by_default(tmp_path):
    lp = _load(tmp_path)
    with pytest.raises(KeyError):
        _mount(lp, 0, on_return=False)


def test_skip_mounts(tmp_path):
    lp = _load(tmp_path, skip_mounts=["/dev/"])
    sc = _mount(lp, -38, tgt="/dev", on_return=False)
    assert (sc.skip_syscall, sc.retval) == (True, 0)
    # The kernel runs the return hook for a skipped call as well.
    assert _mount(lp, 0, tgt="/dev").retval == 0
    other = _mount(lp, -38, tgt="/dev/pts", on_return=False)
    assert (other.skip_syscall, other.retval) == (False, -38)
    assert _rows(tmp_path) == [["none", "/dev", "tmpfs", "0", "skipped"]]
    assert _hidden(tmp_path) == {}


@pytest.mark.parametrize("tgt", ["//dev", "///dev/", "/x/../dev", "/dev/.", "//dev//"])
def test_target_spellings(tmp_path, tgt):
    lp = _load(tmp_path, skip_mounts=["/dev"])
    assert _mount(lp, -38, tgt=tgt, on_return=False).skip_syscall
    lp = _load(tmp_path)
    _mount(lp, 0, tgt=tgt)
    assert list(_hidden(tmp_path)) == ["/dev"]


def test_failure_then_success_are_both_logged(tmp_path):
    lp = _load(tmp_path)
    for retval in (-2, 0, -2, 0):
        _mount(lp, retval)
    assert [r[3:] for r in _rows(tmp_path)] == [["-2", "real"], ["0", "real"]]


def test_umount_of_a_skipped_mount(tmp_path):
    lp = _load(tmp_path, skip_mounts=["/dev"])
    assert _umount(lp, "/dev") == (False, -38)      # nothing skipped yet
    _mount(lp, -38, tgt="/dev", on_return=False)
    _mount(lp, -38, tgt="/dev", flags=1 << 5, on_return=False)  # a remount adds none
    assert _umount(lp, "/dev/pts") == (False, -38)
    assert _umount(lp, "//dev/") == (True, 0)
    assert _umount(lp, "/dev") == (False, -38)      # one umount per mount


def test_bind_with_propagation_flag_is_a_new_mount(tmp_path):
    lp = _load(tmp_path)
    _mount(lp, 0, src="/other", tgt="/dev", fs="", flags=(1 << 12) | (1 << 18))
    assert "/dev" in _hidden(tmp_path)


def test_overlay_that_leaves_out_the_target(tmp_path):
    lp = _load(tmp_path)
    _mount(lp, 0, tgt="/var", fs="overlay", data="lowerdir=/a:/b,upperdir=/c,workdir=/var")
    assert "/var" in _hidden(tmp_path)


def test_mount_over_configured_files_is_reported(tmp_path):
    lp = _load(tmp_path)
    _mount(lp, 0, tgt="/dev/")
    _mount(lp, 0, tgt="/var")
    hidden = _hidden(tmp_path)
    assert hidden["/dev"]["paths"] == ["/dev/foo", "/dev/net/bar", "/dev/pts/0"]  # not /devices
    assert hidden["/var"]["paths"] == ["/var/cert.pem"]             # not the delete


def test_old_mount_magic_in_flags_is_not_a_remount(tmp_path):
    lp = _load(tmp_path)
    _mount(lp, 0, tgt="/dev", flags=0xC0ED0000)
    assert "/dev" in _hidden(tmp_path)


@pytest.mark.parametrize("retval,tgt,fs,flags", [
    (-22, "/dev", "tmpfs", 0),             # failed
    (0, "/dev", "devtmpfs", 0),            # same files again
    (0, "/proc", "proc", 0),
    (0, "/dev", "", 1 << 5),               # remount
    (0, "/dev", "", (1 << 20) | (1 << 14)),  # make it shared
    (0, "/mnt", "tmpfs", 0),               # nothing configured there
    (0, "/tmp", "tmpfs", 0),               # only a directory
    (0, "/var/run", "tmpfs", 0),           # only the generated pid file
    (0, "/dev/pts", "devpts", 0),
    (0, "/", "tmpfs", 0),
    (0, "dev", "tmpfs", 0),                # relative
])
def test_mounts_that_hide_nothing(tmp_path, retval, tgt, fs, flags):
    lp = _load(tmp_path)
    _mount(lp, retval, tgt=tgt, fs=fs, flags=flags)
    assert _hidden(tmp_path) == {}


@pytest.mark.parametrize("src,fs,flags,data", [
    ("/var/", "", 1 << 12, ""),            # bound to itself
    ("ovl", "overlay", 0, "ro,lowerdir=/var:/rom/var"),
    ("ovl", "overlayfs", 0, "lowerdir=/var/,upperdir=/tmp/u,workdir=/tmp/w"),
])
def test_mounts_that_keep_the_files_visible(tmp_path, src, fs, flags, data):
    lp = _load(tmp_path)
    _mount(lp, 0, src=src, tgt="/var", fs=fs, flags=flags, data=data)
    assert _hidden(tmp_path) == {}


def test_failed_mount_faked_as_success_hides_nothing(tmp_path):
    lp = _load(tmp_path, all_succeed=True)
    _mount(lp, -22, tgt="/dev")
    assert _hidden(tmp_path) == {}
