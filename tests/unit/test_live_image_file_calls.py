"""
The calls of the boot-time setup script: files (hyp_file_op get, put, get_perm,
getsize) and errors. They are served until setup has finished, for files inside
the staging directory.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import drive, load_pyplugin

LIVE_IMAGE = Path(__file__).resolve().parents[2] / "pyplugins" / "core" / "live_image.py"
MIB = 1024 * 1024
U64_MAX = 2 ** 64 - 1


class FakeMem:
    """Guest memory: pointers are the values themselves."""

    def __init__(self):
        self.written = None

    def read_str(self, ptr):
        yield from ()
        return ptr

    def read_bytes(self, ptr, size):
        yield from ()
        assert len(ptr) == size
        return ptr

    def write_bytes(self, ptr, data, **kwargs):
        yield from ()
        self.written = data


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "host"
    (root / "stage").mkdir(parents=True)
    (root / "other").write_bytes(b"other")
    mem = FakeMem()
    plugin = load_pyplugin(
        str(LIVE_IMAGE), outdir=tmp_path, doubles={"mem": mem},
        args={"proj_dir": str(tmp_path), "conf": {"core": {"arch": "armel"}}}).plugin
    plugin.staged_dir = str(root / "stage")
    plugin.patch_queue = [("/bin/a", {"file_offset": 0x100, "hex_bytes": "aabbccdd"})]
    return plugin, mem, root


def get(plugin, path, offset=0, size=4096):
    return drive(plugin.portalcall_get(path, offset, size, 0))


def put(plugin, path, data, offset=0):
    return drive(plugin.portalcall_put(path, offset, len(data), data))


def all_reads(plugin, path):
    return [get(plugin, path), get(plugin, path, 0, 0),
            drive(plugin.portalcall_get_perm(path)),
            drive(plugin.portalcall_getsize(path))]


# ---------------------------------------------------------------- still works

def test_files_the_setup_script_uses(env):
    plugin, mem, root = env
    (root / "stage" / "filesystem.tar").write_bytes(b"0123456789")
    (root / "stage" / "filesystem.tar").chmod(0o640)
    assert drive(plugin.portalcall_getsize("filesystem.tar")) == 10
    assert drive(plugin.portalcall_get_perm("filesystem.tar")) == 0o640
    assert get(plugin, "filesystem.tar", 0, 0) == 10
    assert get(plugin, "filesystem.tar", 4, 4) == 4 and mem.written == b"4567"
    assert get(plugin, "filesystem.tar", 10) == 0
    assert get(plugin, "missing") == -1

    assert put(plugin, "patch_0", b"\1\2") == 2
    assert put(plugin, "patch_0", b"\3\4", offset=2) == 2
    assert put(plugin, "live_image_guest.log", b"log") == 3
    assert (root / "stage" / "patch_0").read_bytes() == b"\1\2\3\4"
    assert (root / "stage" / "live_image_guest.log").read_bytes() == b"log"


def test_generated_scripts(env):
    plugin, mem, _ = env
    plugin._gen_live_image_script_bytes = b"#!/bin/sh\n"
    assert drive(plugin.portalcall_getsize("gen_live_image.sh")) == 10
    assert get(plugin, "gen_live_image.sh", 2) == 8 and mem.written == b"/bin/sh\n"
    assert get(plugin, "igloo_env.sh") == drive(plugin.portalcall_getsize("igloo_env.sh"))


def test_symlinks_within_the_staging_directory(env):
    """The staging tree holds symlinks from the user's config."""
    plugin, mem, root = env
    (root / "stage" / "lib").mkdir()
    (root / "stage" / "lib" / "x.so.1").write_bytes(b"elf")
    (root / "stage" / "lib" / "x.so").symlink_to("x.so.1")
    (root / "stage" / "lib64").symlink_to("lib")
    assert get(plugin, "/lib64/x.so") == 3 and mem.written == b"elf"
    # The staging directory's own path may contain a symlink (e.g. TMPDIR).
    (root / "alias").symlink_to("stage")
    plugin.staged_dir = str(root / "alias")
    assert get(plugin, "lib/x.so") == 3


# -------------------------------------------------------------------- refused

@pytest.mark.parametrize("name", [
    "../other", "/../other", "sub/../../other", "ABS", "//ABS", "file_link",
    "dir_link/other", "loop", ".", "", "..", "a" * 5000])
def test_names_outside_the_staging_directory(env, name):
    plugin, mem, root = env
    stage = root / "stage"
    (stage / "sub").mkdir()
    (stage / "file_link").symlink_to(root / "other")
    (stage / "dir_link").symlink_to("..")
    (stage / "loop").symlink_to("loop")
    name = name.replace("ABS", str(root / "other"))
    assert all_reads(plugin, name) == [-1] * 4
    assert put(plugin, name, b"new") == -1
    assert mem.written is None
    assert (root / "other").read_bytes() == b"other"


def test_upload_through_a_staged_symlink(env):
    plugin, _, root = env
    (root / "stage" / "patch_0").symlink_to(root / "other")
    assert put(plugin, "patch_0", b"new") == -1
    assert (root / "other").read_bytes() == b"other"


@pytest.mark.parametrize("name", [
    "filesystem.tar", "patch_1", "patch_00", "/patch_0", "new", "igloo_env.sh"])
def test_upload_the_setup_script_never_makes(env, name):
    plugin, _, root = env
    assert put(plugin, name, b"x") == -1
    assert list((root / "stage").iterdir()) == []


def test_offset_and_size_are_bounded(env):
    plugin, mem, root = env
    (root / "stage" / "f").write_bytes(b"x")
    assert get(plugin, "f", U64_MAX, 1) == 0
    assert get(plugin, "f", 0, U64_MAX) == -1
    assert get(plugin, "gen_live_image.sh", 0, U64_MAX) == -1
    # A patch upload can't be larger than the window the patch covers.
    assert put(plugin, "patch_0", b"12345") == -1
    assert put(plugin, "patch_0", b"1", offset=4) == -1
    assert put(plugin, "live_image_guest.log", b"1", offset=32 * MIB) == -1
    # Refused before any guest memory is read.
    assert drive(plugin.portalcall_put("live_image_guest.log", 0, U64_MAX, None)) == -1
    assert [p.name for p in (root / "stage").iterdir()] == ["f"]


def test_no_staging_directory(env):
    plugin, _, _ = env
    plugin.staged_dir = None
    assert all_reads(plugin, "patch_0") == [-1] * 4
    assert put(plugin, "patch_0", b"1") == -1


def test_refused_once_setup_has_finished(env):
    plugin, mem, root = env
    (root / "stage" / "f").write_bytes(b"x")
    assert get(plugin, "f") == 1
    mem.written = None
    assert plugin._on_live_image_finished() == 0
    for name in ("f", "gen_live_image.sh", "igloo_env.sh"):
        assert all_reads(plugin, name) == [-1] * 4
    assert put(plugin, "live_image_guest.log", b"x") == -1
    assert mem.written is None


# -------------------------------------------------------------- error reports

@pytest.fixture
def halts(env):
    calls = []
    env[0].panda = SimpleNamespace(end_analysis=lambda: calls.append(1))
    env[0]._gen_live_image_script_bytes = b"#!/bin/sh\nfalse\n"
    return calls


def test_setup_error_ends_the_run(env, halts):
    env[0]._on_report_error(2)
    assert halts == [1]


def test_error_report_after_setup_is_refused(env, halts):
    plugin, _, _ = env
    plugin._on_live_image_finished()
    assert plugin._on_report_error(2) == -1
    assert halts == []


def test_restored_guest(env, halts):
    """A new process that restores a snapshot never sees setup finish."""
    plugin, _, root = env
    (root / "stage" / "f").write_bytes(b"x")
    assert plugin.save_state() is None      # saved during setup: nothing to carry
    plugin._on_live_image_finished()
    state = json.loads(json.dumps(plugin.save_state()))

    plugin.fs_generated = plugin._setup_finished = False    # as in a new process
    plugin.load_state(state)
    assert plugin._on_report_error(2) == -1 and halts == []
    assert all_reads(plugin, "f") == [-1] * 4
    assert plugin.save_state() == state     # a snapshot of the restored guest


def test_finished_counts_once(env):
    plugin, _, _ = env
    calls = iter(range(5))
    plugin._init_callbacks = [calls.__next__]
    assert plugin._on_live_image_finished() == 0
    assert plugin._on_live_image_finished() == -1
    assert next(calls) == 1  # the callback ran once
