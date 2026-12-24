"""The disk image is built once, also if several runs need it or one is killed."""
import logging
import multiprocessing
import os
import signal
import time

import pytest

import penguin.gen_image
from penguin import penguin_run

fork = multiprocessing.get_context("fork")
LOG = logging.getLogger("test")


@pytest.fixture
def image(tmp_path, monkeypatch):
    """Path of an image; building it takes a while and is recorded in builds."""
    def make_image(fs, out, artifacts, conf):
        with open(tmp_path / "builds", "a") as f:
            f.write("x")
        with open(out, "w") as f:
            f.write("half")
            f.flush()
            time.sleep(conf["seconds"])
            f.write("full")

    monkeypatch.setattr(penguin.gen_image, "make_image", make_image)
    (tmp_path / "qcows").mkdir()
    return tmp_path / "qcows" / "image_abc.qcow2"


def _start(image, seconds):
    p = fork.Process(target=penguin_run.ensure_image,
                     args=(str(image), "fs", {"seconds": seconds}, LOG))
    p.start()
    return p


def _join(*procs):
    for p in procs:
        p.join(20)
        alive = p.is_alive()
        if alive:
            p.kill()
        assert not alive and p.exitcode == 0


def test_runs_that_need_the_same_image_build_it_once(image, tmp_path):
    _join(*[_start(image, 0.5) for _ in range(6)])
    assert image.read_text() == "halffull"
    assert (tmp_path / "builds").read_text() == "x"


def test_killed_build_does_not_block_or_leave_a_partial_image(image, tmp_path):
    p = _start(image, 60)
    deadline = time.monotonic() + 20
    while not any(f.stat().st_size for f in image.parent.glob("*.tmp")):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    waiting = _start(image, 0)
    time.sleep(0.2)
    os.kill(p.pid, signal.SIGKILL)
    p.join()
    _join(waiting)
    assert image.read_text() == "halffull"
    assert (tmp_path / "builds").read_text() == "xx"
    assert [f.name for f in image.parent.glob("*.tmp")] == []


def test_lock_file_of_an_older_version_is_ignored(image):
    (image.parent / f".{image.name}.lock").touch()
    _join(_start(image, 0))
    assert image.exists()


def test_unfinished_image_of_an_older_version_is_built_again(image, tmp_path):
    image.write_text("half")
    lock = image.parent / f".{image.name}.lock"
    lock.touch()
    _join(*[_start(image, 0.2) for _ in range(3)])
    assert image.read_text() == "halffull"
    assert not lock.exists()
    assert (tmp_path / "builds").read_text() == "x"


def test_failed_build_leaves_nothing(image, monkeypatch):
    def fails(fs, out, artifacts, conf):
        with open(out, "w") as f:
            f.write("half")
        raise RuntimeError("no space")
    monkeypatch.setattr(penguin.gen_image, "make_image", fails)
    with pytest.raises(RuntimeError, match="no space"):
        penguin_run.ensure_image(str(image), "fs", {}, LOG)
    assert not image.exists() and not list(image.parent.glob("*.tmp"))


def test_file_system_without_locks(image, monkeypatch):
    def no_locks(*args):
        raise OSError(38, "Function not implemented")
    monkeypatch.setattr(penguin_run.fcntl, "flock", no_locks)
    penguin_run.ensure_image(str(image), "fs", {"seconds": 0}, LOG)
    assert image.exists()
