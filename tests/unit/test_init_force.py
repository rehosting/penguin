"""`penguin init --force` on an existing project keeps the user's files.

It used to delete the whole project directory: hand-written patches, plugins
and results included.
"""
import errno
import fcntl
import os
import signal
import subprocess
import tarfile
from pathlib import Path

import pytest
from click.testing import CliRunner

import penguin.__main__ as main
import penguin.gen_config as gen_config
import penguin.init_force as init_force
from penguin.gen_config import ConfigBuilder

USER_FILES = {
    "patch_mine.yaml": "env: {A: b}\n",
    "plugins.d/mine.py": "# plugin\n",
    "results/0/console.log": "boot\n",
    "qcows/snap.qcow2": "snapshot\n",
    "notes.txt": "notes\n",
}
GENERATED = {
    "config.yaml": "edited: config\n",
    "static/ArchId.yaml": "armel\n",
    "static_patches/base.yaml": "edited: patch\n",
}


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.fixture
def project(tmp_path, monkeypatch):
    """An existing project, with config generation replaced by a stub."""
    proj = tmp_path / "proj"
    write(proj, {**USER_FILES, **GENERATED, "base/fs.tar.gz": "previous rootfs"})
    (tmp_path / "fw.tar.gz").write_text("new rootfs")

    def fake_gen(rootfs, out, output, *args, **kwargs):
        assert not out.exists(), "a stale config.yaml would hide a failed init"
        write(out.parent, {"base/fs.tar.gz": Path(rootfs).read_text()})
        out.write_text("fresh: config\n")
        return str(out)

    monkeypatch.setattr(main, "_startup_checks", lambda verbose: None)
    monkeypatch.setattr(main, "fakeroot_gen_config", fake_gen)
    return proj


def init(project, *args):
    return CliRunner().invoke(
        main.cli, ["init", str(project.parent / "fw.tar.gz"), "--output", str(project), *args])


def test_force_keeps_user_files(project):
    result = init(project, "--force")
    assert result.exit_code == 0, result.output
    for rel, text in USER_FILES.items():
        assert (project / rel).read_text() == text
    assert (project / "config.yaml").read_text() == "fresh: config\n"


def test_force_moves_old_generated_files_aside(project):
    assert init(project, "--force").exit_code == 0
    for rel, text in GENERATED.items():
        assert (project / "old_init/0" / rel).read_text() == text
    # A second run does not overwrite the first backup.
    assert init(project, "--force").exit_code == 0
    assert (project / "old_init/0/config.yaml").read_text() == "edited: config\n"
    assert (project / "old_init/1/config.yaml").read_text() == "fresh: config\n"
    # init runs as root in the container: the user must be able to delete these.
    assert (project / "old_init").stat().st_mode & 0o777 == 0o777
    assert (project / "old_init/0").stat().st_mode & 0o777 == 0o777


def test_force_clears_extraction_left_by_a_killed_init(project):
    write(project, {"base/extracted/etc/passwd": "x"})
    assert init(project, "--force").exit_code == 0
    assert not (project / "base/extracted").exists()


def test_without_force_nothing_changes_and_refresh_is_suggested(project):
    result = init(project)
    assert isinstance(result.exception, ValueError)
    assert "penguin refresh" in str(result.exception)
    assert (project / "config.yaml").read_text() == "edited: config\n"
    assert not (project / "old_init").exists()


def test_init_from_the_projects_own_archive(tmp_path, monkeypatch):
    """base/fs.tar.gz may be the input as well as the destination."""
    archive = tmp_path / "base" / "fs.tar.gz"
    archive.parent.mkdir()
    (tmp_path / "hello").write_text("hi")
    with tarfile.open(archive, "w:gz") as t:
        t.add(tmp_path / "hello", arcname="./hello")
    before = archive.read_bytes()
    # No plugins: init copies and extracts the archive, then stops.
    monkeypatch.setattr("penguin.gen_config.discover_init_plugins", lambda dirs: [])
    with pytest.raises(RuntimeError, match="No init plugins discovered"):
        ConfigBuilder(str(archive), tmp_path)
    assert archive.read_bytes() == before


# --- When it cannot work: say why, and leave the project as it was ---

not_root = pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permissions")


def tree(root):
    """Every path under root, with file contents and link targets."""
    out = {}
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(d, name)
            if os.path.islink(path):
                out[path] = os.readlink(path)
            else:
                out[path] = open(path, "rb").read() if name in files else None
    return out


def gen_stub(monkeypatch, effect):
    """Replace config generation by one that does some work, then ``effect``."""
    def gen(rootfs, out, output, *args, **kwargs):
        write(out.parent, {"static/new.yaml": "partial", "static_patches/new.yaml": "partial",
                           "base/fs.tar.gz": "partial", "base/extracted/etc/passwd": "x"})
        return effect(out)
    monkeypatch.setattr(main, "fakeroot_gen_config", gen)


@not_root
@pytest.mark.parametrize("name", [".", "base", "static", "static_patches", "old_init"])
@pytest.mark.parametrize("mode", [0o555, 0o000])
def test_directory_without_write_access(project, name, mode):
    (project / "old_init/0").mkdir(parents=True)
    before = tree(project)
    locked = project / name
    locked.chmod(mode)
    try:
        result = init(project, "--force")
    finally:
        locked.chmod(0o755)
    assert result.exit_code == 1
    assert f"chmod -R u+rwX {locked}" in result.output
    assert tree(project) == before
    # Following the advice is enough.
    assert init(project, "--force").exit_code == 0


@pytest.mark.parametrize("code, advice", [
    (errno.EPERM, "chattr"), (errno.EBUSY, "mount point"),
    (errno.EXDEV, "different filesystem"), (errno.EIO, "Input/output error")])
@pytest.mark.parametrize("fails_on", ["config.yaml", "static", "static_patches", "fs.tar.gz"])
def test_move_fails_halfway(project, monkeypatch, code, advice, fails_on):
    before = tree(project)
    real = os.rename

    def rename(src, dst):
        if os.path.basename(src) == fails_on and "old_init" in str(dst):
            raise OSError(code, os.strerror(code), src)
        real(src, dst)

    monkeypatch.setattr(os, "rename", rename)
    result = init(project, "--force")
    assert result.exit_code == 1
    assert advice in result.output and fails_on in result.output
    assert tree(project) == before


def test_other_owner_is_told_to_chown(project, monkeypatch):
    before = tree(project)
    real = os.access
    monkeypatch.setattr(os, "access", lambda p, m: p != str(project) and real(p, m))
    monkeypatch.setattr(os, "geteuid", lambda: 12345)
    result = init(project, "--force")
    assert result.exit_code == 1
    assert f'sudo chown -R "$(id -u)" {project}' in result.output
    assert tree(project) == before


def test_container_paths_are_explained():
    e = OSError(errno.EBUSY, os.strerror(errno.EBUSY))
    assert "path on the host" in init_force._explain(e, "/host_projects/fw/static", "/host_projects/fw")
    assert "path on the host" not in init_force._explain(e, "/work/fw/static", "/work/fw")


def interrupt(out):
    raise KeyboardInterrupt


def terminate(out):
    os.kill(os.getpid(), signal.SIGTERM)


@pytest.mark.parametrize("effect", [lambda out: None, interrupt, terminate])
def test_failed_generation_puts_everything_back(project, monkeypatch, effect):
    # Ignored here, so that a regression does not kill pytest.
    old = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        before = tree(project)
        gen_stub(monkeypatch, effect)
        assert init(project, "--force").exit_code != 0
        assert tree(project) == before
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGTERM, old)


def test_second_init_or_refresh_is_refused(project):
    before = tree(project)
    fd = os.open(project, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        for args in (["init", str(project.parent / "fw.tar.gz"), "--output", str(project), "--force"],
                     ["refresh", str(project)]):
            result = CliRunner().invoke(main.cli, args)
            assert result.exit_code == 1
            assert "Another penguin init or refresh is running" in result.output
    finally:
        os.close(fd)
    assert tree(project) == before


def test_not_a_penguin_project(project):
    """config.yaml and static/ are common names in other projects."""
    other = project.parent / "site"
    write(other, {"config.yaml": "title: my site\n", "static/site.css": "css"})
    before = tree(other)
    result = CliRunner().invoke(
        main.cli, ["init", str(project.parent / "fw.tar.gz"), "--output", str(other), "--force"])
    assert result.exit_code == 1
    assert "does not look like a penguin project" in result.output
    assert tree(other) == before


# --- The archive in base/ ---

def test_old_archive_is_kept_unless_identical(project):
    assert init(project, "--force").exit_code == 0
    assert (project / "old_init/0/base/fs.tar.gz").read_text() == "previous rootfs"
    assert init(project, "--force").exit_code == 0
    assert not (project / "old_init/1/base").exists()
    assert (project / "base/fs.tar.gz").read_text() == "new rootfs"


@pytest.mark.parametrize("link", ["symlink", "hardlink", "base"])
def test_files_outside_the_project_are_not_written(project, link):
    """base/fs.tar.gz or base/ may be a link to the user's original firmware."""
    shared = project.parent / "shared"
    (project / "base").rename(shared)
    if link == "base":
        (project / "base").symlink_to(shared)
    else:
        (project / "base").mkdir()
        make = os.symlink if link == "symlink" else os.link
        make(shared / "fs.tar.gz", project / "base/fs.tar.gz")

    assert init(project, "--force").exit_code == 0
    assert (shared / "fs.tar.gz").read_text() == "previous rootfs"
    assert (project / "base/fs.tar.gz").read_text() == "new rootfs"


def test_truncated_config_is_a_failure(tmp_path, monkeypatch):
    """gen_config can fail after it created config.yaml, e.g. on a full disk."""
    real = subprocess.Popen
    out = tmp_path / "config.yaml"
    out.write_text("core:")
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: real(["false"], start_new_session=True))
    assert gen_config.fakeroot_gen_config("fs.tar.gz", out, str(tmp_path), 0) is None


def test_generate_exits_nonzero_on_failure(tmp_path):
    result = CliRunner().invoke(gen_config.main, [
        "generate", "--fs", str(tmp_path / "none.tar.gz"),
        "--out", str(tmp_path / "config.yaml"), "--artifacts", str(tmp_path)])
    assert result.exit_code == 1


def test_unfinished_first_init_suggests_force(project):
    (project / "config.yaml").unlink()
    result = init(project)
    assert "did not finish" in str(result.exception) and "--force" in str(result.exception)
