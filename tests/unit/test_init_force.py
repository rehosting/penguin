"""`penguin init --force` on an existing project keeps the user's files.

It used to delete the whole project directory: hand-written patches, plugins
and results included.
"""
import subprocess
import tarfile

import pytest
from click.testing import CliRunner

import penguin.__main__ as main
import penguin.gen_config as gen_config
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
    write(proj, {**USER_FILES, **GENERATED, "base/fs.tar.gz": "old rootfs"})
    (tmp_path / "fw.tar.gz").write_text("new rootfs")

    def fake_gen(rootfs, out, output, *args, **kwargs):
        assert not out.exists(), "a stale config.yaml would hide a failed init"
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
