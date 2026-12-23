"""``penguin unpack`` only writes and deletes inside its output directory."""

import io
import tarfile

import pytest
import yaml
from click.testing import CliRunner

import penguin.__main__ as main


@pytest.fixture(autouse=True)
def no_startup_checks(monkeypatch):
    monkeypatch.setattr(main, "_startup_checks", lambda *a, **k: None)


def _archive(path, base_name):
    meta = yaml.dump({"format_version": 1, "base_name": base_name}).encode()
    with tarfile.open(path, "w:gz") as tar:
        for name, data in ((".penguin_packaged_version", meta),
                           ("config.yaml", b"core: {}\n")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def _unpack(archive, output, *args):
    return CliRunner().invoke(
        main.cli, ["unpack", str(archive), "--output", str(output), *args])


def _tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


@pytest.mark.parametrize("force", [[], ["--force"]])
@pytest.mark.parametrize("name", [
    "..", ".", "../x", "../../x", "a/b", "a/..", "x/", "/ABS", 7, ["x"]])
def test_name_that_is_not_a_plain_component_is_refused(tmp_path, name, force):
    if name == "/ABS":
        name = str(tmp_path / "abs")
    archive = _archive(tmp_path / "a.tar.gz", name)
    (tmp_path / "ws" / "other").mkdir(parents=True)
    (tmp_path / "ws" / "other" / "notes.txt").write_text("keep")
    before = _tree(tmp_path)
    # An output directory that does not exist yet is not created either.
    for output in (tmp_path / "ws" / "other", tmp_path / "ws" / "new"):
        res = _unpack(archive, output, *force)
        assert isinstance(res.exception, ValueError)
        assert "not a plain directory name" in str(res.exception)
        assert _tree(tmp_path) == before


@pytest.mark.parametrize("filename", ["...tar.gz", "..tar.gz", ".tar.gz"])
def test_file_name_fallback_is_checked_too(tmp_path, filename):
    archive = _archive(tmp_path / filename, None)
    (tmp_path / "out").mkdir()
    before = _tree(tmp_path)
    res = _unpack(archive, tmp_path / "out", "--force")
    assert isinstance(res.exception, ValueError)
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("name", ["fw", "fw 1.2", "..fw", "-fw"])
def test_plain_name_is_extracted(tmp_path, name):
    res = _unpack(_archive(tmp_path / "a.tar.gz", name), tmp_path / "out")
    assert res.exit_code == 0, res.exception
    assert (tmp_path / "out" / name / "config.yaml").is_file()


def test_file_name_fallback(tmp_path):
    res = _unpack(_archive(tmp_path / "fw.tar.gz", None), tmp_path / "out")
    assert res.exit_code == 0, res.exception
    assert (tmp_path / "out" / "fw" / "config.yaml").is_file()


@pytest.mark.parametrize("dangling", [False, True])
def test_force_replaces_a_symlink_not_its_target(tmp_path, dangling):
    archive = _archive(tmp_path / "a.tar.gz", "fw")
    elsewhere = tmp_path / "elsewhere"
    if not dangling:
        elsewhere.mkdir()
        (elsewhere / "keep").write_text("keep")
    (tmp_path / "out").mkdir()
    target = tmp_path / "out" / "fw"
    target.symlink_to(elsewhere)

    res = _unpack(archive, tmp_path / "out")
    assert "already exists" in str(res.exception) and target.is_symlink()

    res = _unpack(archive, tmp_path / "out", "--force")
    assert res.exit_code == 0, res.exception
    assert not target.is_symlink() and (target / "config.yaml").is_file()
    assert _tree(elsewhere) == ([] if dangling else ["keep"])


def test_force_stops_when_the_old_directory_cannot_be_deleted(tmp_path, monkeypatch):
    archive = _archive(tmp_path / "a.tar.gz", "fw")
    (tmp_path / "out" / "fw").mkdir(parents=True)

    def fail(path, ignore_errors=False, **k):
        if not ignore_errors:
            raise PermissionError(path)
    real = main.shutil.rmtree
    monkeypatch.setattr(main.shutil, "rmtree", fail)
    res = _unpack(archive, tmp_path / "out", "--force")
    monkeypatch.setattr(main.shutil, "rmtree", real)
    assert isinstance(res.exception, PermissionError)
    assert _tree(tmp_path / "out" / "fw") == []
