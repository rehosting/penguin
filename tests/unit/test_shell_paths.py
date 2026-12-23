"""Project paths are passed to shell commands as one word, whatever they hold."""

import re
import shlex
import shutil
import tarfile

import pytest

from penguin import gen_image, static_analyses
from penguin.utils import construct_empty_fs

NAMES = ["it's", 'a "b" c', "a $b `c`", "a; b # c", "a b"]


@pytest.fixture(params=NAMES)
def odd_dir(request, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    d = tmp_path / request.param
    d.mkdir()
    return d


def test_construct_empty_fs(odd_dir):
    construct_empty_fs(str(odd_dir / "empty.tar.gz"))
    with tarfile.open(odd_dir / "empty.tar.gz") as tar:
        assert tar.getnames() == []


@pytest.mark.skipif(not shutil.which("pigz"), reason="needs pigz")
def test_make_image(odd_dir, monkeypatch):
    construct_empty_fs(str(odd_dir / "fs.tar.gz"))
    monkeypatch.setattr(gen_image, "tar_add_min_files", lambda *a: None)
    monkeypatch.setattr(gen_image, "tar_add_tool_closure", lambda *a: None)
    # Only the shell commands matter here, not building the 4 GB image.
    real = gen_image.check_output
    monkeypatch.setattr(gen_image, "check_output",
                        lambda cmd, **k: real(cmd, **k) if k.get("shell") else b"")
    gen_image.make_image(str(odd_dir / "fs.tar.gz"), str(odd_dir / "image.qcow2"),
                         str(odd_dir / "artifacts"), {})
    assert len(list((odd_dir / "artifacts").glob("fs_out_*.tar"))) == 1


def test_filesystem_search(odd_dir, monkeypatch):
    seen = []
    monkeypatch.setattr(static_analyses, "check_output",
                        lambda cmd, **k: seen.append(cmd) or b"")
    static_analyses.FileSystemHelper.find_regex(re.compile("it's"), odd_dir)
    assert shlex.split(seen[0])[-2:] == ["it's", str(odd_dir)]
