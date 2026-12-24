"""`penguin init` on a firmware image, with a stand-in for fw2tar."""
import json
import os

import pytest
from click.testing import CliRunner

from penguin import __main__ as cli
from penguin import firmware as fw

FW2TAR = """#!/bin/sh
if [ "$1" = --help ]; then echo "  --force $HAS_KERNEL"; exit; fi
echo "args: $*"
echo "pythonpath: $PYTHONPATH"
while [ "$1" != --output ]; do shift; done
[ -n "$STATUS" ] && exit "$STATUS"
echo rootfs > "$2.rootfs.tar.gz"
echo '{"input_hash": "abc", "extractor": "unblob", "file": "/tmp/x"}' > "$2.rootfs.tar.gz.manifest.json"
"""


@pytest.fixture
def image(tmp_path, monkeypatch):
    programs = tmp_path / "bin"
    programs.mkdir()
    (programs / "fakeroot_fw2tar").write_text(FW2TAR)
    (programs / "fakeroot_fw2tar").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    for name in ("STATUS", "HAS_KERNEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PYTHONPATH", "/penguin/modules")
    (tmp_path / "my_fw-1.2.bin").write_bytes(b"firmware")
    return tmp_path / "my_fw-1.2.bin"


@pytest.fixture
def init(tmp_path, monkeypatch):
    """Runs `penguin init`; `init.rootfs` is what the config was made from."""
    def gen_config(rootfs, out, output, *args, **kwargs):
        run.rootfs = rootfs
        with open(rootfs) as f:
            run.content = f.read()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("config")
        return str(out)

    def run(*args):
        return CliRunner().invoke(cli.cli, ["init", *map(str, args)])

    run.rootfs = None
    monkeypatch.setattr(cli, "fakeroot_gen_config", gen_config)
    monkeypatch.setattr(cli, "_startup_checks", lambda verbose: None)
    monkeypatch.chdir(tmp_path)
    return run


def test_an_image_is_extracted(image, init, tmp_path):
    result = init(image)
    assert result.exit_code == 0, result.output
    assert init.content == "rootfs\n"
    # Nothing is left of the extraction but the record in the project.
    assert not os.path.exists(init.rootfs)
    assert sorted(p.name for p in image.parent.iterdir()) == ["bin", image.name, "projects"]
    record = tmp_path / "projects" / "my_fw-1.2" / fw.EXTRACTION_DIR
    manifest = json.loads((record / fw.MANIFEST).read_text())
    assert (manifest["extractor"], manifest["file"]) == ("unblob", image.name)
    log = (record / fw.LOG).read_text()
    assert str(image) in log
    # The extractors have their own Python, and this fw2tar has no --kernel.
    assert "pythonpath: \n" in log
    assert "--kernel" not in log


@pytest.mark.parametrize("option, wanted", [
    ([], True),
    (["--no-vendor-kernel"], False),
])
def test_the_kernel_is_looked_for(image, init, tmp_path, monkeypatch, option, wanted):
    monkeypatch.setenv("HAS_KERNEL", "--kernel")
    assert init(image, "--output", tmp_path / "proj", *option).exit_code == 0
    log = (tmp_path / "proj" / fw.EXTRACTION_DIR / fw.LOG).read_text()
    assert ("--kernel" in log) == wanted


@pytest.mark.parametrize("status, message", [
    ("2", "no root filesystem"),
    ("3", "ran out of time"),
    ("1", "exit status 1"),
])
def test_a_failed_extraction_changes_nothing(
        image, init, tmp_path, monkeypatch, caplog, status, message):
    monkeypatch.setenv("STATUS", status)
    old = tmp_path / "proj" / "config.yaml"
    old.parent.mkdir()
    old.write_text("mine")
    result = init(image, "--output", old.parent, "--force")
    assert result.exit_code == 1
    assert init.rootfs is None
    assert old.read_text() == "mine"
    with pytest.raises(fw.ExtractionError, match=message):
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        fw.extract(image, scratch)


def test_an_existing_project_is_refused_before_extracting(image, init, tmp_path):
    (tmp_path / "proj" / "base").mkdir(parents=True)
    result = init(image, "--output", tmp_path / "proj")
    assert "already exists" in str(result.exception)
    assert init.rootfs is None


def test_a_rootfs_archive_is_used_as_it_is(init, tmp_path):
    rootfs = tmp_path / "fw.rootfs.tar.gz"
    rootfs.write_text("made by hand")
    result = init(rootfs)
    assert result.exit_code == 0, result.output
    assert init.rootfs == str(rootfs)
    assert not (tmp_path / "projects" / "fw" / fw.EXTRACTION_DIR).exists()


def test_without_fw2tar(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(fw.ExtractionError, match="no fw2tar here"):
        fw.extract(tmp_path / "fw.bin", tmp_path)
