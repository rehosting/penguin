"""The vendor kernel as an optional second input of `penguin init`."""
import hashlib
import io
import json
import random
import shutil
import tarfile

import pytest
from click.testing import CliRunner

from penguin import __main__ as cli
from penguin import vendor_kernel as vk

KERNEL = b"unpacked kernel" * 1000
TREE = b"\xd0\x0d\xfe\xed tree"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_index(**changes):
    index = {
        "format": "fw2tar-kernel",
        "version": 1,
        "input_hash": "abc",
        "chosen": "kernel-0",
        "kernels": [{"id": "kernel-0", "file": "kernel-0/kernel.bin", "sha256": sha(KERNEL),
                     "version": "5.10.176", "arch": "mips"}],
        "device_trees": [{"file": "dtb/0.dtb", "sha256": sha(TREE)}],
        "a_field_from_the_future": [1],
    }
    index.update(changes)
    return index


def make_archive(path, index=None, files=None, extra=()):
    files = files or {"kernel-0/kernel.bin": KERNEL, "dtb/0.dtb": TREE}
    members = [("kernel.json", json.dumps(index or make_index()).encode()), *files.items()]
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)
    return path


@pytest.fixture
def project(tmp_path):
    (tmp_path / "proj" / "base").mkdir(parents=True)
    return tmp_path / "proj"


@pytest.fixture
def no_fw2tar(monkeypatch):
    monkeypatch.setattr(vk.shutil, "which", lambda name: None)


def test_a_project_without_one(project):
    assert vk.load_vendor_kernel(project) is None


def test_it_is_kept_with_its_hash(tmp_path, project):
    archive = make_archive(tmp_path / "fw.kernel.tar.gz")
    index = vk.add_to_project(archive, project)
    assert index == vk.load_vendor_kernel(project) == make_index()
    kept = project / "base" / "kernel"
    assert (kept / "kernel-0" / "kernel.bin").read_bytes() == KERNEL
    assert (kept / "dtb" / "0.dtb").read_bytes() == TREE
    source = json.loads((kept / "source.json").read_text())
    assert source == {"name": "fw.kernel.tar.gz", "sha256": sha(archive.read_bytes())}
    assert "5.10.176" in vk.describe(index)
    # Nothing else is left behind.
    assert [p.name for p in (project / "base").iterdir()] == ["kernel"]


def test_no_clear_choice_is_said(tmp_path):
    assert "none of them" in vk.describe(make_index(chosen=None))


def link(name, target):
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    return info


@pytest.mark.parametrize("extra", [
    [tarfile.TarInfo("../outside")],
    [tarfile.TarInfo("/tmp/outside")],
    [tarfile.TarInfo("dtb/../../outside")],
    [tarfile.TarInfo(".hidden")],
    [tarfile.TarInfo("a/b/c/d")],
    [tarfile.TarInfo("source.json")],
    [tarfile.TarInfo("dtb/0.dtb")],
    [link("dtb/link", "/etc/passwd")],
])
def test_unexpected_members_are_refused(tmp_path, project, extra):
    archive = make_archive(tmp_path / "bad.tar.gz", extra=extra)
    with pytest.raises(vk.VendorKernelError, match="unexpected"):
        vk.add_to_project(archive, project)
    assert list((project / "base").iterdir()) == []


def test_size_is_limited(tmp_path, project, monkeypatch):
    archive = make_archive(tmp_path / "big.tar.gz")
    monkeypatch.setattr(vk, "MAX_TOTAL", 100)
    with pytest.raises(vk.VendorKernelError, match="too large"):
        vk.add_to_project(archive, project)


@pytest.mark.parametrize("changes, message", [
    ({"version": 2}, "update Penguin"),
    ({"version": "1"}, "valid version"),
    ({"version": None}, "valid version"),
    ({"format": "other"}, "format"),
    ({"kernels": [{"id": "kernel-0"}]}, "list of kernels"),
    ({"kernels": [{"file": "kernel-0/kernel.bin", "sha256": sha(b"other")}]}, "hash"),
    ({"kernels": [{"file": "kernel-9/kernel.bin", "sha256": sha(KERNEL)}]}, "missing"),
])
def test_a_wrong_index_is_refused_and_the_old_one_stays(tmp_path, project, changes, message):
    vk.add_to_project(make_archive(tmp_path / "good.tar.gz"), project)
    archive = make_archive(tmp_path / "bad.tar.gz", make_index(**changes))
    with pytest.raises(vk.VendorKernelError, match=message):
        vk.add_to_project(archive, project)
    assert vk.load_vendor_kernel(project) == make_index()


def test_a_cut_off_archive_is_refused(tmp_path, project):
    archive = make_archive(tmp_path / "cut.tar.gz", files={
        "kernel-0/kernel.bin": KERNEL, "dtb/0.dtb": TREE,
        "env/0.bin": random.Random(1).randbytes(300_000)})
    archive.write_bytes(archive.read_bytes()[:-5000])
    with pytest.raises(vk.VendorKernelError):
        vk.add_to_project(archive, project)


def rootfs_with(tmp_path, input_hash="abc"):
    rootfs = tmp_path / "fw.v1.2.rootfs.tar.gz"
    rootfs.write_bytes(b"")
    if input_hash is not None:
        (tmp_path / (rootfs.name + ".manifest.json")).write_text(
            json.dumps({"input_hash": input_hash}))
    return rootfs


def test_the_archive_next_to_the_rootfs_is_found(tmp_path):
    rootfs = rootfs_with(tmp_path)
    assert vk.find_next_to(rootfs) is None
    archive = make_archive(tmp_path / "fw.v1.2.kernel.tar.gz")
    assert vk.find_next_to(rootfs) == archive
    assert vk.find_next_to(tmp_path / "other.tar.gz") is None


@pytest.mark.parametrize("rootfs_hash, kernel_hash", [
    ("abc", "def"), (None, "abc"), ("", ""), ("abc", None)])
def test_an_archive_of_other_firmware_is_not_used(tmp_path, rootfs_hash, kernel_hash):
    make_archive(tmp_path / "fw.v1.2.kernel.tar.gz", make_index(input_hash=kernel_hash))
    assert vk.find_next_to(rootfs_with(tmp_path, rootfs_hash)) is None


def test_a_newer_format_next_to_the_rootfs_is_not_used(tmp_path):
    make_archive(tmp_path / "fw.v1.2.kernel.tar.gz", make_index(version=2))
    assert vk.find_next_to(rootfs_with(tmp_path)) is None


def test_another_file_needs_fw2tar(tmp_path, project, no_fw2tar):
    other = tmp_path / "zImage"
    other.write_bytes(b"x" * 1000)
    with pytest.raises(vk.VendorKernelError, match="no fw2tar here"):
        vk.add_to_project(other, project)


@pytest.mark.parametrize("finds", [True, False])
def test_fw2tar_looks_for_a_kernel_in_another_file(tmp_path, project, monkeypatch, finds):
    prepared = make_archive(tmp_path / "prepared.tar.gz")
    tool = tmp_path / "fw2tar"
    tool.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = --help ]; then echo "  --kernel"; exit; fi\n'
        "for last; do :; done\n"
        'while [ "$1" != --output ]; do shift; done\n'
        '[ -f "$last" ] || exit 1\n'
        + (f'cp "{prepared}" "$2.kernel.tar.gz"\n' if finds else "") + "exit 2\n")
    tool.chmod(0o755)
    monkeypatch.setattr(vk.shutil, "which", lambda name: str(tool))
    source = tmp_path / "zImage"
    source.write_bytes(b"x" * 1000)
    if not finds:
        with pytest.raises(vk.VendorKernelError, match="found neither"):
            vk.add_to_project(source, project)
        return
    vk.add_to_project(source, project)
    kept = json.loads((project / "base/kernel/source.json").read_text())
    assert kept == {"name": "zImage", "sha256": sha(b"x" * 1000)}


@pytest.fixture
def init(tmp_path, monkeypatch):
    """`penguin init` with a stand-in for the analyses."""
    def generate(fs, out, artifacts_dir, verbose, **kwargs):
        (tmp_path / "out" / "base").mkdir(parents=True)
        out.write_text("core: {}\n")
        return str(out)

    monkeypatch.setattr(cli, "fakeroot_gen_config", generate)
    monkeypatch.setattr(cli, "_startup_checks", lambda verbose: None)

    def run(*args):
        result = CliRunner().invoke(
            cli.cli, ["init", str(tmp_path / "fw.v1.2.rootfs.tar.gz"), "--output",
                      str(tmp_path / "out"), *map(str, args)])
        return result, vk.load_vendor_kernel(tmp_path / "out")

    rootfs_with(tmp_path)
    return run


def test_init_without_one_adds_nothing(init, tmp_path):
    result, kernel = init()
    assert result.exit_code == 0 and kernel is None
    assert list((tmp_path / "out" / "base").iterdir()) == []


def test_init_uses_the_one_next_to_the_rootfs(init, tmp_path):
    make_archive(tmp_path / "fw.v1.2.kernel.tar.gz")
    result, kernel = init()
    assert result.exit_code == 0 and kernel == make_index()


def test_init_can_be_told_not_to(init, tmp_path):
    make_archive(tmp_path / "fw.v1.2.kernel.tar.gz")
    result, kernel = init("--no-vendor-kernel")
    assert result.exit_code == 0 and kernel is None


def test_init_with_a_named_one(init, tmp_path):
    archive = make_archive(tmp_path / "x.tar.gz", make_index(input_hash="def"))
    result, kernel = init("--vendor-kernel", archive)
    assert result.exit_code == 0 and kernel["input_hash"] == "def"


def test_only_a_named_one_that_is_bad_fails_init(init, tmp_path):
    index = make_index(device_trees=[{"file": "dtb/1.dtb", "sha256": ""}])
    archive = make_archive(tmp_path / "fw.v1.2.kernel.tar.gz", index)
    result, kernel = init()
    assert result.exit_code == 0 and kernel is None
    shutil.rmtree(tmp_path / "out")
    result, kernel = init("--vendor-kernel", archive)
    assert result.exit_code == 1 and kernel is None


@pytest.mark.skipif(shutil.which("pigz") is None, reason="needs pigz")
@pytest.mark.parametrize("has_kernel", [True, False])
def test_pack_includes_it(tmp_path, project, monkeypatch, has_kernel):
    (project / "config.yaml").write_text("core: {fs: base/fs.tar.gz}\n")
    (project / "base" / "fs.tar.gz").write_bytes(b"fs")
    if has_kernel:
        vk.add_to_project(make_archive(tmp_path / "fw.kernel.tar.gz"), project)
    config = {"core": {"fs": "base/fs.tar.gz"}}
    monkeypatch.setattr(cli, "_validate_project", lambda *args: config)

    cli._do_package(str(project), str(tmp_path / "out.tar.gz"))
    with tarfile.open(tmp_path / "out.tar.gz") as tar:
        names = tar.getnames()
    assert "base/fs.tar.gz" in names
    assert ("base/kernel/kernel-0/kernel.bin" in names) == has_kernel
    assert ("base/kernel/source.json" in names) == has_kernel
