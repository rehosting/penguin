"""The init analyses follow links inside the firmware tree: an absolute target
is a path in the firmware, and a target outside the tree does not exist."""
import os
import subprocess
import types

import pytest

from penguin import static_analyses
from penguin.config_patchers import FileHelper, NvramHelper
from penguin.init_plugin import FileIndex, InitContext
from penguin.plugin_manager import _import_plugin_classes
from penguin.static_analyses import find_kernel_versions

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def plugin(file, name, root, plugins=None):
    cls = dict(_import_plugin_classes(f"{REPO}/pyplugins/init/{file}.py"))[name]
    cls = type(name, (cls,), {"plugins": plugins})
    inst = cls.__new__(cls)
    inst.ctx = InitContext(fs_archive=root / "none", extracted_fs=root, proj_dir=root,
                           static_dir=root / "s", patch_dir=root / "p")
    return inst


def patch(file, name, root, plugins=None):
    inst = plugin(file, name, root, plugins)
    return inst.patch(inst.ctx)


def write(root, rel, data=b"", mode=0o755):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def link(root, rel, target):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


NVRAM = b"".join(b"key%d=v\n" % i for i in range(8)) + b"last_key=1\n"


@pytest.fixture
def trees(tmp_path):
    """An empty firmware tree, and a directory next to it."""
    (tmp_path / "fw").mkdir()
    (tmp_path / "other").mkdir()
    return tmp_path / "fw", tmp_path / "other"


@pytest.fixture(params=["absolute", "relative"])
def outside_link(request, trees):
    """Make a link in the firmware whose target exists only outside of it."""
    root, _ = trees

    def make(rel, target):
        if request.param == "relative":
            target = "../" * len(root.parents) + "../" * rel.count("/") + str(target)[1:]
        link(root, rel, target)
        assert (root / rel).exists()        # it does lead there outside init
    return make


def elf(path):
    with open("/proc/self/exe", "rb") as f:
        path.write_bytes(f.read())
    path.chmod(0o755)
    return path


def libraries(root):
    ids = types.SimpleNamespace(ArchId=types.SimpleNamespace(arch="intel64"))
    return plugin("library_symbols", "LibrarySymbols", root, ids).library_info


def shell_arch(root):
    return plugin("arch_id", "ArchId", root)._shell_arch(str(root))


def test_index(trees, outside_link):
    root, other = trees
    write(other, "tool")
    write(root, "bin/busybox")
    outside_link("bin/out", other / "tool")
    link(root, "bin/ls", "/bin/busybox")
    index = {e.rel: e for e in FileIndex(root).entries}
    out, ls = index["/bin/out"], index["/bin/ls"]
    assert (out.is_file, out.executable, out.is_symlink, out.real) == (False, False, True, None)
    assert (ls.is_file, ls.executable, ls.is_symlink) == (True, True, True)
    assert ls.path == str(root / "bin/ls") and ls.real == str(root / "bin/busybox")


def test_clusters(trees, outside_link):
    root, other = trees
    write(other, "tool", b"other")
    outside_link("bin/tool", other / "tool")
    write(root, "bin/busybox", b"fw")
    link(root, "bin/ls", "/bin/busybox")
    found = plugin("cluster_collector", "ClusterCollector", root).clusters
    assert sorted(found["files"]) == ["busybox", "ls"] and len(found["executable_hashes"]) == 1


@pytest.mark.parametrize("full_path", [True, False])
def test_nvram_files(trees, outside_link, full_path):
    root, other = trees
    write(other, "nvram.conf", NVRAM)
    outside_link("etc/nvram.conf" if full_path else "x/nvram.conf", other / "nvram.conf")
    outside_link("var/etc", other)                 # a linked directory
    write(other, "nvram.default", NVRAM)
    assert NvramHelper.nvram_config_analysis(str(root), full_path) == {}


@pytest.mark.parametrize("path", ["etc/nvram.conf", "x/nvram.conf"])
def test_nvram_file_behind_a_link(trees, path):
    root, _ = trees
    write(root, "ro/defaults", NVRAM)
    link(root, path, "/ro/defaults")
    result = NvramHelper.nvram_config_analysis(str(root), path.startswith("etc"))
    assert result["last_key"] == "1"


def test_strings_of_scripts(trees, outside_link):
    root, other = trees
    write(other, "a.sh", b"/mnt/otherdir/\n")
    outside_link("a.sh", other / "a.sh")
    write(root, "real", b"/mnt/fwdir/\n")
    link(root, "b.sh", "/real")
    assert list(FileHelper.find_shell_scripts(str(root))) == [root / "real"]
    inst = plugin("static_files", "GenerateShellMounts", root)
    inst.ctx._archive_files, inst.ctx._patches = [], {}
    assert list(inst.patch(inst.ctx)["static_files"]) == ["/mnt/fwdir/"]


def test_directory_exists(trees, outside_link):
    root, other = trees
    outside_link("mnt", other)
    (other / "a").mkdir()
    assert not FileHelper.exists(str(root), "/mnt/a")
    (root / "data/b").mkdir(parents=True)
    link(root, "m", "/data")
    assert FileHelper.exists(str(root), "/m/b") and FileHelper.exists(str(root), "/m/")


def test_libraries(trees, outside_link):
    root, other = trees
    outside_link("lib/libother.so", elf(other / "lib.so"))
    (root / "lib/libthin.so").write_bytes(b"")
    assert set(libraries(root)["symbols"]) == {"/lib/libthin.so"}


def test_thin_archive(trees):
    """A thin archive only holds the paths of other files; it is not a library."""
    root, other = trees
    (root / "lib").mkdir()
    try:
        (other / "a.c").write_text("int some_symbol(void) { return 1; }")
        subprocess.run(["gcc", "-shared", "-fPIC", "-o", other / "h.so", other / "a.c"],
                       check=True, capture_output=True)
        subprocess.run(["ar", "rcT", root / "lib/libthin.so", other / "h.so"],
                       check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("no working gcc or ar")
    assert libraries(root)["symbols"] == {"/lib/libthin.so": {}}
    (other / "h.so").rename(root / "lib/libfw.so")
    assert "some_symbol" in libraries(root)["symbols"]["/lib/libfw.so"]


def test_shell_arch(trees, outside_link):
    root, other = trees
    elf(other / "sh")
    outside_link("bin", other)                     # a linked parent directory
    assert shell_arch(root) is None
    (root / "bin").unlink()
    (root / "usr/bin").mkdir(parents=True)
    elf(root / "usr/bin/sh")
    link(root, "bin", "/usr/bin")
    assert shell_arch(root) is not None


def test_device_names(trees, outside_link):
    root, other = trees
    write(other, "ttyS1")
    outside_link("dev", other)
    names = plugin("pseudofile_finder", "PseudofileFinder", root)._get_devfiles_in_fs
    assert names(str(root)) == []
    (root / "dev").unlink()
    write(root, "real/ttyS9")
    link(root, "dev", "/real")
    assert names(str(root)) == ["/dev/ttyS9"]


def test_files_other_patches_look_for(trees, outside_link):
    root, other = trees
    for name in ("securetty", "gpio", "libcm.so", "libshared.so"):
        write(other, name)
    for rel in ("etc/securetty", "bin/gpio", "usr/lib/libcm.so", "usr/lib/libshared.so"):
        outside_link(rel, other / rel.split("/")[-1])
    assert not patch("static_files", "DeleteFiles", root)
    assert not patch("pseudofile_patches", "LinksysHack", root)


def test_kernel_version_directory(trees, outside_link, monkeypatch):
    monkeypatch.setattr(static_analyses, "get_available_kernel_versions", lambda: [(4, 10)])
    root, other = trees
    outside_link("lib/modules/4.4.60", other)
    assert find_kernel_versions(str(root))["potential_kernels"] == []
    (root / "real").mkdir()
    link(root, "lib/modules/4.4.61", "/real")
    assert find_kernel_versions(str(root))["potential_kernels"] == ["4.4.61"]
