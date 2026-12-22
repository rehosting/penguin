"""Init analyses on small invented trees: links, odd file names and contents,
and the same answer every run."""
import os
import re
import subprocess
import tarfile
import types

import pytest

from penguin import static_analyses
from penguin.config_patchers import NvramHelper, make_shims
from penguin.init_plugin import InitContext
from penguin.plugin_manager import _import_plugin_classes
from penguin.static_analyses import FileSystemHelper, find_kernel_versions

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


@pytest.mark.parametrize("have_rg", [True, False])
def test_find_regex_reads_every_file(tmp_path, monkeypatch, have_rg):
    write(tmp_path, "etc/.hidden/a", b"/dev/one")
    write(tmp_path, "d/.ignore", b"*.conf\n")
    write(tmp_path, "d/x.conf", b"/dev/two")
    with open(os.fsencode(tmp_path) + b"/caf\xe9", "w") as f:
        f.write("/dev/three")

    def rg(cmd, **kwargs):
        if not have_rg:
            raise FileNotFoundError("rg")
        assert {"--hidden", "--no-ignore", "--null"} <= set(cmd)
        names = [b"/d/x.conf", b"/caf\xe9", b"/etc/.hidden/a"]
        return b"".join(os.fsencode(tmp_path) + n + b"\0" for n in names)

    monkeypatch.setattr(static_analyses, "check_output", rg)
    found = FileSystemHelper.find_regex(re.compile("/dev/([a-z]+)"), str(tmp_path))
    assert sorted(found) == ["one", "three", "two"]


@pytest.mark.parametrize("version, kernel", [
    ("2.6.36", "4.10"), ("3.10.14", "4.10"), ("3.14.77", "4.10"), ("3.18.20", "4.10"),
    ("4.19.1", "4.10"), ("5.4.1", "4.10"), ("5.15.1", "6.13"), ("6.1.1", "6.13"),
])
def test_closest_kernel(monkeypatch, version, kernel):
    monkeypatch.setattr(static_analyses, "get_available_kernel_versions",
                        lambda: [(4, 10), (6, 13)])
    assert static_analyses.select_best_kernel({version}) == kernel


@pytest.mark.parametrize("versions, target", [
    (["4.4.60-vendor"], "/lib/modules/4.4.60-vendor"),
    (["3.10.1-a", "4.4.60"], "/lib/modules/4.4.60"),
    (["4.10.0"], None),     # already there: don't link it to itself
    ([], None),
])
def test_kernel_modules_link(tmp_path, monkeypatch, versions, target):
    monkeypatch.setattr(static_analyses, "get_available_kernel_versions",
                        lambda: [(4, 10), (6, 13)])
    for v in versions:
        (tmp_path / "lib/modules" / v).mkdir(parents=True)
    found = types.SimpleNamespace(versions=find_kernel_versions(str(tmp_path)))
    result = patch("kernel_modules", "KernelModules", tmp_path,
                   types.SimpleNamespace(KernelVersionFinder=found))
    if target is None:
        assert not result
    else:
        assert result["static_files"] == {
            "/lib/modules/4.10.0": {"type": "symlink", "target": target}}


def test_shell_behind_an_absolute_link_is_kept(tmp_path):
    write(tmp_path, "sbin/invented-busybox")
    link(tmp_path, "bin/sh", "/sbin/invented-busybox")
    assert "/bin/sh" not in patch("static_files", "GenerateMissingFiles", tmp_path)["static_files"]


def test_missing_shell_is_still_added(tmp_path):
    link(tmp_path, "bin/sh", "/not/there")
    assert "/bin/sh" in patch("static_files", "GenerateMissingFiles", tmp_path)["static_files"]


def test_hosts_is_the_firmwares(tmp_path):
    root = tmp_path / "root"
    write(root, "real/hosts", b"10.0.0.1 caf\xe9\n")
    link(root, "etc/hosts", "/real/hosts")
    hosts = patch("static_files", "GenerateMissingFiles", root)["static_files"]["/etc/hosts"]
    assert hosts["contents"].startswith("10.0.0.1 caf")
    assert hosts["contents"].endswith("127.0.0.1 localhost\n")


def test_libc_behind_an_absolute_link(tmp_path):
    with open("/proc/self/exe", "rb") as f:
        write(tmp_path, "lib/libinvented-1.so", f.read())
    link(tmp_path, "lib/libc.so.0", "/lib/libinvented-1.so")
    result = patch("lib_inject", "LibInjectSymlinks", tmp_path)
    assert "/lib/lib_inject.so" in result["static_files"]


def test_firmae_file_specific_values(tmp_path):
    write(tmp_path, "usr/sbin/httpd", b"filter_rule_tbl\0rip_multicast\0")
    assert patch("nvram", "NvramFirmAEFileSpecific", tmp_path) == {
        "nvram": {"rip_multicast": "0", "filter_rule_tbl": ""}}


def test_nvram_files(tmp_path):
    keys = b"".join(b"k%d=v\n" % i for i in range(8))
    write(tmp_path, "etc/nvram.default", keys + b"lan=first\nname=caf\xe9\n")
    write(tmp_path, "etc/nvram.conf", keys + b"lan=second\n")
    (tmp_path / "etc/nvram.update").mkdir()
    result = NvramHelper.nvram_config_analysis(str(tmp_path))
    assert result["lan"] == "first" and result["name"].startswith("caf")


def test_nvram_table_in_a_64_bit_file(tmp_path):
    src = tmp_path / "a.c"
    src.write_text('struct { const char *k, *v, *z; } router_defaults[] = '
                   '{{"lan_ip", "1.2.3.4", 0}, {0, 0, 0}, {0, 0, 0}};'
                   'int main() { return 0; }')
    try:
        subprocess.run(["gcc", "-no-pie", "-o", tmp_path / "a", src],
                       check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("no working gcc")
    if (tmp_path / "a").read_bytes()[4] != 2:
        pytest.skip("not a 64-bit compiler")
    symbols = dict(_import_plugin_classes(
        f"{REPO}/pyplugins/init/library_symbols.py"))["LibrarySymbols"]
    assert symbols.get_nvram_info(str(tmp_path / "a"), ("intel64", "el")) == {
        "lan_ip": "1.2.3.4"}


def test_hard_linked_reboot_is_shimmed(tmp_path):
    box = write(tmp_path, "bin/busybox")
    (tmp_path / "sbin").mkdir()
    os.link(box, tmp_path / "sbin/reboot")
    with tarfile.open(tmp_path / "fs.tar", "w") as tar:
        tar.add(box, "./bin/busybox")
        tar.add(tmp_path / "sbin/reboot", "./sbin/reboot")
    with tarfile.open(tmp_path / "fs.tar") as tar:
        assert tar.getmember("./sbin/reboot").islnk()
        shims = make_shims(tar.getmembers(), {"reboot": "exit0.sh"})
    assert list(shims["static_files"]) == ["/sbin/reboot"]


def test_clusters_are_sorted(tmp_path):
    for name in "dcab":
        write(tmp_path, name, name.encode())
    result = plugin("cluster_collector", "ClusterCollector", tmp_path).clusters
    assert result["files"] == ["a", "b", "c", "d"]
    assert len(result["executable_hashes"]) == 4
    assert result["executable_hashes"] == sorted(result["executable_hashes"])
