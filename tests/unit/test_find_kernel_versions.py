"""find_kernel_versions(): where the firmware's kernel version is looked for."""
import os

import pytest

from penguin import static_analyses
from penguin.static_analyses import find_kernel_versions


@pytest.fixture(autouse=True)
def kernels(monkeypatch):
    monkeypatch.setattr(static_analyses, "get_available_kernel_versions",
                        lambda: [(4, 10), (6, 13)])


@pytest.fixture
def warnings(monkeypatch):
    seen = []
    monkeypatch.setattr(static_analyses.logger, "warning", seen.append)
    return seen


def module(root, rel, vermagic=None, magic=b"\x7fELF"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    info = b"license=GPL\0"
    if vermagic:
        info += b"vermagic=" + vermagic + b" SMP mod_unload ARMv7 \0"
    path.write_bytes(magic + info)
    return path


def summary(result):
    return {k: result[k] for k in ("potential_kernels", "source", "selected_kernel")}


def test_top_level_directory(tmp_path):
    (tmp_path / "lib/modules/4.4.60").mkdir(parents=True)
    (tmp_path / "opt/pkg/lib/modules/5.15.1").mkdir(parents=True)
    module(tmp_path, "lib/modules/extra.ko", b"5.10.0")
    result = find_kernel_versions(str(tmp_path))
    # /lib/modules decides alone when it names a version, as before.
    assert summary(result) == {"potential_kernels": ["4.4.60"], "source": "lib/modules",
                               "selected_kernel": "4.10"}


def test_compressed_modules_use_the_directory_name(tmp_path):
    module(tmp_path, "opt/pkg/lib/modules/5.15.1-vendor/a.ko.xz", magic=b"\xfd7zXZ")
    result = find_kernel_versions(str(tmp_path))
    assert summary(result) == {"potential_kernels": ["5.15.1-vendor"],
                               "source": "kernel modules", "selected_kernel": "6.13"}


def test_directories_without_modules_do_not_count(tmp_path):
    # An application's own "modules" directory, and one only named like lib.
    (tmp_path / "opt/app/lib/modules/5.15.1").mkdir(parents=True)
    module(tmp_path, "opt/zlib/modules/5.15.1/a.ko")
    assert find_kernel_versions(str(tmp_path))["source"] == "none"


@pytest.mark.parametrize("vermagic, version", [
    (b"5.15.1-vendor", "5.15.1-vendor"),
    (b"5.15.1", "5.15.1"),
    (b"5.15.1+", "5.15.1"),
    (b"5.15.1-rc1-a_b-c", "5.15.1"),
])
def test_vermagic(tmp_path, vermagic, version):
    module(tmp_path, "usr/drivers/a.ko")
    module(tmp_path, "usr/drivers/b.ko", vermagic)
    result = find_kernel_versions(str(tmp_path))
    assert summary(result) == {"potential_kernels": [version], "source": "kernel modules",
                               "selected_kernel": "6.13"}


def test_nothing_found_uses_the_default(tmp_path, warnings):
    module(tmp_path, "usr/drivers/a.ko")
    result = find_kernel_versions(str(tmp_path))
    assert summary(result) == {"potential_kernels": [], "source": "none",
                               "selected_kernel": static_analyses.DEFAULT_KERNEL}
    assert not warnings


def test_links_out_of_the_tree_are_not_followed(tmp_path):
    outside = tmp_path / "host"
    (outside / "lib/modules/5.15.1").mkdir(parents=True)
    root = tmp_path / "root"
    root.mkdir()
    (root / "opt").symlink_to(outside)
    assert find_kernel_versions(str(root))["potential_kernels"] == []


def test_warns_when_the_guest_kernel_is_older(tmp_path, warnings):
    (tmp_path / "lib/modules/4.14.90").mkdir(parents=True)
    assert find_kernel_versions(str(tmp_path))["selected_kernel"] == "4.10"
    assert len(warnings) == 1 and "4.14.90" in warnings[0] and "4.10" in warnings[0]


def test_no_warning_when_the_guest_kernel_is_newer(tmp_path, warnings):
    (tmp_path / "lib/modules/3.10.14").mkdir(parents=True)
    find_kernel_versions(str(tmp_path))
    assert not warnings


def test_most_modules_decide(tmp_path, warnings):
    """Neither a few newer modules nor the ones that sort first win."""
    for i in range(3):
        module(tmp_path, f"a_first/{i}.ko", b"5.15.1")
    for i in range(60):
        module(tmp_path, f"drivers/{i}.ko", b"4.4.60")
    result = find_kernel_versions(str(tmp_path))
    assert result["potential_kernels"] == ["4.4.60", "5.15.1"]
    assert result["firmware_kernel"] == "4.4.60"
    assert result["selected_kernel"] == "4.10"
    assert len(warnings) == 1 and "'4.4.60': 60, '5.15.1': 3" in warnings[0]


def test_own_modules_before_a_nested_root(tmp_path):
    module(tmp_path, "lib/modules/a.ko", b"4.4.60")
    for i in range(3):
        module(tmp_path, f"var/container/lib/modules/5.15.1/{i}.ko", b"5.15.1")
    assert find_kernel_versions(str(tmp_path))["potential_kernels"] == ["4.4.60"]


def test_absolute_lib_link_does_not_read_the_host(tmp_path):
    host = tmp_path / "host"
    (host / "modules/6.1.0").mkdir(parents=True)
    root = tmp_path / "root"
    module(root, "usr/lib/modules/4.4.60/a.ko", b"4.4.60")
    (root / "lib").symlink_to(host)
    assert find_kernel_versions(str(root))["potential_kernels"] == ["4.4.60"]


def test_only_real_module_files_are_read(tmp_path):
    outside = module(tmp_path, "outside.ko", b"6.1.0")
    root = tmp_path / "root"
    module(root, "good.ko", b"4.4.60")
    module(root, "translation.ko", b"5.15.1", magic=b"text")
    (root / "directory.ko").mkdir()
    (root / "link.ko").symlink_to(outside)
    (root / "loop.ko").symlink_to("loop.ko")
    (root / "zero.ko").symlink_to("/dev/zero")
    os.mkfifo(root / "fifo.ko")         # opening it would block
    with open(root / "huge.ko", "wb") as f:
        f.write(b"\x7fELF")
        f.truncate(static_analyses.MAX_MODULE_SIZE + 1)
    assert find_kernel_versions(str(root))["potential_kernels"] == ["4.4.60"]


def test_boot_time_lookup_does_not_search(tmp_path):
    """Old projects without core.kernel keep the kernel they always got."""
    module(tmp_path, "usr/drivers/a.ko", b"5.15.1")
    result = find_kernel_versions(str(tmp_path), search_modules=False)
    assert summary(result) == {"potential_kernels": [], "source": "none",
                               "selected_kernel": static_analyses.DEFAULT_KERNEL}
