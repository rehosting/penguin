"""find_kernel_versions(): where the firmware's kernel version is looked for."""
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


def module(root, rel, vermagic=None):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    info = b"license=GPL\0"
    if vermagic:
        info += b"vermagic=" + vermagic + b" SMP mod_unload ARMv7 \0"
    path.write_bytes(b"\x7fELF" + info)


def test_top_level_directory(tmp_path):
    (tmp_path / "lib/modules/4.4.60").mkdir(parents=True)
    (tmp_path / "opt/pkg/lib/modules/5.15.1").mkdir(parents=True)
    module(tmp_path, "lib/modules/extra.ko", b"5.10.0")
    result = find_kernel_versions(str(tmp_path))
    # /lib/modules decides alone when it names a version, as before.
    assert result == {"potential_kernels": ["4.4.60"], "source": "lib/modules",
                      "selected_kernel": "4.10"}


def test_nested_directory(tmp_path):
    (tmp_path / "lib/modules").mkdir(parents=True)
    (tmp_path / "opt/pkg/lib/modules/5.15.1-vendor").mkdir(parents=True)
    (tmp_path / "opt/pkg/lib/modules/not-a-version").mkdir()
    result = find_kernel_versions(str(tmp_path))
    assert result == {"potential_kernels": ["5.15.1-vendor"],
                      "source": "nested lib/modules", "selected_kernel": "6.13"}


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
    assert result == {"potential_kernels": [version], "source": "vermagic",
                      "selected_kernel": "6.13"}


def test_nothing_found_uses_the_default(tmp_path, warnings):
    module(tmp_path, "usr/drivers/a.ko")
    result = find_kernel_versions(str(tmp_path))
    assert result == {"potential_kernels": [], "source": "none",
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
