"""Tests for the real-ISF enum path (``RealKffi`` / ``install_real_consts`` /
``real_isf=``).

Instead of a checked-in fixture, the harness loads the *real* published driver
ISF (``igloo.ko.<arch>.json.xz`` for the flake.nix-pinned igloo_driver release)
through ``dwarffi`` — the same artifact ``apis.kffi`` reads at runtime. This
exercises ``dwarffi`` for real, exposes the whole driver type universe (not just
seven enums), and can't drift: the ISF is pinned to the release, not a copy in the
repo. The one enum with no host-reachable ISF home, ``igloo_base_hypercalls``, is
supplied by :class:`RealKffi` (a single ABI-fixed constant).
"""
import io
import tarfile
import urllib.request
from pathlib import Path

from penguin.testing import RealKffi, install_real_consts, load_pyplugin, resolve_igloo_ko_isf
from penguin.testing.harness import _ISF_KVER

REPO_ROOT = Path(__file__).resolve().parents[2]
SCOPE = str(REPO_ROOT / "pyplugins" / "core" / "scope.py")


def test_real_kffi_returns_real_enum_values(igloo_ko_isf):
    kffi = RealKffi([igloo_ko_isf])
    # stable ABI values straight from the driver's DWARF
    assert kffi.get_enum_dict("HYPER_OP")["HYPER_OP_EXEC"] == 6
    assert kffi.get_enum_dict("value_filter_type")["SYSCALLS_HC_FILTER_EXACT"] == 0
    # the one supplemented enum (no host-reachable ISF home)
    assert (kffi.get_enum_dict("igloo_base_hypercalls")["IGLOO_HYP_SETUP_SYSCALL"]
            == 0x1337)


def test_dwarffi_exposes_driver_types_not_just_enums(igloo_ko_isf):
    # "fuller": real driver structs resolve too, so type-reading plugins work
    kffi = RealKffi([igloo_ko_isf])
    assert kffi.get_type("portal_devfs_dir_req") is not None
    assert kffi.get_type("portal_procfs_create_req") is not None


def test_install_real_consts_builds_genuine_hyper_consts(igloo_ko_isf):
    # loading a boundary plugin with real_isf builds the *real* hyper.consts
    load_pyplugin(SCOPE, real_isf=igloo_ko_isf,
                  args={"conf": {"core": {"analysis_scope": "firmware"}}})
    import hyper.consts as consts
    # the genuine file-backed module (pyplugins/hyper/consts.py), not a stand-in
    assert consts.__file__ and consts.__file__.endswith("hyper/consts.py")
    assert consts.HYPER_OP.HYPER_OP_EXEC == 6
    assert consts.igloo_base_hypercalls.IGLOO_HYP_SETUP_SYSCALL == 0x1337


def test_install_real_consts_returns_real_kffi(igloo_ko_isf):
    kffi = install_real_consts(igloo_ko_isf)
    assert isinstance(kffi, RealKffi)
    assert kffi.get_enum_dict("HYPER_OP")["HYPER_OP_EXEC"] == 6


def test_a_download_reaches_the_shared_isf_cache_only_when_complete(tmp_path, monkeypatch):
    """Parallel test runs share the cache: none may find half a file there."""
    data = b"isf" * 100_000
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w:gz") as tf:
        info = tarfile.TarInfo(f"kernels/{_ISF_KVER}/igloo.ko.armel.json.xz")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    monkeypatch.delenv("PENGUIN_TEST_IGLOO_KO_ISF", raising=False)
    monkeypatch.setenv("PENGUIN_TEST_ISF_CACHE", str(tmp_path))
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(tar.getvalue()))
    cache = tmp_path / "1.2.3" / "igloo.ko.armel.json.xz"
    seen = []
    extractfile = tarfile.TarFile.extractfile

    def extract(self, member):
        src = extractfile(self, member)
        read = src.read
        src.read = lambda *a: (seen.append(cache.exists()), read(*a))[1]
        return src
    monkeypatch.setattr(tarfile.TarFile, "extractfile", extract)

    assert resolve_igloo_ko_isf(version="1.2.3") == str(cache)
    assert seen == [False], "the file was in the cache before it was written"
    assert cache.read_bytes() == data
    assert [p.name for p in cache.parent.iterdir()] == [cache.name]
