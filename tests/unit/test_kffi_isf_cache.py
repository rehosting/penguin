"""
Unit tests for KFFI's decompressed copy of the kernel ISF (_decompressed_isf),
kept in the project's qcows/cache so dwarffi skips the xz decompression.
"""

import logging
import lzma
import os

import pytest

from penguin.testing import load_module

KFFI_PY = os.path.join(os.path.dirname(__file__), "../../pyplugins/apis/kffi.py")


@pytest.fixture
def make_kffi(igloo_ko_isf):
    """KFFIs with just what _decompressed_isf uses (no ISF load)."""
    # importing kffi builds hyper.consts from real igloo.ko enums
    kffi_mod, _ = load_module(KFFI_PY, real_isf=igloo_ko_isf)

    def make(proj_dir):
        k = object.__new__(kffi_mod.KFFI)
        k.get_arg = {"proj_dir": proj_dir}.get
        k.logger = logging.getLogger("test.kffi")
        return k
    return make


@pytest.fixture
def isf(tmp_path):
    path = tmp_path / "kernels" / "cosi.armel.json.xz"
    path.parent.mkdir()
    with lzma.open(path, "wb") as f:
        f.write(b'{"metadata": {}, "base_types": {}}')
    return path


def test_caches_a_decompressed_copy(tmp_path, isf, make_kffi):
    proj = tmp_path / "proj"
    cached = make_kffi(str(proj))._decompressed_isf(str(isf))
    assert os.path.dirname(cached) == str(proj / "qcows" / "cache")
    assert os.path.basename(cached).startswith("cosi.armel.")
    assert cached.endswith(".json")    # dwarffi reads it as plain JSON
    assert open(cached, "rb").read() == b'{"metadata": {}, "base_types": {}}'
    assert os.listdir(proj / "qcows" / "cache") == [os.path.basename(cached)]


def test_reuses_the_copy(tmp_path, isf, make_kffi):
    k = make_kffi(str(tmp_path / "proj"))
    first = k._decompressed_isf(str(isf))
    os.utime(first, (0, 0))
    assert k._decompressed_isf(str(isf)) == first
    assert os.stat(first).st_mtime == 0   # not rewritten


def test_a_changed_isf_gets_its_own_copy(tmp_path, isf, make_kffi):
    k = make_kffi(str(tmp_path / "proj"))
    first = k._decompressed_isf(str(isf))
    with lzma.open(isf, "wb") as f:
        f.write(b'{"metadata": {"changed": 1}, "base_types": {}}')
    second = k._decompressed_isf(str(isf))
    assert second != first
    assert b"changed" in open(second, "rb").read()


def test_no_project_or_unwritable_cache_uses_the_xz(tmp_path, isf, make_kffi):
    assert make_kffi(None)._decompressed_isf(str(isf)) == str(isf)
    proj = tmp_path / "proj"
    (proj / "qcows").mkdir(parents=True)
    (proj / "qcows" / "cache").write_text("a file where the cache dir goes")
    assert make_kffi(str(proj))._decompressed_isf(str(isf)) == str(isf)
