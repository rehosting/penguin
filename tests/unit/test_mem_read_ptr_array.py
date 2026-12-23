"""mem.read_ptr_array splits the driver's reply into strings."""
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin, resolve_igloo_ko_isf

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = REPO_ROOT / "pyplugins" / "apis" / "mem.py"


@pytest.mark.parametrize("reply, strings", [
    (b"sh\0-c\0\0run\0", ["sh", "-c", "", "run"]),
    (b"\0", [""]),
    (b"a\xff\0", ["a\xff"]),
    (None, []),
])
def test_empty_strings_are_kept(tmp_path, reply, strings):
    isf = resolve_igloo_ko_isf()
    if not isf:
        pytest.skip("no igloo.ko ISF available")
    mem = load_pyplugin(str(MEM), outdir=tmp_path, real_isf=isf, call_init=False).plugin
    assert drive(mem.read_ptr_array(0x1000), responses=[reply]) == strings
