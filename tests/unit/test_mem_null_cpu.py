"""read_bytes_panda / write_bytes_panda without a CPU raise an error.

``panda.get_cpu()`` is NULL on any thread that is not in a guest callback, and
QEMU dereferences the CPU it is given: the access killed the whole run.
"""
from pathlib import Path

import cffi
import pytest

from penguin.testing import load_pyplugin

MEM = str(Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "mem.py")
ffi = cffi.FFI()


@pytest.fixture
def mem(tmp_path, igloo_ko_isf):
    m = load_pyplugin(MEM, outdir=tmp_path, real_isf=igloo_ko_isf, call_init=False).plugin
    m.ffi, m.addr_mask, m.calls = ffi, 0xFFFFFFFF, []
    m._read_external = m._write_external = lambda *a: m.calls.append(a) or 0
    return m


@pytest.mark.parametrize("cpu", [None, ffi.NULL])
def test_no_cpu_raises_and_never_reaches_qemu(mem, cpu):
    with pytest.raises(RuntimeError, match="without a CPU"):
        mem.read_bytes_panda(cpu, 0x80001000, 4)
    with pytest.raises(RuntimeError, match="without a CPU"):
        mem.write_bytes_panda(cpu, 0x80001000, b"data")
    assert mem.calls == []


def test_a_cpu_is_passed_on(mem):
    cpu = ffi.cast("void *", 0x1000)
    assert mem.read_bytes_panda(cpu, 0x80001000, 4) == b"\0" * 4
    mem.write_bytes_panda(cpu, 0x80001000, b"data")
    assert [c[0] for c in mem.calls] == [cpu, cpu]
