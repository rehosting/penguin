"""``mem.copy_buf_guest`` with a buffer larger than one portal region.

The driver allocates ``header.size`` bytes and copies what is in the region;
the host then writes the rest. The portal used to cap that size at one region,
so the rest was written past the end of a too small allocation. Here the
commands go through the portal's own ``_write_memregion_state`` to a small
model of the driver, which refuses a write outside the allocation.
"""
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")

HDR = struct.Struct("<IIQQ")
RSIZE = 4096 - HDR.size
REGION = 0xFFFF888000200000
BUF = 0xFFFF888000300000


class Guest:
    """The driver's side of HYPER_OP_COPY_BUF_GUEST and HYPER_OP_WRITE."""

    def __init__(self, tmp_path, isf, refuse_writes=False):
        self.region = b""
        self.buf = None
        self.freed = []
        self.refuse_writes = refuse_writes
        lp = load_pyplugin(PORTAL, outdir=tmp_path / "portal", real_isf=isf, call_init=False,
                           doubles={"mem": SimpleNamespace(write_bytes_panda=self._host_write)})
        self.portal = p = lp.plugin
        self.hop = type(p).wrap.__globals__["hop"]
        p.regions_size = RSIZE
        p.region_header_struct = HDR
        p.mask = 0xFFFFFFFFFFFFFFFF
        p._op_copy_buf_guest = self.hop.HYPER_OP_COPY_BUF_GUEST
        lp = load_pyplugin(MEM, outdir=tmp_path / "mem", real_isf=isf, call_init=False)
        self.mem = m = lp.plugin
        type(m).copy_buf_guest.__globals__["plugins"].kffi.kfree = self._kfree
        m.try_panda = False
        m._rsize = RSIZE
        m.kernel_floor = 1 << 63
        m.addr_mask = 0xFFFFFFFFFFFFFFFF

    def _host_write(self, cpu, addr, data):
        assert addr == REGION
        self.region = bytes(data)

    def _kfree(self, addr):
        self.freed.append(addr)
        return
        yield

    def _run(self, cmd):
        self.portal._write_portalcmd((None, REGION), cmd)
        op, _, addr, size = HDR.unpack_from(self.region)
        data = self.region[HDR.size:]
        assert len(data) <= RSIZE
        if op == self.hop.HYPER_OP_COPY_BUF_GUEST:
            self.buf = bytearray(size)
            n = min(size, RSIZE)
            self.buf[:n] = data[:n]
            return BUF
        assert op == self.hop.HYPER_OP_WRITE
        if self.refuse_writes:
            return False
        off = addr - BUF
        assert off + size <= len(self.buf), "write past the end of the allocation"
        self.buf[off:off + size] = data[:size]
        return True

    def copy(self, data):
        gen, reply = self.mem.copy_buf_guest(data), None
        try:
            while True:
                reply = self._run(gen.send(reply))
        except StopIteration as e:
            return e.value


@pytest.mark.parametrize("size", [
    1, RSIZE - 1, RSIZE, RSIZE + 1, 2 * RSIZE - 1, 2 * RSIZE, 2 * RSIZE + 1, 100_003])
def test_allocates_and_fills_the_whole_buffer(tmp_path, igloo_ko_isf, size):
    g = Guest(tmp_path, igloo_ko_isf)
    data = bytes(i % 251 for i in range(size))
    assert g.copy(data) == BUF
    assert bytes(g.buf) == data
    assert g.freed == []


def test_a_refused_write_frees_the_buffer_and_returns_zero(tmp_path, igloo_ko_isf):
    g = Guest(tmp_path, igloo_ko_isf, refuse_writes=True)
    assert g.copy(b"x" * (RSIZE + 1)) == 0
    assert g.freed == [BUF]
