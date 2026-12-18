"""``Portal._deferred_cmds``: deferred user writes become portal commands.

Writes are split into portal regions. When the handler is done (``final``) and
its last write is larger than a region, the host puts it in the guest's bounce
buffer (``struct portal_bounce``: owner word, size word, data) and sends one
command for it, which the caller makes ``HYPER_OP_WRITE_LAST``; the guest
copies it to user memory in one go. The buffer is used only when the driver
registered one, it is free (owner 0) and the payload fits; otherwise the write
is split like any other.
"""
import struct
import threading
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")

USER = 0x00007FFF00001000
BOUNCE = 0xFFFF888000100000
REGION = 0xFFFF888000200000
RSIZE = 4072


class FakeMem:
    def __init__(self):
        self.mem = {}

    def write_bytes_panda(self, cpu, addr, data):
        self.mem[addr] = bytes(data)


def _load(tmp_path, isf, bounce=BOUNCE, owner=0, size=65536 - 16):
    mem = FakeMem()
    lp = load_pyplugin(PORTAL, outdir=tmp_path, real_isf=isf, call_init=False,
                       doubles={"mem": mem})
    p = lp.plugin
    p.regions_size = RSIZE
    p.bounce_addr = bounce
    p.endian_format = "<"
    p.panda = SimpleNamespace(
        bits=64, virtual_memory_read=lambda cpu, a, n: struct.pack("<QQ", owner, size)[:n])
    return p, mem, type(p)._deferred_cmds.__globals__["hop"]


def _plan(cmds):
    return [(c.op, c.addr, c.size, c.data is None) for c in cmds]


def test_large_final_write_goes_in_the_bounce_buffer(tmp_path, igloo_ko_isf):
    p, mem, hop = _load(tmp_path, igloo_ko_isf)
    data = bytes(range(256)) * 64  # 16 KiB
    cmds = p._deferred_cmds((None, REGION), [(USER, data)], True)
    assert _plan(cmds) == [(hop.HYPER_OP_WRITE, USER, len(data), True)]
    assert mem.mem[BOUNCE + 16] == data
    assert mem.mem[BOUNCE] == struct.pack("<Q", REGION)  # claimed for this call


def test_earlier_writes_are_split_and_only_the_last_is_bounced(tmp_path, igloo_ko_isf):
    p, mem, hop = _load(tmp_path, igloo_ko_isf)
    first, last = b"a" * 5000, b"b" * 9000
    cmds = p._deferred_cmds((None, REGION), [(USER, first), (USER + 0x10000, last)], True)
    assert _plan(cmds) == [
        (hop.HYPER_OP_WRITE, USER, RSIZE, False),
        (hop.HYPER_OP_WRITE, USER + RSIZE, 5000 - RSIZE, False),
        (hop.HYPER_OP_WRITE, USER + 0x10000, 9000, True),
    ]


def test_small_final_write_stays_in_the_region(tmp_path, igloo_ko_isf):
    p, mem, hop = _load(tmp_path, igloo_ko_isf)
    cmds = p._deferred_cmds((None, REGION), [(USER, b"1\n")], True)
    assert [(c.addr, c.data) for c in cmds] == [(USER, b"1\n")] and mem.mem == {}


def _split(p, mem, data, final=True):
    cmds = p._deferred_cmds((None, REGION), [(USER, data)], final)
    assert b"".join(c.data for c in cmds) == data and mem.mem == {}
    assert [c.addr for c in cmds] == [USER + o for o in range(0, len(data), RSIZE)]


def test_no_bounce_buffer_registered_splits(tmp_path, igloo_ko_isf):
    p, mem, _ = _load(tmp_path, igloo_ko_isf, bounce=0)
    _split(p, mem, b"x" * 16384)


def test_bounce_buffer_in_use_splits(tmp_path, igloo_ko_isf):
    p, mem, _ = _load(tmp_path, igloo_ko_isf, owner=REGION + 0x1000)
    _split(p, mem, b"x" * 16384)


def test_payload_larger_than_the_bounce_buffer_splits(tmp_path, igloo_ko_isf):
    p, mem, _ = _load(tmp_path, igloo_ko_isf, size=8192)
    _split(p, mem, b"x" * 16384)


def test_writes_flushed_mid_handler_are_not_bounced(tmp_path, igloo_ko_isf):
    p, mem, _ = _load(tmp_path, igloo_ko_isf)
    _split(p, mem, b"x" * 16384, final=False)


def test_empty_write_still_becomes_a_command(tmp_path, igloo_ko_isf):
    p, _, _ = _load(tmp_path, igloo_ko_isf)
    cmds = p._deferred_cmds((None, REGION), [(USER, b"")], True)
    assert [(c.addr, c.size) for c in cmds] == [(USER, 0)]


def _header_size(p, mem, op, size, data):
    p.region_header_struct = struct.Struct("<IIQQ")
    p.mask = 0xFFFFFFFFFFFFFFFF
    p._write_memregion_state((None, REGION), op, USER, size, None, data)
    return struct.unpack_from("<IIQQ", mem.mem[REGION])[3]


def test_bounce_write_last_header_keeps_the_full_size(tmp_path, igloo_ko_isf):
    # The guest copies header.size bytes out of the bounce buffer: clamping it
    # to a region would make a 16 KiB read return 16384 with 4072 bytes copied.
    p, mem, _ = _load(tmp_path, igloo_ko_isf)
    p._op_write_last = 0x7777
    assert _header_size(p, mem, 0x7777, 16384, None) == 16384


def test_other_oversized_commands_are_still_clamped(tmp_path, igloo_ko_isf):
    p, mem, hop = _load(tmp_path, igloo_ko_isf)
    p._op_write_last = 0x7777
    assert _header_size(p, mem, hop.HYPER_OP_WRITE, 16384, None) == RSIZE
    assert _header_size(p, mem, 0x7777, 16384, b"x" * 16384) == RSIZE


def test_outside_vcpu_interrupt_waits_for_live_portal_exit(tmp_path, igloo_ko_isf):
    p, mem, _ = _load(tmp_path, igloo_ko_isf)
    p.portal_interrupt = REGION
    p._interrupt_lock = threading.Lock()
    p._install_budget_max = 1
    p._pending_interrupts = set()
    p._interrupt_handlers = {'syscalls': lambda: iter(['undo'])}
    p._get_cpu = lambda: object()  # cached single CPU is unsafe off-vCPU
    p.panda.get_cpu = lambda: None
    assert p.queue_interrupt('syscalls')
    assert not mem.mem and p._pending_interrupts == {'syscalls'}
    # Even a stale CPU on the final drain is not a live exit.
    p.panda.get_cpu = lambda: object()
    p.panda._current_ret_ptr = None
    p._portal_set_interrupt()
    assert not mem.mem
    p.panda._current_ret_ptr = object()
    p._portal_set_interrupt()  # wrap retries pending work before dispatch
    assert mem.mem[REGION] == struct.pack('<Q', 1)
    assert list(p._portal_interrupt(p.panda.get_cpu())) == ['undo']
    assert not p._pending_interrupts and mem.mem[REGION] == bytes(8)
