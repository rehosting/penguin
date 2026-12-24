"""``mem.write_bytes`` writes user memory through the guest, never directly.

A direct host write (a QEMU debug write through the current MMU) lands in the
physical page without the guest's write-fault handling, so a write to a user
page would skip copy-on-write, the zero page, read-only mappings and dirty
tracking. Kernel addresses keep the direct path; user addresses go out as
``HYPER_OP_WRITE`` (guest ``copy_to_user``), or are queued while the portal has
pointed ``mem._deferred`` at a list. A read of guest memory sends the queue
first, so it sees the writes.

Same harness pattern as test_mem_required_reads.py: ``__init__`` is skipped and
the attributes the writers touch are set directly.
"""
from pathlib import Path

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")

KERNEL = 0xFFFF888000001000
USER = 0x00007FFF00001000


def _load(tmp_path, isf):
    lp = load_pyplugin(MEM, outdir=tmp_path, real_isf=isf, call_init=False)
    m = lp.plugin
    m.endian_format = "<"
    m.endian_str = "little"
    m.try_panda = True
    m._get_cpu = lambda: None
    m._rsize = 4072
    m.ptr_size = 8
    m.ptr_typ = "uint64_t"
    m.addr_mask = 0xFFFFFFFFFFFFFFFF
    m.kernel_floor = 1 << 63
    m.direct = []
    m.write_bytes_panda = lambda cpu, addr, data: m.direct.append((addr, bytes(data)))
    # mem.py's own HYPER_OP enum, loaded from the pinned driver ISF.
    return m, type(m).write_bytes.__globals__["hop"]


def _drive(gen, responses=()):
    """Run a portal generator; return (yielded commands, return value)."""
    cmds, it = [], iter(responses)
    try:
        cmds.append(gen.send(None))
        while True:
            cmds.append(gen.send(next(it, None)))
    except StopIteration as e:
        return cmds, e.value


def test_kernel_address_is_written_directly(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    cmds, n = _drive(m.write_bytes(KERNEL, b"ab"))
    assert (cmds, n) == ([], 2)
    assert m.direct == [(KERNEL, b"ab")]


def test_user_address_goes_through_the_guest(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    cmds, n = _drive(m.write_bytes(USER, b"ab"))
    assert n == 2 and m.direct == []
    assert [(c.op, c.addr, c.data) for c in cmds] == [(hop.HYPER_OP_WRITE, USER, b"ab")]


def test_large_user_write_goes_through_the_guest_in_chunks(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    data = bytes(range(256)) * 40  # 10240 bytes, three regions
    cmds, n = _drive(m.write_bytes(USER, data))
    assert n == len(data) and m.direct == []
    assert all(c.op == hop.HYPER_OP_WRITE for c in cmds)
    assert b"".join(c.data for c in cmds) == data


def test_user_write_is_queued_while_the_portal_defers(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab"))
    assert (cmds, n) == ([], 2)
    assert m._deferred == [(USER, b"ab")] and m.direct == []


def test_write_of_another_vcpu_is_not_queued(tmp_path, igloo_ko_isf):
    # Each vCPU thread runs its own handler. A write of one whose handler does
    # not defer must not end up in the queue of the other: the guest would do
    # it in the other's process.
    import threading
    m, hop = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    got = []
    other = threading.Thread(target=lambda: got.append(_drive(m.write_bytes(USER, b"ab"))))
    other.start()
    other.join()
    (cmds, n), = got
    assert n == 2 and [(c.op, c.addr, c.data) for c in cmds] == [(hop.HYPER_OP_WRITE, USER, b"ab")]
    assert m._deferred == []


def test_large_user_write_is_queued_whole_while_the_portal_defers(tmp_path, igloo_ko_isf):
    # The portal splits it, or hands it over in the guest's bounce buffer.
    m, _ = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    data = bytes(range(256)) * 40
    cmds, n = _drive(m.write_bytes(USER, data))
    assert (cmds, n) == ([], len(data))
    assert m._deferred == [(USER, data)] and m.direct == []


def test_no_memory_op_takes_a_pid(tmp_path, igloo_ko_isf):
    # The driver's memory ops act on a kernel address or the current process
    # and never read the header's pid, so mem no longer offers one.
    import inspect
    m, _ = _load(tmp_path, igloo_ko_isf)
    ops = [n for n, f in inspect.getmembers(type(m), inspect.isfunction)
           if n.split("_")[0] in ("read", "write", "memset", "memcmp")]
    assert "write_bytes" in ops and "read_str" in ops
    assert [n for n in ops if "pid" in inspect.signature(getattr(m, n)).parameters] == []


def test_a_user_write_is_always_queued_while_the_portal_defers(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab"))
    assert (cmds, n) == ([], 2) and m._deferred == [(USER, b"ab")]


def test_a_read_sends_the_queue_first(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    m._deferred = [(USER, b"ab"), (USER + 8, b"cd")]
    m.try_panda = False
    cmds, _ = _drive(m.read_bytes(USER, 2), [None, None, b"ab"])
    assert [(c.op, c.addr) for c in cmds] == [
        (hop.HYPER_OP_WRITE, USER),
        (hop.HYPER_OP_WRITE, USER + 8),
        (hop.HYPER_OP_READ, USER),
    ]
    assert m._deferred == []


def test_a_read_sends_a_large_queued_write_a_region_at_a_time(tmp_path, igloo_ko_isf):
    m, hop = _load(tmp_path, igloo_ko_isf)
    data = bytes(range(256)) * 40  # 10240 bytes, three regions
    m._deferred = [(USER, data)]
    m.try_panda = False
    cmds, _ = _drive(m.read_bytes(USER, 2), [None, None, None, b"ab"])
    writes = [c for c in cmds if c.op == hop.HYPER_OP_WRITE]
    assert [c.addr for c in writes] == [USER, USER + 4072, USER + 8144]
    assert all(c.size <= 4072 for c in writes) and b"".join(c.data for c in writes) == data
    assert cmds[-1].op == hop.HYPER_OP_READ


def test_owned_user_buffer_is_written_directly_in_one_go(tmp_path, igloo_ko_isf):
    # hyp_file_op memsets its buffer before each call: owned=True.
    m, _ = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    data = bytes(range(256)) * 400  # 102400 bytes, many regions
    cmds, n = _drive(m.write_bytes(USER, data, owned=True))
    assert (cmds, n, m._deferred) == ([], len(data), [])
    assert m.direct == [(USER, data)]


def test_owned_small_user_buffer_is_written_directly(tmp_path, igloo_ko_isf):
    m, _ = _load(tmp_path, igloo_ko_isf)
    m._deferred = []
    cmds, n = _drive(m.write_bytes(USER, b"ab", owned=True))
    assert (cmds, n, m._deferred) == ([], 2, [])
    assert m.direct == [(USER, b"ab")]


def test_owned_buffer_the_host_cannot_reach_goes_through_the_guest(tmp_path, igloo_ko_isf):
    # One page not mapped (or, on armel, no user page reachable): the whole
    # direct write fails once and the buffer goes through the guest.
    m, hop = _load(tmp_path, igloo_ko_isf)
    rs = m._rsize
    data = bytes(range(256)) * 40  # three regions
    bad = USER + rs
    tries = []

    def panda_write(cpu, addr, d):
        tries.append((addr, len(d)))
        if addr <= bad < addr + len(d):
            raise ValueError("unmapped")
        m.direct.append((addr, bytes(d)))
    m.write_bytes_panda = panda_write
    cmds, n = _drive(m.write_bytes(USER, data, owned=True))
    assert n == len(data) and m.direct == []
    assert tries == [(USER, len(data))]
    assert all(c.op == hop.HYPER_OP_WRITE for c in cmds)
    assert b"".join(c.data for c in cmds) == data


def test_owned_write_without_host_access_goes_through_the_guest(tmp_path, igloo_ko_isf):
    # riscv64: try_panda is off, so owned changes nothing.
    m, hop = _load(tmp_path, igloo_ko_isf)
    m.try_panda = False
    data = bytes(range(256)) * 40
    cmds, n = _drive(m.write_bytes(USER, data, owned=True))
    assert n == len(data) and m.direct == []
    assert b"".join(c.data for c in cmds) == data
