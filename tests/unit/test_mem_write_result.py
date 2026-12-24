"""``mem.write_bytes`` reports what was written, not ``len(data)``.

Two halves: the portal wrapper hands a HYPER_OP_WRITE's WRITE_OK/WRITE_FAIL
response back to the generator as True/False (other commands keep receiving
None), and write_bytes turns a refused write into a short count. With
``verify=True`` it also reads the range back.

mem.py and portal.py import the real HYPER_OP enum, so these need the pinned
driver ISF (the ``igloo_ko_isf`` fixture).
"""
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")


def _mem(tmp_path, isf, rsize=16):
    lp = load_pyplugin(MEM, outdir=tmp_path, real_isf=isf, call_init=False)
    m = lp.plugin
    m.endian_format = "<"
    m.try_panda = False          # exercise the portal path
    m._get_cpu = lambda: None
    m._rsize = rsize
    m.addr_mask = 0xFFFFFFFFFFFFFFFF
    return m


def _drive(gen, responses):
    """Run a portal generator, feeding `responses` to successive yields.
    Returns (result, yielded commands)."""
    it = iter(responses)
    cmds = []
    try:
        cmds.append(gen.send(None))
        while True:
            cmds.append(gen.send(next(it, None)))
    except StopIteration as e:
        return e.value, cmds


def test_acknowledged_write_returns_full_length(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    assert _drive(m.write_bytes(0x1000, b"abcd"), [True])[0] == 4


def test_no_result_keeps_old_behaviour(tmp_path, igloo_ko_isf):
    # A backend that does not report write results (None) is trusted as before.
    m = _mem(tmp_path, igloo_ko_isf)
    assert _drive(m.write_bytes(0x1000, b"abcd"), [None])[0] == 4


def test_refused_write_returns_zero(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    assert _drive(m.write_bytes(0x1000, b"abcd"), [False])[0] == 0


def test_multi_chunk_write_stops_at_first_refused_chunk(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf, rsize=16)
    data = bytes(range(40))      # three chunks: 16 + 16 + 8
    result, cmds = _drive(m.write_bytes(0x1000, data), [True, False, True])
    assert result == 16
    assert len(cmds) == 2        # the third chunk was not attempted


def test_verify_reports_bytes_that_did_not_stick(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    # Write acknowledged, but the read-back shows the old bytes from offset 2.
    result, _ = _drive(m.write_bytes(0x1000, b"abcd", verify=True),
                       [True, b"abXX"])
    assert result == 2


def test_verify_passes_when_read_back_matches(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    result, _ = _drive(m.write_bytes(0x1000, b"abcd", verify=True),
                       [True, b"abcd"])
    assert result == 4


# --- portal wrapper: WRITE_OK / WRITE_FAIL reach the generator ---------------

def _portal(tmp_path, isf):
    lp = load_pyplugin(PORTAL, outdir=tmp_path, real_isf=isf, call_init=False)
    p = lp.plugin
    regs = {"memregion": 0x5000, "op": 0}
    p.panda = SimpleNamespace(arch=SimpleNamespace(
        call_conventions={"syscall": [None, None, None, "memregion", "op"]},
        get_reg=lambda cpu, reg: regs[reg]))
    p._get_cpu = lambda: None
    p._pending_interrupts = False
    p.mask = 0xFFFFFFFF          # read by the failure report on WRITE_FAIL
    written = []
    p._write_portalcmd = lambda cpum, cmd: written.append(cmd)
    mod = type(p).wrap.__globals__   # portal.py module namespace
    return p, regs, mod["hop"], mod["PortalCmd"]


def test_portal_sends_write_result_into_generator(tmp_path, igloo_ko_isf):
    p, regs, hop, PortalCmd = _portal(tmp_path, igloo_ko_isf)
    seen = []

    def handler():
        seen.append((yield PortalCmd(hop.HYPER_OP_WRITE, 0x1000, 4, None, b"abcd")))
        seen.append((yield PortalCmd(hop.HYPER_OP_WRITE, 0x1000, 4, None, b"abcd")))
        return "done"

    wrapped = p.wrap(handler)
    wrapped()                                   # first command issued
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    wrapped()
    regs["op"] = hop.HYPER_RESP_WRITE_FAIL
    assert wrapped() == "done"
    assert seen == [True, False]


def test_portal_other_commands_still_get_none_for_write_ok(tmp_path, igloo_ko_isf):
    p, regs, hop, PortalCmd = _portal(tmp_path, igloo_ko_isf)
    seen = []

    def handler():
        seen.append((yield PortalCmd(hop.HYPER_OP_READ_FILE, 0, 0, None, b"x")))
        return "done"

    wrapped = p.wrap(handler)
    wrapped()
    regs["op"] = hop.HYPER_RESP_WRITE_OK
    assert wrapped() == "done"
    assert seen == [None]


def test_write_str_ends_the_string(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    count, cmds = _drive(m.write_str(0x1000, "caf\xe9"), [True])
    assert (count, bytes(cmds[0].data)) == (5, b"caf\xe9\0")
    count, cmds = _drive(m.write_str(0x1000, b"ab", null_terminate=False), [True])
    assert (count, bytes(cmds[0].data)) == (2, b"ab")


def test_copy_buf_guest_sends_all_of_a_large_buffer(tmp_path, igloo_ko_isf):
    """The guest allocates the whole size but copies only the first region."""
    m = _mem(tmp_path, igloo_ko_isf, rsize=16)
    data = bytes(range(40))
    addr, cmds = _drive(m.copy_buf_guest(data), [0x8000, True, True])
    assert addr == 0x8000
    assert cmds[0].size == 40
    assert [(c.addr, bytes(c.data)) for c in cmds] == [
        (0, data[:16]), (0x8010, data[16:32]), (0x8020, data[32:])]


def test_copy_buf_guest_without_memory(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf, rsize=16)
    addr, cmds = _drive(m.copy_buf_guest(bytes(40)), [0])
    assert addr == 0 and len(cmds) == 1


def test_read_ptr_array_splits_the_reply(tmp_path, igloo_ko_isf):
    m = _mem(tmp_path, igloo_ko_isf)
    for reply, strings in [(b"ls\0-l\0/tmp\0", ["ls", "-l", "/tmp"]),
                           (b"ls\0cut of", ["ls"]), (None, [])]:
        assert _drive(m.read_ptr_array(0x1000), [reply])[0] == strings
