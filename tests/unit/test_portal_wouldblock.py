"""HYPER_RESP_WOULDBLOCK: an op the guest refused because the call came from a
probe handler, where it may sleep.

The host asks for the distinct response by ORing HYPER_OPF_WOULDBLOCK_OK into
the op word of each request, and only when the driver's ISF has both values
(an older driver rejects the flagged op word). The caller gets None, as for
READ_FAIL, a refused write gets False, and the portal warns once per (op,
caller), naming both, and counts every refusal.

Drives Portal.wrap against a fake region, as test_portal_failure_report does.
The pinned driver predates WOULDBLOCK, so the tests set the two values the
new driver's ISF carries.
"""
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

from test_portal_failure_report import _Log, _Mem, _Arch, HDR

REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")

RESP_WOULDBLOCK = 0xf0000007
OPF_WOULDBLOCK_OK = 0x40000000


def _env(tmp_path, isf, new_driver):
    mem = _Mem()
    lp = load_pyplugin(PORTAL, outdir=tmp_path, real_isf=isf,
                       call_init=False, doubles={"mem": mem})
    p = lp.plugin
    arch = _Arch()
    object.__setattr__(lp.panda, "arch", arch)
    p.logger = _Log()
    p._pending_interrupts = set()
    p._get_cpu = lambda: None
    p.region_header_struct = HDR
    p.region_header_size = HDR.size
    p.regions_size = 4096 - HDR.size
    p.mask = 0xFFFFFFFF
    # As __init__ leaves them: the name tables are built on first use.
    p._expected_failure_ops = None
    p._op_names = {}
    if new_driver:
        p._resp_wouldblock = RESP_WOULDBLOCK
        p._opf_wouldblock = OPF_WOULDBLOCK_OK
    g = type(p)._report_failure.__globals__
    return p, mem, arch, g["hop"], g["PortalCmd"]


@pytest.fixture
def env(tmp_path, igloo_ko_isf):
    return _env(tmp_path, igloo_ko_isf, True)


@pytest.fixture
def old_env(tmp_path, igloo_ko_isf):
    return _env(tmp_path, igloo_ko_isf, False)


def _op_word(mem):
    return HDR.unpack_from(mem.buf, 0)[0]


def _issue(env, gen_fn):
    p, mem, arch, hop, PortalCmd = env
    wrapped = p.wrap(gen_fn)
    arch.regs["r4"] = hop.HYPER_OP_NONE
    assert wrapped() is None
    return wrapped


def _answer(env, wrapped, op, data=b""):
    p, mem, arch, hop, PortalCmd = env
    mem.respond(op, data)
    arch.regs["r4"] = op
    return wrapped()


def test_request_carries_the_flag_for_a_new_driver(env):
    p, mem, arch, hop, PortalCmd = env
    _issue(env, lambda: (yield PortalCmd(hop.HYPER_OP_OSI_PROC_EXE)))
    assert _op_word(mem) == hop.HYPER_OP_OSI_PROC_EXE | OPF_WOULDBLOCK_OK


def test_no_flag_for_an_old_driver(old_env):
    p, mem, arch, hop, PortalCmd = old_env
    _issue(old_env, lambda: (yield PortalCmd(hop.HYPER_OP_OSI_PROC_EXE)))
    assert _op_word(mem) == hop.HYPER_OP_OSI_PROC_EXE


def test_end_of_call_none_is_not_flagged(env):
    p, mem, arch, hop, PortalCmd = env

    def gen():
        yield PortalCmd(hop.HYPER_OP_READ, 0x1000, 4)
        return 7

    w = _issue(env, gen)
    assert _answer(env, w, hop.HYPER_RESP_READ_OK, b"abcd") == 7
    assert _op_word(mem) == hop.HYPER_OP_NONE


def test_wouldblock_gives_none_and_names_op_and_caller(env):
    p, mem, arch, hop, PortalCmd = env
    got = []

    def get_exe():
        got.append((yield PortalCmd(hop.HYPER_OP_OSI_PROC_EXE)))

    def on_kprobe():
        yield from get_exe()

    w = _issue(env, on_kprobe)
    _answer(env, w, RESP_WOULDBLOCK)
    assert got == [None]
    assert p.wouldblock_refusals == 1
    (msg,) = p.logger.at("warning")
    assert "OSI_PROC_EXE refused by the guest" in msg
    assert "probe handler" in msg and "on_kprobe" in msg and "get_exe" in msg
    assert p.logger.at("error") == [], "not an unknown response"
    assert not [m for m in p.logger.records if "failed in the guest" in m[1]], \
        "not reported as READ_FAIL"


def test_wouldblock_warns_once_per_op_and_caller(env):
    p, mem, arch, hop, PortalCmd = env

    def on_kprobe():
        yield PortalCmd(hop.HYPER_OP_READ_FDS)

    for _ in range(3):
        _answer(env, _issue(env, on_kprobe), RESP_WOULDBLOCK)
    assert p.wouldblock_refusals == 3
    assert len(p.logger.at("warning")) == 1
    assert len([m for m in p.logger.at("debug") if "refused in probe context" in m]) == 2


def test_wouldblock_on_a_write_is_false(env):
    p, mem, arch, hop, PortalCmd = env
    got = []

    def wr():
        got.append((yield PortalCmd(hop.HYPER_OP_WRITE, 0x1000, 4, None, b"abcd")))

    _answer(env, _issue(env, wr), RESP_WOULDBLOCK)
    assert got == [False]


def test_read_fail_is_unchanged(env):
    p, mem, arch, hop, PortalCmd = env

    def rd():
        return (yield PortalCmd(hop.HYPER_OP_READ, 0x7fff0000, 8))

    assert _answer(env, _issue(env, rd), hop.HYPER_RESP_READ_FAIL) is None
    assert p.wouldblock_refusals == 0
    (msg,) = p.logger.at("warning")
    assert "READ failed in the guest (READ_FAIL)" in msg
