"""A failed portal request says which request failed, and who asked.

The guest answers a failed request with HYPER_RESP_READ_FAIL or WRITE_FAIL and
nothing else. The warning used to print only that response code, so a run log
full of ``guest returned READ_FAIL (op 0xf0000002)`` could not say whether a
memory read, an fd lookup or a file read had failed, or for which caller. The
portal wrapper now keeps the last request it wrote per region and names it,
with its key arguments and the generator chain that issued it.

Failures that callers expect and handle (a task that exited before an OSI
lookup, a file read at EOF on older drivers, a netdev that already exists) are
logged at debug; everything else stays a warning.

These drive Portal.wrap against a fake shared-memory region, so no PANDA/guest
is involved. Portal.__init__ is skipped (it talks to PANDA and the hypercall
plugin); the attributes the wrapper touches are set directly.
"""
import struct
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL = str(REPO_ROOT / "pyplugins" / "hyper" / "portal.py")
FS = str(REPO_ROOT / "pyplugins" / "apis" / "fs.py")

REGION = 0x5000
HDR = struct.Struct("<IIQQ")


class _Log:
    def __init__(self):
        self.records = []

    def _rec(level):
        def f(self, msg, *args, **kw):
            self.records.append((level, msg % args if args else msg))
        return f

    debug = _rec("debug")
    info = _rec("info")
    warning = _rec("warning")
    error = _rec("error")

    def at(self, level):
        return [m for lv, m in self.records if lv == level]


class _Mem:
    """The shared region: a header (op, pid, addr, size) and data."""

    # mem.py's write queue, which portal swaps per call when the driver has
    # HYPER_OP_WRITE_LAST; None means writes go out immediately.
    _deferred = None

    def __init__(self):
        self.buf = bytearray(4096)

    def read_bytes_panda(self, cpu, addr, size):
        off = addr - REGION
        return bytes(self.buf[off:off + size])

    def write_bytes_panda(self, cpu, addr, data):
        off = addr - REGION
        self.buf[off:off + len(data)] = data

    def respond(self, op, data=b""):
        HDR.pack_into(self.buf, 0, op, 0, 0, len(data))
        self.buf[HDR.size:HDR.size + len(data)] = data


class _Arch:
    def __init__(self):
        self.regs = {"r3": REGION, "r4": 0}
        self.call_conventions = {"syscall": ["r0", "r1", "r2", "r3", "r4"]}

    def get_reg(self, cpu, reg):
        return self.regs[reg]


@pytest.fixture
def env(tmp_path, igloo_ko_isf):
    mem = _Mem()
    lp = load_pyplugin(PORTAL, outdir=tmp_path, real_isf=igloo_ko_isf,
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
    hop = type(p)._report_failure.__globals__["hop"]
    PortalCmd = type(p)._report_failure.__globals__["PortalCmd"]
    return p, mem, arch, hop, PortalCmd


def _run(env, gen_fn, response_op, data=b""):
    """Call the wrapped hypercall twice: once to issue the request, once with
    the guest's response. Returns the generator's return value."""
    p, mem, arch, hop, PortalCmd = env
    wrapped = p.wrap(gen_fn)
    arch.regs["r4"] = hop.HYPER_OP_NONE
    assert wrapped() is None            # request written to the region
    mem.respond(response_op, data)
    arch.regs["r4"] = response_op
    return wrapped()


def test_failed_memory_read_names_request_and_caller(env):
    p, mem, arch, hop, PortalCmd = env

    def read_thing():
        data = yield PortalCmd(hop.HYPER_OP_READ, 0x7fff1234, 16)
        return data

    def on_event():
        return (yield from read_thing())

    assert _run(env, on_event, hop.HYPER_RESP_READ_FAIL) is None
    warns = p.logger.at("warning")
    assert len(warns) == 1, p.logger.records
    w = warns[0]
    assert "READ failed in the guest (READ_FAIL)" in w
    assert "addr=0x7fff1234" in w and "size=16" in w
    assert "pid=" not in w, "the current-process default is not worth printing"
    assert "on_event" in w and "read_thing" in w
    assert w.index("on_event") < w.index("read_thing"), "outermost first"


def test_expected_osi_failure_is_debug_with_pid(env):
    """An OSI lookup for a task that has exited is routine: debug, not warning."""
    p, mem, arch, hop, PortalCmd = env

    def get_args():
        return (yield PortalCmd(hop.HYPER_OP_READ_PROCARGS, pid=588))

    assert _run(env, get_args, hop.HYPER_RESP_READ_FAIL) is None
    assert p.logger.at("warning") == []
    (d,) = [m for m in p.logger.at("debug") if "failed in the guest" in m]
    assert "READ_PROCARGS" in d and "pid=588" in d and "get_args" in d


def test_read_file_failure_names_the_path(env):
    p, mem, arch, hop, PortalCmd = env

    def rf():
        return (yield PortalCmd(hop.HYPER_OP_READ_FILE, 16, 4071, None,
                                b"/tmp/portal_test\0"))

    _run(env, rf, hop.HYPER_RESP_READ_FAIL)
    assert p.logger.at("warning") == []
    (d,) = [m for m in p.logger.at("debug") if "failed in the guest" in m]
    assert "READ_FILE" in d and "name='/tmp/portal_test'" in d and "addr=0x10" in d


def test_write_fail_names_the_write(env):
    p, mem, arch, hop, PortalCmd = env

    def wr():
        yield PortalCmd(hop.HYPER_OP_WRITE, 0x1000, 4, None, b"abcd")

    _run(env, wr, hop.HYPER_RESP_WRITE_FAIL)
    (w,) = p.logger.at("warning")
    assert "WRITE failed in the guest (WRITE_FAIL)" in w and "addr=0x1000" in w


def test_success_path_does_not_report(env, monkeypatch):
    """READ_OK goes straight to the caller; the failure path is not entered."""
    p, mem, arch, hop, PortalCmd = env

    def boom(*a, **k):
        raise AssertionError("_report_failure called on success")
    monkeypatch.setattr(p, "_report_failure", boom)

    def rd():
        return (yield PortalCmd(hop.HYPER_OP_READ, 0x1000, 4))

    assert _run(env, rd, hop.HYPER_RESP_READ_OK, b"wxyz") == b"wxyz"
    assert p.logger.at("warning") == []


def test_read_ok_with_no_data_is_empty_bytes(env):
    """A driver that reports READ_FILE at EOF as READ_OK, size 0, must reach
    the caller as b"" (end of file), not None (failure)."""
    p, mem, arch, hop, PortalCmd = env

    def rf():
        return (yield PortalCmd(hop.HYPER_OP_READ_FILE, 16, 4071, None, b"/f\0"))

    assert _run(env, rf, hop.HYPER_RESP_READ_OK, b"") == b""
    assert p.logger.at("warning") == []


def test_failure_without_a_known_request_still_warns(env):
    p, mem, arch, hop, PortalCmd = env
    p._report_failure(hop.HYPER_RESP_READ_FAIL, None, None)
    (w,) = p.logger.at("warning")
    assert "unknown request" in w and "caller unknown" in w


def test_every_expected_op_exists_in_the_pinned_driver(env):
    """A typo in the list would silently turn an expected failure back into a
    warning; every name must resolve against the pinned driver's enum."""
    p, mem, arch, hop, PortalCmd = env
    g = type(p)._report_failure.__globals__
    for name in g["_EXPECTED_FAILURE_OPS"] + g["_NAMED_DATA_OPS"]:
        assert getattr(hop, f"HYPER_OP_{name}", None) is not None, name
    assert getattr(hop, "HYPER_OP_READ") not in g["_op_values"](g["_EXPECTED_FAILURE_OPS"])


# --------------------------------------------------------------------------
# fs.read_file: EOF as READ_FAIL (before v0.0.115) and as READ_OK + b"" (since)
# --------------------------------------------------------------------------

def _fs(tmp_path, isf):
    class _Portal:
        regions_size = 64
    lp = load_pyplugin(FS, outdir=tmp_path, real_isf=isf, doubles={"portal": _Portal()})
    lp.plugin.logger = _Log()
    return lp.plugin


def _drive(gen, responses):
    it = iter(responses)
    try:
        gen.send(None)
        while True:
            gen.send(next(it, None))
    except StopIteration as e:
        return e.value


@pytest.mark.parametrize("eof", [None, b""], ids=["eof-as-fail", "eof-as-ok"])
def test_read_file_whole_file_ends_at_either_eof(tmp_path, igloo_ko_isf, eof):
    fs = _fs(tmp_path, igloo_ko_isf)
    assert _drive(fs.read_file("/etc/x"), [b"a" * 63, b"bc", eof]) == b"a" * 63 + b"bc"


@pytest.mark.parametrize("eof", [None, b""], ids=["eof-as-fail", "eof-as-ok"])
def test_read_file_sized_chunked_ends_at_either_eof(tmp_path, igloo_ko_isf, eof):
    fs = _fs(tmp_path, igloo_ko_isf)
    assert _drive(fs.read_file("/etc/x", size=200), [b"a" * 63, eof]) == b"a" * 63
    assert fs.logger.at("warning") == []


def test_read_file_empty_file_ok_eof_is_silent(tmp_path, igloo_ko_isf):
    """With READ_OK + b"" the first chunk being empty is just an empty file."""
    fs = _fs(tmp_path, igloo_ko_isf)
    assert _drive(fs.read_file("/etc/empty", size=200), [b""]) == b""
    assert fs.logger.at("warning") == []


def test_read_file_first_chunk_failure_still_warns(tmp_path, igloo_ko_isf):
    """A None on the first chunk may be a failure (or EOF on an old driver)."""
    fs = _fs(tmp_path, igloo_ko_isf)
    assert _drive(fs.read_file("/etc/empty", size=200), [None]) == b""
    assert len(fs.logger.at("warning")) == 1
