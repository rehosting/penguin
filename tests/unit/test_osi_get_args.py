"""osi.get_args: argv comes back as the guest's own list, or says it could not.

The driver has two ways to hand over argv:

* ``HYPER_OP_READ_PROCARGS`` (every driver): one chunk at most, with every NUL
  separator rewritten to a space. The host has to guess the boundaries back.
* ``HYPER_OP_READ_PROCARGV`` (newer drivers): the block verbatim, NULs kept,
  read in chunks from the byte offset in ``header.addr``. A reply shorter than
  a chunk ends the block.

``get_args`` uses the new op when the ISF's ``HYPER_OP`` enum has it, otherwise
the old one. ``str.split()`` plus an ``isprintable()`` filter used to turn the
old op's bytes into a list, which was wrong in five ways (a space, tab, newline
or latin-1 U+00A0 inside an argument became a boundary; an empty argument
vanished) and also dropped any argument with a control byte, renumbering every
argument after it. These tests pin each of those, against both ops, plus how
truncation is reported.

The pinned driver's real ISF has both ops. An older driver is simulated by
removing ``HYPER_OP_READ_PROCARGV`` from the enum the plugin sees; the driver
side of each op is mirrored by ``_old_driver`` / ``_new_driver`` below.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import RealKffi, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
OSI = str(REPO_ROOT / "pyplugins" / "apis" / "osi.py")

# CHUNK_SIZE on a 4 KiB page: PAGE_SIZE minus the 24-byte region header.
CHUNK = 4096 - 24


class _OldKffi(RealKffi):
    """The pinned ISF without HYPER_OP_READ_PROCARGV, as an older driver has."""

    def get_enum_dict(self, name):
        d = dict(super().get_enum_dict(name))
        if name == "HYPER_OP":
            d.pop("HYPER_OP_READ_PROCARGV", None)
        return d


class _NewKffi(RealKffi):
    """The pinned driver's ISF as-is: it has HYPER_OP_READ_PROCARGV."""

    def get_enum_dict(self, name):
        d = super().get_enum_dict(name)
        if name == "HYPER_OP":
            assert "HYPER_OP_READ_PROCARGV" in d, \
                "the pinned driver lacks READ_PROCARGV"
        return d


def _load(tmp_path, isf, new_driver, chunk=CHUNK):
    kffi = (_NewKffi if new_driver else _OldKffi)([isf])
    return load_pyplugin(OSI, outdir=tmp_path, real_isf=isf,
                         doubles={"kffi": kffi,
                                  "portal": SimpleNamespace(regions_size=chunk)})


def _block(argv):
    """argv as the kernel lays it out between arg_start and arg_end."""
    return b"".join(a + b"\0" for a in argv)


def _old_driver(block, chunk=CHUNK):
    """Mirror handle_op_read_procargs: cap at chunk - 1, NUL -> space below
    the last byte copied."""
    buf = bytearray(block[:chunk - 1])
    for i in range(len(buf) - 1):
        if buf[i] == 0:
            buf[i] = 0x20
    return bytes(buf)


def _new_driver(block, offset, chunk=CHUNK):
    """Mirror handle_op_read_procargv: verbatim bytes from offset, at most a
    chunk; an offset past the end fails (None, as portal.py delivers it)."""
    if offset > len(block):
        return None
    return block[offset:offset + chunk]


def _run(lp, method, block, *, chunk=CHUNK, fail_at=None):
    """Pump get_args/get_proc_name, answering each PortalCmd like the driver.

    Returns ``(result, [(op, addr), ...])``. ``fail_at`` makes the request at
    that offset fail, as a process exiting mid-read would.
    """
    hop = lp.plugin.__class__.get_args.__globals__["hop"]
    gen = getattr(lp.plugin, method)(pid=1)
    requests = []
    try:
        cmd = gen.send(None)
        while True:
            requests.append((cmd.op, cmd.addr))
            assert len(requests) < 100, "runaway"
            if block is None or (fail_at is not None and cmd.addr == fail_at):
                reply = None
            elif cmd.op == hop.HYPER_OP_READ_PROCARGS:
                reply = _old_driver(block, chunk)
            else:
                assert cmd.op == hop.HYPER_OP_READ_PROCARGV
                reply = _new_driver(block, cmd.addr, chunk)
            cmd = gen.send(reply)
    except StopIteration as e:
        return e.value, requests


def _latin1(argv):
    return [a.decode("latin-1") for a in argv]


# Each of the ways the old reconstruction lost argv, plus a control-character
# case and the plain case that always worked.
CASES = [
    ("plain", [b"httpd", b"-p", b"80"]),
    ("space inside an argument", [b"sh", b"-c", b"echo hi > /tmp/x"]),
    ("empty argument", [b"prog", b"", b"-x"]),
    ("tab inside an argument", [b"prog", b"a\tb"]),
    ("newline inside an argument", [b"prog", b"--msg=one\ntwo"]),
    ("0xA0 byte (latin-1 U+00A0) inside an argument",
     [b"prog", b"\xc2\xa0x", b"tail"]),
    ("control byte inside an argument, not the last one",
     [b"prog", b"a\x01b", b"c"]),
    ("trailing empty argument", [b"prog", b"x", b""]),
]
IDS = [c[0] for c in CASES]


@pytest.mark.parametrize("label,argv", CASES, ids=IDS)
def test_new_driver_returns_argv_exactly(tmp_path, igloo_ko_isf, label, argv):
    """With READ_PROCARGV every case is exact, in one round trip."""
    lp = _load(tmp_path, igloo_ko_isf, new_driver=True)
    got, requests = _run(lp, "get_args", _block(argv))
    assert got == _latin1(argv), label
    assert got.truncated is False
    hop = lp.plugin.__class__.get_args.__globals__["hop"]
    assert requests == [(hop.HYPER_OP_READ_PROCARGV, 0)]


# What the old op can give back. Only an argument containing a space is lost,
# because only a space is indistinguishable from a separator after the
# driver's rewrite; everything the host used to add on top is gone.
OLD_EXPECTED = {
    "space inside an argument": ["sh", "-c", "echo", "hi", ">", "/tmp/x"],
}


@pytest.mark.parametrize("label,argv", CASES, ids=IDS)
def test_old_driver_loses_only_what_the_wire_lost(
        tmp_path, igloo_ko_isf, label, argv):
    lp = _load(tmp_path, igloo_ko_isf, new_driver=False)
    got, requests = _run(lp, "get_args", _block(argv))
    assert got == OLD_EXPECTED.get(label, _latin1(argv)), label
    assert got.truncated is False
    assert len(requests) == 1


def test_control_byte_does_not_renumber(tmp_path, igloo_ko_isf):
    """The isprintable() filter used to drop args[1] here, so args[2] read as
    args[1]. A caller indexing the list must get the guest's index."""
    argv = [b"prog", b"\x1b[0m", b"-f", b"conf"]
    for new in (True, False):
        got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=new),
                      "get_args", _block(argv))
        assert got[2] == "-f" and got[3] == "conf" and len(got) == 4


def test_arguments_round_trip_to_the_guest_bytes(tmp_path, igloo_ko_isf):
    """latin-1 per argument: every byte value survives, and encoding back gives
    the guest's bytes, UTF-8 included."""
    argv = [b"prog", bytes(range(1, 256)), "café ☃".encode()]
    got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=True),
                  "get_args", _block(argv))
    assert [a.encode("latin-1") for a in got] == argv


def test_single_argument_with_spaces(tmp_path, igloo_ko_isf):
    """The headline symptom: argv[0] with a space in it.

    A single argument has no separator at all, so the two wire formats are
    byte-identical; only knowing which op produced them settles it. This is
    why the new format is a new op rather than a change to the old one.
    """
    argv = [b"/opt/My App/httpd"]
    new = _load(tmp_path, igloo_ko_isf, new_driver=True)
    assert _run(new, "get_proc_name", _block(argv))[0] == "/opt/My App/httpd"
    old = _load(tmp_path, igloo_ko_isf, new_driver=False)
    assert _run(old, "get_proc_name", _block(argv))[0] == "/opt/My"


def test_long_argv_is_read_in_chunks(tmp_path, igloo_ko_isf):
    """A block over one chunk is read in full: offsets advance by what came
    back, and the short reply ends it."""
    argv = [b"prog"] + [b"arg%04d" % i for i in range(1000)] + [b"x" * 3000]
    block = _block(argv)
    assert 2 * CHUNK < len(block) < 3 * CHUNK
    got, requests = _run(_load(tmp_path, igloo_ko_isf, new_driver=True),
                         "get_args", block)
    assert got == _latin1(argv)
    assert got.truncated is False
    assert [a for _, a in requests] == [0, CHUNK, 2 * CHUNK]


def test_block_of_exactly_whole_chunks(tmp_path, igloo_ko_isf):
    """A block that ends on a chunk boundary needs one more request, which
    gets an empty reply; that is the end, not a failure."""
    arg = b"y" * (2 * CHUNK - len(b"prog\0") - 1)
    block = _block([b"prog", arg])
    assert len(block) == 2 * CHUNK
    got, requests = _run(_load(tmp_path, igloo_ko_isf, new_driver=True),
                         "get_args", block)
    assert got == ["prog", arg.decode()]
    assert got.truncated is False
    assert [a for _, a in requests] == [0, CHUNK, 2 * CHUNK]


def test_new_driver_cap_is_reported_as_truncated(tmp_path, igloo_ko_isf):
    """Past ARGV_MAX_BYTES get_args stops and says so. The arguments it did
    read are exact and at their own indices; only the last may be short."""
    lp = _load(tmp_path, igloo_ko_isf, new_driver=True)
    cap = lp.plugin.__class__.get_args.__globals__["ARGV_MAX_BYTES"]
    argv = [b"prog"] + [b"%06d" % i for i in range(cap // 7 + 2000)]
    got, requests = _run(lp, "get_args", _block(argv))
    assert got.truncated is True
    assert sum(len(a) + 1 for a in got) - 1 <= cap + CHUNK
    assert got[:-1] == _latin1(argv[:len(got) - 1])
    assert argv[len(got) - 1].decode().startswith(got[-1])


def test_new_driver_failure_part_way_is_reported_as_truncated(tmp_path,
                                                              igloo_ko_isf):
    argv = [b"prog"] + [b"arg%04d" % i for i in range(1000)]
    got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=True),
                  "get_args", _block(argv), fail_at=CHUNK)
    assert got.truncated is True
    assert got[:-1] == _latin1(argv[:len(got) - 1])
    assert len(got) < len(argv)


def test_old_driver_cap_is_reported_as_truncated(tmp_path, igloo_ko_isf):
    """The old op stops at chunk - 1 bytes. That used to look exactly like a
    complete argv whose last argument happened to be short."""
    argv = [b"prog"] + [b"arg%04d" % i for i in range(1000)]
    got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=False),
                  "get_args", _block(argv))
    assert got.truncated is True
    assert got[:-1] == _latin1(argv[:len(got) - 1])
    assert argv[len(got) - 1].decode().startswith(got[-1])


def test_old_driver_short_argv_is_not_truncated(tmp_path, igloo_ko_isf):
    """One byte under the cap is complete."""
    argv = [b"prog", b"z" * (CHUNK - 2 - len(b"prog\0") - 1)]
    assert len(_block(argv)) == CHUNK - 2
    got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=False),
                  "get_args", _block(argv))
    assert got == _latin1(argv) and got.truncated is False


def test_chunk_size_comes_from_the_portal(tmp_path, igloo_ko_isf):
    """On a 16 KiB-page guest one reply carries ~16 KiB; get_args must not stop
    early or ask again just because 4 KiB is the usual size."""
    big = 16384 - 24
    argv = [b"prog", b"q" * 9000]
    got, requests = _run(_load(tmp_path, igloo_ko_isf, new_driver=True,
                               chunk=big),
                         "get_args", _block(argv), chunk=big)
    assert got == _latin1(argv) and len(requests) == 1


@pytest.mark.parametrize("new", [True, False])
def test_failed_read(tmp_path, igloo_ko_isf, new):
    lp = _load(tmp_path, igloo_ko_isf, new_driver=new)
    got, _ = _run(lp, "get_args", None)
    assert got == [] and got.truncated is False
    assert _run(lp, "get_proc_name", None)[0] == "[???]"


def test_empty_argv0_is_not_a_name(tmp_path, igloo_ko_isf):
    """execve(path, {"", "-x"}) is legal. get_args reports the empty string;
    get_proc_name falls back rather than naming the process ''."""
    lp = _load(tmp_path, igloo_ko_isf, new_driver=True)
    assert _run(lp, "get_args", _block([b"", b"-x"]))[0] == ["", "-x"]
    assert _run(lp, "get_proc_name", _block([b"", b"-x"]))[0] == "[???]"


def test_result_is_still_a_list(tmp_path, igloo_ko_isf):
    """Callers compare against plain lists (kmods, the guest tests) and log
    the result; Argv must behave as one."""
    argv = [b"/igloo/utils/busybox", b"insmod", b"/igloo/boot/igloo.ko"]
    got, _ = _run(_load(tmp_path, igloo_ko_isf, new_driver=True),
                  "get_args", _block(argv))
    assert isinstance(got, list)
    assert got == ["/igloo/utils/busybox", "insmod", "/igloo/boot/igloo.ko"]
    assert repr(got) == repr(list(got))
