"""send_hypercall requests whose guest memory the host cannot read.

On MIPS the host sees user memory only through the TLB, so a mapped page can be
unreadable until the guest touches it again. The plugin must then ask the guest
to retry without running the handler; it must never raise (that ends the run),
pass a cut or empty argument on, run a handler twice, or report success.
"""
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
SEND_HYPERCALL = str(REPO_ROOT / "pyplugins" / "apis" / "send_hypercall.py")
MEM = str(REPO_ROOT / "pyplugins" / "apis" / "mem.py")

PAGE = 0x1000
ARRAY, CMD, ARG, OUT = 0x419000, 0x500000, 0x510000, 0x520800
RETRY = 0xDEADBEEF


class Handler:
    def __init__(self):
        self.calls = []

    def run(self, *args):
        self.calls.append(args)
        return 7, "output"


class Memory:
    """Guest pages, some of which the host cannot reach."""

    def __init__(self):
        self.pages = {}
        self.unreachable = set()

    def poke(self, addr, data):
        for i, byte in enumerate(data):
            page = self.pages.setdefault((addr + i) // PAGE, bytearray(PAGE))
            page[(addr + i) % PAGE] = byte

    def _check(self, addr, size):
        for page in range(addr // PAGE, (addr + max(size, 1) - 1) // PAGE + 1):
            if page not in self.pages or page * PAGE in self.unreachable:
                raise ValueError(f"Memory access failed at {addr:x}")

    def read_bytes_panda(self, cpu, addr, size):
        self._check(addr, size)
        return bytes(self.pages[(addr + i) // PAGE][(addr + i) % PAGE] for i in range(size))

    def write_bytes_panda(self, cpu, addr, data):
        self._check(addr, len(data))
        self.poke(addr, data)


@pytest.fixture(params=[(32, "little"), (32, "big"), (64, "little"), (64, "big")],
                ids=lambda p: f"{p[0]}{p[1][0]}e")
def guest(request, tmp_path, igloo_ko_isf):
    bits, endianness = request.param
    memory = Memory()
    # The real read_str_panda, over the fake memory.
    mem = load_pyplugin(MEM, outdir=tmp_path, real_isf=igloo_ko_isf, call_init=False).plugin
    mem.read_bytes_panda = memory.read_bytes_panda
    mem.write_bytes_panda = memory.write_bytes_panda

    plugin = load_pyplugin(SEND_HYPERCALL, outdir=tmp_path, doubles={"mem": mem}).plugin
    retvals, errors, handler = [], [], Handler()
    plugin.panda = SimpleNamespace(
        bits=bits, endianness=endianness,
        arch=SimpleNamespace(set_retval=lambda cpu, value: retvals.append(value)))
    plugin.logger = SimpleNamespace(
        error=errors.append, warning=errors.append, exception=errors.append,
        debug=lambda *a: None)
    plugin.subscribe("cmd", handler.run)

    fmt = (">" if endianness == "big" else "<") + ("3I" if bits == 32 else "3Q")
    memory.poke(ARRAY, struct.pack(fmt, CMD, ARG, OUT))
    memory.poke(CMD, b"cmd\0")
    memory.poke(ARG, b"a" * 5000 + b"\0")    # the plugin reads at most a page
    memory.poke(OUT, bytes(PAGE))

    def call():
        retvals.clear()
        plugin.on_send_hypercall(None, ARRAY, 3)
        return retvals[-1] if retvals else None
    return SimpleNamespace(memory=memory, mem=mem, call=call, calls=handler.calls, errors=errors,
                           plugin=plugin)


def test_a_readable_request_runs_once(guest):
    assert guest.call() == 7
    assert guest.calls == [("a" * PAGE,)]
    assert guest.memory.read_bytes_panda(None, OUT, 7) == b"output\0"
    assert not guest.errors


@pytest.mark.parametrize("page", [ARRAY, CMD, ARG, OUT & -PAGE, (OUT & -PAGE) + PAGE],
                         ids=["array", "command", "argument", "output", "output-end"])
def test_an_unreachable_page_is_asked_for_again(guest, page):
    guest.memory.unreachable = {page}
    assert guest.call() == RETRY
    assert guest.call() == RETRY
    assert guest.calls == []
    guest.memory.unreachable = set()     # the guest touched it
    assert guest.call() == 7
    assert guest.calls == [("a" * PAGE,)]
    assert not guest.errors


def test_a_string_cut_by_an_unreachable_page_is_not_passed_on(guest):
    guest.memory.poke(CMD + PAGE - 2, b"cmd\0")
    bits, order = guest.plugin.panda.bits, guest.plugin.panda.endianness
    fmt = (">" if order == "big" else "<") + ("2I" if bits == 32 else "2Q")
    guest.memory.poke(ARRAY, struct.pack(fmt, CMD + PAGE - 2, OUT))
    guest.memory.unreachable = {CMD + PAGE}
    guest.plugin.on_send_hypercall(None, ARRAY, 2)
    assert not guest.errors              # not "No subscriber for 'cm'"
    guest.memory.unreachable = set()
    guest.plugin.on_send_hypercall(None, ARRAY, 2)
    assert guest.calls == [()]


def _until_answered(guest):
    for tries in range(1, 100):
        ret = guest.call()
        if ret != RETRY:
            return ret, tries
    pytest.fail("asks for ever")


@pytest.mark.parametrize("page", [ARRAY, CMD, ARG], ids=["array", "command", "argument"])
def test_memory_that_stays_unreachable_fails_the_request(guest, page):
    guest.memory.unreachable = {page}
    ret, tries = _until_answered(guest)
    assert ret & 0xFF == 255
    assert tries == 8
    assert guest.calls == []
    assert len(guest.errors) == 1 and "could not read the arguments" in guest.errors[0]
    # The next request starts afresh.
    assert guest.call() == RETRY
    guest.memory.unreachable = set()
    assert guest.call() == 7


def test_output_that_cannot_be_delivered_fails_the_request(guest):
    guest.memory.unreachable = {OUT & -PAGE}
    ret, _ = _until_answered(guest)
    assert ret & 0xFF == 255
    assert len(guest.calls) == 1
    assert len(guest.errors) == 1 and "cmd ran, but its output" in guest.errors[0]


def test_a_short_output_buffer_still_works(guest):
    # Only the helper's own buffer is known to have OUTPUT_SIZE bytes.
    guest.memory.unreachable = {(OUT & -PAGE) + PAGE}
    ret, _ = _until_answered(guest)
    assert ret == 7
    assert len(guest.calls) == 1
    assert not guest.errors


def test_read_str_panda_default_still_cuts(guest):
    guest.memory.unreachable = {ARG}
    assert guest.mem.read_str_panda(None, ARG) == ""
    with pytest.raises(ValueError):
        guest.mem.read_str_panda(None, ARG, required=True)
