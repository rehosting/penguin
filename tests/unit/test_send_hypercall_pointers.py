"""send_hypercall reads the caller's pointer array at the caller's width.

The guest utility passes argv and an output buffer as an array of pointers. A
32-bit program on a 64-bit kernel (armel firmware on the arm64 kernel under
KVM) passes 4-byte pointers; read as 8-byte ones they named no string, and
init.sh's readiness call arrived as command ''.
"""
import struct
from pathlib import Path

from penguin.testing import load_pyplugin

SEND_HYPERCALL = (Path(__file__).resolve().parents[2]
                  / "pyplugins" / "apis" / "send_hypercall.py")
ARRAY = 0x19000


SEEN = []


def readiness(*args):
    SEEN.append(args)
    return 0, "ok"


class GuestMem:
    """Flat guest memory: the pointer array and the strings it names."""

    def __init__(self):
        self.mem = {}
        self.writes = []

    def put(self, addr, data):
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def read_bytes_panda(self, cpu, addr, size):
        return bytes(self.mem.get(addr + i, 0) for i in range(size))

    def read_str_panda(self, cpu, addr):
        out = bytearray()
        while self.mem.get(addr, 0):
            out.append(self.mem[addr])
            addr += 1
        return out.decode()

    def write_bytes_panda(self, cpu, addr, data):
        self.writes.append((addr, data))


def call(bits, ptr_size, strings, stack=0xfffefefc):
    mem = GuestMem()
    ptrs = []
    for s in strings:
        mem.put(stack, s.encode() + b"\0")
        ptrs.append(stack)
        stack += len(s) + 1
    out_addr = stack + 0x100
    ptrs.append(out_addr)
    mem.put(ARRAY, struct.pack(f"<{len(ptrs)}{'I' if ptr_size == 4 else 'Q'}", *ptrs))

    lp = load_pyplugin(str(SEND_HYPERCALL), doubles={"mem": mem})
    lp.panda.bits = bits
    lp.panda.arch.set_retval = lambda cpu, value: None
    SEEN.clear()
    lp.plugin.subscribe("readiness", readiness)
    lp.plugin.on_send_hypercall(None, ARRAY, len(ptrs))
    return list(SEEN), mem.writes, out_addr


def test_32bit_caller_on_a_64bit_kernel():
    seen, writes, out_addr = call(64, 4, ["readiness", "igloo_init", "1"])
    assert seen == [("igloo_init", "1")]
    assert writes == [(out_addr, b"ok")]


def test_64bit_caller_on_a_64bit_kernel():
    seen, _, _ = call(64, 8, ["readiness", "igloo_init", "1"], stack=0xfffff7a3e000)
    assert seen == [("igloo_init", "1")]


def test_32bit_caller_on_a_32bit_kernel():
    seen, _, _ = call(32, 4, ["readiness", "igloo_init", "1"])
    assert seen == [("igloo_init", "1")]
