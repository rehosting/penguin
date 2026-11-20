"""The hypercall mailbox across a snapshot restore (save_state / load_state).

A guest registers its mailbox once, at driver init. A run booted from a
snapshot taken after that gets a guest that rings the doorbell straight away,
so the Hypercall plugin must carry the registration in the snapshot and map it
again before the first call. Guest RAM is a cffi buffer here; the vCPUs are
two addresses in it.
"""
import importlib.util
import logging
import os
import struct
import sys
import unittest
from pathlib import Path

import cffi

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../src")))

_spec = importlib.util.spec_from_file_location(
    "penguin_test_hypercall_mailbox",
    Path(__file__).resolve().parents[2] / "pyplugins" / "apis" / "hypercall.py",
)
_hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_hc)

RAM_SIZE = 64 * 1024
MB_PA = 0x2000
SHARED_PA = 0x4000
NR = 0x1234
MB_HDR = struct.Struct("<8sQ6QQQQQQQ")


class FakeLib:
    def __init__(self, ffi, cpus):
        self.ffi = ffi
        self.cpus = cpus

    def qemu_get_cpu(self, index):
        return self.cpus[index] if index < len(self.cpus) else self.ffi.NULL


class FakeQemu:
    """A machine: RAM, vCPUs, and the calls the mailbox code makes."""

    def __init__(self, ram=None, ncpus=1):
        self.ffi = cffi.FFI()
        self.ram = self.ffi.new("uint8_t[]", RAM_SIZE)
        if ram is not None:
            self.ffi.memmove(self.ram, ram, RAM_SIZE)
        self.cpus = [self.ffi.cast("void *", self.ram + 0x100 + 8 * i) for i in range(ncpus)]
        self.lib = FakeLib(self.ffi, self.cpus)
        self.endianness = "little"
        self.mode = "kvm"
        self.arch_name = "aarch64"
        self._current_args = []
        self._current_retval = 0

    def physical_map(self, addr, size, is_write=True):
        if addr + size > RAM_SIZE:
            return self.ffi.NULL, 0
        return self.ram + addr, size

    def _set_current_retval(self, value):
        self._current_retval = value

    def mb_begin(self, cpu):
        pass

    def mb_end(self):
        return False

    def ram_bytes(self):
        return bytes(self.ffi.buffer(self.ram, RAM_SIZE))


def make_hypercall(qemu):
    hc = _hc.Hypercall()
    hc.panda = qemu
    hc.args = {}
    hc.logger = logging.getLogger("test_hypercall_mailbox")
    return hc


def ring(qemu, hc, cpu, nr, a0):
    """What the guest does: fill its mailbox, then ring the doorbell."""
    hdr = MB_HDR.pack(_hc.MB_MAGIC, nr, a0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    qemu.ffi.memmove(qemu.ram + MB_PA, hdr, len(hdr))
    ret = qemu.ffi.new("uint64_t[1]")
    hc.dispatch(cpu, _hc.IGLOO_HYPER_MAILBOX, ret)
    return struct.unpack_from("<Q", qemu.ram_bytes(), MB_PA + _hc.MB_RET_OFFSET)[0]


def register(qemu, hc, cpu_index=0):
    qemu.ffi.memmove(qemu.ram + MB_PA, _hc.MB_MAGIC, 8)
    qemu._current_args = [MB_PA, SHARED_PA, cpu_index, _hc.MB_PAYLOAD_OFFSET]
    ret = qemu.ffi.new("uint64_t[1]")
    hc.dispatch(qemu.cpus[cpu_index], _hc.IGLOO_HYPER_REGISTER_MAILBOX, ret)


def filter_slots(qemu):
    ram = qemu.ram_bytes()
    return [v for i in range(_hc.MB_FILTER_SLOTS)
            for (v,) in [struct.unpack_from("<Q", ram, SHARED_PA + _hc.MB_FILTER_OFFSET + 8 * i)]
            if v]


class TestMailboxRestore(unittest.TestCase):
    def setUp(self):
        self.saved = make_hypercall(FakeQemu())
        self.saved.register(NR, self._handler)
        register(self.saved.panda, self.saved)

    def _handler(self, cpu):
        return self.saved.panda._current_args[0] + 1

    def _restored(self):
        """A new process: the snapshot's RAM, a fresh plugin, the sidecar's state."""
        state = self.saved.save_state()
        qemu = FakeQemu(ram=self.saved.panda.ram_bytes())
        hc = make_hypercall(qemu)
        hc.register(NR, lambda cpu: qemu._current_args[0] + 1)
        hc.load_state(state)
        return qemu, hc

    def test_save_state_holds_the_mailbox_by_vcpu_index(self):
        self.assertEqual(self.saved.save_state(),
                         {"mailboxes": {"0": MB_PA}, "shared_pa": SHARED_PA})

    def test_no_mailbox_saves_nothing(self):
        self.assertIsNone(make_hypercall(FakeQemu()).save_state())

    def test_doorbell_after_restore_reaches_the_handler(self):
        qemu, hc = self._restored()
        self.assertEqual(ring(qemu, hc, qemu.cpus[0], NR, 41), 42)
        self.assertEqual(hc.mb_calls[NR], 1)

    def test_without_load_state_the_doorbell_is_dropped(self):
        qemu = FakeQemu(ram=self.saved.panda.ram_bytes())
        hc = make_hypercall(qemu)
        hc.register(NR, lambda cpu: 0)
        hc._mb_init_layout()
        with self.assertLogs("test_hypercall_mailbox", "ERROR"):
            ring(qemu, hc, qemu.cpus[0], NR, 41)
        self.assertEqual(hc.mb_calls[NR], 0)

    def test_restore_maps_by_index_not_by_cpustate_address(self):
        # The restored process's CPUState lives elsewhere; the index matches.
        state = self.saved.save_state()
        qemu = FakeQemu(ram=self.saved.panda.ram_bytes())
        qemu.cpus[0] = qemu.ffi.cast("void *", qemu.ram + 0x800)
        hc = make_hypercall(qemu)
        hc.register(NR, lambda cpu: 7)
        hc.load_state(state)
        self.assertEqual(ring(qemu, hc, qemu.cpus[0], NR, 0), 7)

    def test_filter_count_includes_the_snapshot_numbers(self):
        before = filter_slots(self.saved.panda)
        self.assertIn(NR, before)
        qemu, hc = self._restored()
        ring(qemu, hc, qemu.cpus[0], NR, 0)
        self.assertEqual(sorted(filter_slots(qemu)), sorted(before))
        self.assertEqual(hc._mb_filter_n, len(before))

    def test_a_number_registered_after_the_restore_is_published(self):
        qemu, hc = self._restored()
        hc.register(0x5678, lambda cpu: 0)
        ring(qemu, hc, qemu.cpus[0], NR, 0)
        self.assertIn(0x5678, filter_slots(qemu))

    def test_saving_again_before_the_first_call_keeps_the_mailbox(self):
        qemu, hc = self._restored()
        self.assertEqual(hc.save_state(),
                         {"mailboxes": {"0": MB_PA}, "shared_pa": SHARED_PA})


if __name__ == "__main__":
    unittest.main()
