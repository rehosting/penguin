#!/usr/bin/env python3
"""Calibration, TCG side: run a flat test image under TCG with icount and
report the instruction count up to the test's `done` label, in the same JSON
shape as calib/kvmrun.

usage: tcgrun.py <a32|a64> <image.bin> <done offset> [--idregs FILE] [--qemu PATH]

With --idregs (written by kvmrun), the TCG CPU reports the KVM vCPU's ID
registers and CNTFRQ, and has no PMU (the KVM test vCPU has none).

QEMU runs `-M virt` with `-icount shift=0,rr=record`, so icount is the clock
record/replay uses, and query-replay reports it. The image is loaded at
0x41000000 with -device loader (no boot stub), and the gdbstub stops the
vCPU with a breakpoint on `done`: the instruction there is not counted, just
as the MMIO exit stops kvmrun before the store retires.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

BASE = 0x41000000
RESULTS = BASE + (1 << 20)
RESULTS_LEN = 256
DEFAULT_QEMU = os.path.expanduser("~/qemu-dev-rr/build/qemu-system-aarch64")


class Gdb:
    """Just enough of the gdb remote protocol."""

    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.buf = b""

    def _read_packet(self):
        while True:
            i = self.buf.find(b"$")
            j = self.buf.find(b"#", i + 1) if i >= 0 else -1
            if i >= 0 and j >= 0 and len(self.buf) >= j + 3:
                data, self.buf = self.buf[i + 1:j], self.buf[j + 3:]
                self.s.sendall(b"+")
                return data.decode()
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError("gdbstub closed")
            self.buf += chunk

    def cmd(self, payload):
        csum = sum(payload.encode()) & 0xff
        self.s.sendall(f"${payload}#{csum:02x}".encode())
        return self._read_packet()

    def reg(self, n, size):
        h = self.cmd(f"p{n:x}")
        return int.from_bytes(bytes.fromhex(h)[:size], "little")


class Qmp:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.f = self.s.makefile("rw")
        json.loads(self.f.readline())        # greeting
        self.cmd("qmp_capabilities")

    def cmd(self, name, **args):
        self.f.write(json.dumps({"execute": name, "arguments": args}) + "\n")
        self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if "return" in r:
                return r["return"]
            if "error" in r:
                raise RuntimeError(r["error"])


def wait_for(path, proc, timeout=20):
    t = time.time() + timeout
    while not os.path.exists(path):
        if proc.poll() is not None:
            raise RuntimeError(f"qemu exited: {proc.stderr.read()}")
        if time.time() > t:
            raise TimeoutError(path)
        time.sleep(0.05)


def cpu_option(a32, idregs):
    cpu = "cortex-a57" + (",aarch64=off" if a32 else "")
    if idregs:
        cpu += f",pmu=off,idregs-file={idregs}"
        for line in open(idregs):
            if line.startswith("# cntfrq="):
                cpu += f",cntfrq={int(line.split('=')[1])}"
    return cpu


def run(arch, image, done_off, qemu=DEFAULT_QEMU, idregs=None):
    a32 = arch == "a32"
    with tempfile.TemporaryDirectory(prefix="tcgrun-") as d:
        gdb_sock, qmp_sock = f"{d}/gdb", f"{d}/qmp"
        cmd = [qemu, "-M", "virt,gic-version=2", "-accel", "tcg",
               "-cpu", cpu_option(a32, idregs),
               "-m", "128M", "-nographic", "-monitor", "none", "-serial", "none",
               "-icount", f"shift=0,rr=record,rrfile={d}/rr.bin",
               "-device", f"loader,file={image},addr={BASE:#x},force-raw=on",
               "-device", f"loader,addr={BASE:#x},cpu-num=0",
               "-chardev", f"socket,id=g,path={gdb_sock},server=on,wait=off", "-gdb", "chardev:g",
               "-qmp", f"unix:{qmp_sock},server=on,wait=off", "-S"]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            wait_for(gdb_sock, proc)
            wait_for(qmp_sock, proc)
            gdb, qmp = Gdb(gdb_sock), Qmp(qmp_sock)
            gdb.cmd("qSupported")
            done = BASE + done_off
            # Start from KVM's reset PSTATE (NZCV clear). QEMU's reset leaves Z
            # set, and the architecture calls the flags UNKNOWN.
            reset_pstate = 0x1d3 if a32 else 0x3c5
            gdb.cmd(f"P{25 if a32 else 33:x}={reset_pstate.to_bytes(4, 'little').hex()}")
            if gdb.cmd(f"Z1,{done:x},4") != "OK":
                raise RuntimeError("breakpoint not accepted")
            stop = gdb.cmd("c")
            if not stop.startswith(("T05", "S05")):
                raise RuntimeError(f"unexpected stop {stop}")
            icount = qmp.cmd("query-replay")["icount"]
            if a32:      # arm-core.xml: r0-r15 = 0-15, cpsr = 25
                regs = [gdb.reg(i, 4) for i in range(13)]
                pc, pstate = gdb.reg(15, 4), gdb.reg(25, 4)
            else:        # aarch64-core.xml: x0-x30, sp, pc, cpsr
                regs = [gdb.reg(i, 8) for i in range(31)]
                pc, pstate = gdb.reg(32, 8), gdb.reg(33, 4)
            results = gdb.cmd(f"m{RESULTS:x},{RESULTS_LEN:x}")
            if pc != done:
                raise RuntimeError(f"stopped at {pc:#x}, expected {done:#x}")
            return {"count": icount, "regs": regs, "pc": pc, "pstate": pstate,
                    "results": results}
        finally:
            proc.kill()
            proc.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("arch", choices=["a32", "a64"])
    ap.add_argument("image")
    ap.add_argument("done", type=lambda s: int(s, 0))
    ap.add_argument("--qemu", default=DEFAULT_QEMU)
    ap.add_argument("--idregs")
    a = ap.parse_args()
    print(json.dumps(run(a.arch, a.image, a.done, a.qemu, a.idregs)))


if __name__ == "__main__":
    sys.exit(main())
