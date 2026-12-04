#!/usr/bin/env python3
"""Record a Linux kernel booting on KVM, then replay it on TCG.

usage: rrboot.py [--run SECONDS] [--append CMDLINE] [--mem MB] KERNEL [-- QEMU-ARGS...]

The kernel boots on virt (GICv2, user-space irqchip) with its console on a
PL011 that logs to build/boot/NAME.console. After --run seconds the VM is
stopped through QMP, which ends the recording. The replay then runs from
the recording's snapshot alone, with no kernel or devices. Extra arguments
after -- go to the recording QEMU only.

Needs tools/rr/rr-helper.py running.
"""
import argparse
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rrtest  # noqa: E402
import tcgrun  # noqa: E402

OUT = os.path.join(os.path.dirname(HERE), "build", "boot")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=float, default=5)
    ap.add_argument("--append", default="console=ttyAMA0")
    ap.add_argument("--mem", type=int, default=256)
    ap.add_argument("--name", default=None)
    ap.add_argument("--replay-only", action="store_true")
    ap.add_argument("kernel")
    ap.add_argument("extra", nargs="*")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    name = a.name or os.path.basename(a.kernel)
    log = f"{OUT}/{name}.rr"
    machine = ["-M", "virt,gic-version=2", "-m", f"{a.mem}M", "-nographic", "-nic", "none",
               "-monitor", "none"]
    if not a.replay_only:
        t0 = time.time()
        with tempfile.TemporaryDirectory(prefix="rrboot-") as d:
            sock = f"{d}/qmp"
            p = subprocess.Popen(["taskset", "-c", "2,3", rrtest.QEMU,
                                  "-accel", f"kvm,kernel-irqchip=off,rr-record={log}",
                                  "-cpu", "host,pmu=off", "-qmp", f"unix:{sock},server=on,wait=off",
                                  "-S"] + machine +
                                 ["-serial", f"file:{OUT}/{name}.console",
                                  "-kernel", a.kernel, "-append", a.append] + a.extra,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
            try:
                cmd = rrtest.qmp(sock)
                cmd("cont")
                time.sleep(a.run)
                cmd("stop")
                cmd("quit")
            except (OSError, ValueError):
                pass
            try:
                _, err = p.communicate(timeout=60)
            finally:
                p.kill()
        print(err.strip())
        print(f"recorded in {time.time() - t0:.1f} s")
    t0 = time.time()
    p = subprocess.run([rrtest.QEMU, "-accel", f"tcg,rr-replay={log}", "-icount", "shift=0",
                        "-cpu", tcgrun.cpu_option(False, f"{log}.idregs")] + machine +
                       ["-serial", "none"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3600)
    print(p.stderr.strip()[-3000:])
    print(f"replayed in {time.time() - t0:.1f} s, rc={p.returncode}")


if __name__ == "__main__":
    main()
