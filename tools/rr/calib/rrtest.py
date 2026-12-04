#!/usr/bin/env python3
"""Record a calibration image on KVM with QEMU's recorder, replay it on TCG,
and report the replay's verdict.

usage: rrtest.py [--run SECONDS] [--replay-only] [--trace] [test-name-substring ...]

Recording: -accel kvm,kernel-irqchip=off,rr-record=LOG on CPUs 2-3. The image
runs to its `done` store and then spins; after --run seconds the VM is
stopped through QMP, which ends the recording, and QEMU quits.

Replay: -accel tcg,rr-replay=LOG -icount shift=0 with the recorded ID
registers, and without the loader devices: the guest starts from the RAM and
registers the recording saved (LOG.ram, and the log). It prints
"rr-replay: OK ..." or "rr-replay: DIVERGED ...".

A test can add recording-only QEMU arguments with `// rrtest-args: ...`
lines (devices; the replay touches no device), and ask for a disk image of
random bytes with `// rrtest-disk: SIZE`, written to build/rr/NAME.disk and
named {disk} in its arguments.

Needs tools/rr/rr-helper.py running.
"""
import argparse
import glob
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import calib  # noqa: E402

QEMU = os.path.expanduser("~/qemu-dev-rr/build/qemu-system-aarch64")
BASE = 0x41000000
OUT = os.path.join(os.path.dirname(HERE), "build", "rr")


def qmp(path):
    s = socket.socket(socket.AF_UNIX)
    for _ in range(200):
        try:
            s.connect(path)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.05)
    f = s.makefile("rw")
    json.loads(f.readline())

    def cmd(name, **args):
        f.write(json.dumps({"execute": name, "arguments": args}) + "\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    cmd("qmp_capabilities")
    return cmd


MACHINE = ["-M", "virt,gic-version=2", "-m", "128M", "-nographic", "-nic", "none",
           "-monitor", "none", "-serial", "none"]


def loaders(img):
    return ["-device", f"loader,file={img},addr={BASE:#x},force-raw=on",
            "-device", f"loader,addr={BASE:#x},cpu-num=0"]


def test_args(src, name):
    """The recording-only arguments a test asks for"""
    text = open(src).read()
    disk = f"{OUT}/{name}.disk"
    m = re.search(r"^// rrtest-disk: (\d+)", text, re.M)
    if m:
        rng = random.Random(name)
        with open(disk, "wb") as f:
            f.write(rng.randbytes(int(m.group(1))))
    args = []
    for line in re.findall(r"^// rrtest-args: (.*)$", text, re.M):
        args += line.replace("{disk}", disk).split()
    return args


def record(arch, img, log, seconds, extra=()):
    cpu = "host,pmu=off" + (",aarch64=off" if arch == "a32" else "")
    with tempfile.TemporaryDirectory(prefix="rrtest-") as d:
        sock = f"{d}/qmp"
        p = subprocess.Popen(["taskset", "-c", "2,3", QEMU,
                              "-accel", f"kvm,kernel-irqchip=off,rr-record={log}",
                              "-cpu", cpu, "-qmp", f"unix:{sock},server=on,wait=off",
                              "-S"] + MACHINE + loaders(img) + list(extra),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        try:
            cmd = qmp(sock)
            cmd("cont")
            time.sleep(seconds)
            cmd("stop")
            cmd("quit")
        except (OSError, ValueError):
            pass                        # QEMU went away: its stderr says why
        try:
            out, err = p.communicate(timeout=30)
        finally:
            p.kill()
    return p.returncode, err.strip()


def replay(arch, log, trace=None):
    cpu = calib.tcgrun.cpu_option(arch == "a32", f"{log}.idregs")
    extra = ["-d", "in_asm,exec,int,nochain", "-D", trace] if trace else []
    p = subprocess.run([QEMU, "-accel", f"tcg,rr-replay={log}", "-icount", "shift=0",
                        "-cpu", cpu] + MACHINE + extra,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=300)
    return p.returncode, p.stderr.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=float, default=0.3)
    ap.add_argument("--replay-only", action="store_true",
                    help="replay the existing logs in build/rr")
    ap.add_argument("--trace", action="store_true",
                    help="write a TCG trace of each replay to build/rr/NAME.trace")
    ap.add_argument("tests", nargs="*")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    srcs = sorted(glob.glob(f"{calib.TESTS}/*.S") + glob.glob(f"{HERE}/monitor/*.S") +
                  glob.glob(f"{HERE}/rrtests/*.S"))
    for src in srcs:
        name = os.path.basename(src)[:-2]
        if a.tests and not any(t in name for t in a.tests):
            continue
        arch, img, _ = calib.assemble(src)
        log = f"{OUT}/{name}.rr"
        if a.replay_only:
            rec = ["(replay only): " + log]
        else:
            rc, err = record(arch, img, log, a.run, test_args(src, name))
            rec = [ln for ln in err.splitlines() if "rr-record" in ln]
            if rc or not rec:
                print(f"{name:14} RECORD FAILED rc={rc}: {err[-300:]}")
                continue
        rc, err = replay(arch, log, f"{OUT}/{name}.trace" if a.trace else None)
        verdict = [ln for ln in err.splitlines() if "rr-replay" in ln]
        print(f"{name:14} {rec[-1].split(': ', 2)[-1]}")
        print(f"{'':14} rc={rc} {verdict[-1] if verdict else err[-300:]}")


if __name__ == "__main__":
    main()
