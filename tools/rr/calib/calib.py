#!/usr/bin/env python3
"""Run each calibration test on KVM (calib/kvmrun) and TCG (calib/tcgrun.py)
and compare the instruction counts and the final guest state.

usage: calib.py [test-name-substring ...]

For each test it prints the KVM guest-PMU count, the logical count derived
from it and the exits by class that tools/rr/rr-helper.py reported (see
logical()), TCG's icount, whether the two counts agree, and whether the
registers and the RESULTS page agree. Needs the helper running
for the exit classes; without it the counts are still right but the classes
are all zero.
"""
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(HERE, "tests")
BUILD = os.path.join(os.path.dirname(HERE), "build", "calib")
LLVM = "/nix/store/344zmxispaqv91c7wlsfqyf7gvpv3wj2-llvm-21.1.8/bin"
CLASSES = ["async", "mmio", "wfx", "cp15", "sysreg", "hvc", "smc", "trap", "inject"]
# Exits whose instruction KVM emulated: it executed but the PMU did not see it.
# HVC/SMC retire in the guest before the exit, so the PMU already counted them.
EMULATED = ["mmio", "wfx", "cp15", "sysreg", "trap"]


def logical(k):
    """The count TCG should reach: guest PMU + instructions KVM emulated,
    less the trapped ones KVM refused by injecting an exception."""
    return k["count"] + sum(k[c] for c in EMULATED) - k["inject"]


sys.path.insert(0, HERE)
import tcgrun  # noqa: E402


def assemble(src):
    """-> (arch, image path, offset of `done`)"""
    name = os.path.basename(src)[:-2]
    arch = name[:3]
    obj, img = f"{BUILD}/{name}.o", f"{BUILD}/{name}.bin"
    if arch == "a32":
        subprocess.run([f"{LLVM}/llvm-mc", "--triple=armv7a-none-eabi",
                        "-mattr=+virtualization,+mp,+trustzone", "-filetype=obj",
                        "-I", TESTS, "-o", obj, src], check=True)
        objcopy, nm = f"{LLVM}/llvm-objcopy", f"{LLVM}/llvm-nm"
    else:
        subprocess.run(["as", "-I", TESTS, "-o", obj, src], check=True)
        objcopy, nm = "objcopy", "nm"
    subprocess.run([objcopy, "-O", "binary", "-j", ".text", obj, img], check=True)
    syms = subprocess.run([nm, obj], capture_output=True, text=True, check=True).stdout
    done = next(int(line.split()[0], 16) for line in syms.splitlines() if line.endswith(" done"))
    return arch, img, done


def kvm(arch, img, done):
    out = subprocess.run(["taskset", "-c", "3", f"{HERE}/kvmrun", arch, img, hex(done),
                          f"{BUILD}/idregs-{arch}.txt"],
                         capture_output=True, text=True)
    if out.returncode:
        return {"error": out.stderr.strip()}
    return json.loads(out.stdout)


def tcg(arch, img, done):
    try:
        return tcgrun.run(arch, img, done, idregs=f"{BUILD}/idregs-{arch}.txt")
    except Exception as e:  # report and carry on with the other tests
        return {"error": str(e)}


def main():
    os.makedirs(BUILD, exist_ok=True)
    subprocess.run(["make", "-s", "-C", HERE], check=True)
    pats = sys.argv[1:]
    print(f"{'test':12} {'pmu':>8} {'logical':>8} {'tcg':>8}  {'':5} exits (kvm)                   state")
    for src in sorted(glob.glob(f"{TESTS}/*.S")):
        name = os.path.basename(src)[:-2]
        if pats and not any(p in name for p in pats):
            continue
        arch, img, done = assemble(src)
        k, t = kvm(arch, img, done), tcg(arch, img, done)
        if "error" in k or "error" in t:
            print(f"{name:12} ERROR kvm={k.get('error', 'ok')} tcg={t.get('error', 'ok')}")
            continue
        exits = " ".join(f"{c}={k[c]}" for c in CLASSES if k.get(c))
        if k["strex_fail"]:
            exits += f" strex_fail={k['strex_fail']}"
        diffs = []
        if k["regs"] != t["regs"]:
            diffs.append("regs " + ",".join(f"r{i}:{a:#x}/{b:#x}" for i, (a, b)
                                            in enumerate(zip(k["regs"], t["regs"])) if a != b))
        if k["pstate"] != t["pstate"]:
            diffs.append(f"pstate {k['pstate']:#x}/{t['pstate']:#x}")
        if k["results"] != t["results"]:
            kr, tr = bytes.fromhex(k["results"]), bytes.fromhex(t["results"])
            w = 8 if arch == "a64" else 4
            words = [(i, int.from_bytes(kr[i:i + w], "little"), int.from_bytes(tr[i:i + w], "little"))
                     for i in range(0, len(kr), w) if kr[i:i + w] != tr[i:i + w]]
            diffs.append("results " + ",".join(f"[{i // w}]:{a:#x}/{b:#x}" for i, a, b in words))
        n = logical(k)
        print(f"{name:12} {k['count']:8} {n:8} {t['count']:8}  {'ok' if n == t['count'] else 'COUNT':5} "
              f"{exits:29} {'same' if not diffs else 'DIFF (kvm/tcg) ' + '; '.join(diffs)}")


if __name__ == "__main__":
    main()
