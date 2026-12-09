"""Diagnostics for a test_target guest that stopped making progress.

test.py calls ``capture`` once, just before it stops a stalled or wedged run.
It writes ``stall_diagnostics.txt`` next to console.log with:

  * why the run is being stopped, and the test that was running;
  * QEMU's run state and ``info cpus``;
  * SAMPLES samples of ``info registers -a`` (every vCPU), one second apart;
  * each vCPU's PC per sample, with the nearest kernel symbol from the
    image's /igloo_static/kernels/<kernel>/cosi.<arch>.json.xz;
  * the last lines of console.log.

It talks to QEMU over the QMP socket the ``qmp`` plugin opens in the results
directory (test.py loads that plugin for every run). Every step is bounded
and best effort: a failed step is noted in the file and the rest still run,
so the run is stopped all the same.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

OUT_NAME = "stall_diagnostics.txt"
SAMPLES = 5             # `info registers -a` samples, SAMPLE_GAP s apart
SAMPLE_GAP = 1.0
QMP_TIMEOUT = 10.0      # per QMP command
SYMBOLS_TIMEOUT = 120   # `docker run` that looks the PCs up
CONSOLE_TAIL = 60       # console.log lines

# The PC in `info registers` output, per QEMU target: mips "pc=0x...",
# x86 "RIP=...", arm "R15=...", aarch64 and loongarch "PC=...", ppc "NIP ...",
# riscv " pc       ...".
PC_RE = re.compile(r"(?<![A-Za-z0-9_])(?:pc|PC|RIP|EIP|R15|NIP)(?:\s*=\s*|\s+)(?:0x)?([0-9a-fA-F]{8,16})\b")
CPU_HEADER = re.compile(r"^CPU#(\d+)", re.M)
# The cosi file name for an arch, where it differs from test.py's arch name.
COSI_ARCH = {"aarch64": "arm64"}

# Run inside the penguin image: argv = cosi file, then PCs in hex. Prints
# "pc symbol+0xoff" per PC, or "pc ?" when no kernel symbol is near.
_SYMBOLIZE = r"""
import bisect, json, lzma, sys
syms = json.load(lzma.open(sys.argv[1]))["symbols"]
table = sorted((v["address"], k) for k, v in syms.items() if v.get("address"))
addrs = [a for a, _ in table]
for pc in sys.argv[2:]:
    a = int(pc, 16)
    i = bisect.bisect_right(addrs, a) - 1
    if i < 0 or a - addrs[i] > 0x10000:
        print(pc, "?")
    else:
        print(pc, "%s+0x%x" % (table[i][1], a - addrs[i]))
"""


class Qmp:
    """A minimal QMP client. Connects through a short symlink, since the
    results path can be longer than a UNIX socket path may be (108 bytes)."""

    def __init__(self, path, timeout=QMP_TIMEOUT):
        self._dir = tempfile.mkdtemp(prefix="qmp")
        link = os.path.join(self._dir, "s")
        os.symlink(os.path.abspath(path), link)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(link)
            self.f = self.sock.makefile("rw")
            self._read()                    # greeting
            self.cmd("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def _read(self):
        line = self.f.readline()
        if not line:
            raise ConnectionError("QMP socket closed")
        return json.loads(line)

    def cmd(self, name, **args):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        self.f.write(json.dumps(msg) + "\n")
        self.f.flush()
        while True:
            r = self._read()
            if "return" in r:
                return r["return"]
            if "error" in r:
                raise RuntimeError(f"QMP {name}: {r['error']}")
            # anything else is an event; skip it

    def hmp(self, line):
        return self.cmd("human-monitor-command", **{"command-line": line})

    def close(self):
        try:
            self.sock.close()
        finally:
            shutil.rmtree(self._dir, ignore_errors=True)


def cpu_pcs(regs):
    """{cpu index: PC} from `info registers [-a]` output."""
    heads = list(CPU_HEADER.finditer(regs))
    if not heads:
        m = PC_RE.search(regs)
        return {0: int(m.group(1), 16)} if m else {}
    pcs = {}
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(regs)
        m = PC_RE.search(regs, h.end(), end)
        if m:
            pcs[int(h.group(1))] = int(m.group(1), 16)
    return pcs


def symbolize(image, arch, kernel, pcs, timeout=SYMBOLS_TIMEOUT):
    """{pc: "symbol+0xoff" or "?"} for kernel PCs, looked up in the image."""
    if not pcs:
        return {}
    cosi = f"/igloo_static/kernels/{kernel}/cosi.{COSI_ARCH.get(arch, arch)}.json.xz"
    hexes = [f"{pc:x}" for pc in sorted(pcs)]
    r = subprocess.run(["docker", "run", "--rm", "--entrypoint", "python3", image, "-c", _SYMBOLIZE, cosi]
                       + hexes, capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"symbol lookup failed ({r.returncode}): {r.stderr.strip()[-300:]}")
    out = {}
    for line in r.stdout.splitlines():
        pc, _, sym = line.partition(" ")
        out[int(pc, 16)] = sym
    return out


def _section(f, title):
    f.write(f"\n===== {title} =====\n")
    f.flush()


def capture(run_dir, reason, test, arch=None, kernel=None, image=None, samples=SAMPLES,
            gap=SAMPLE_GAP, sleep=time.sleep):
    """Write run_dir/stall_diagnostics.txt. Returns its path. Never raises."""
    run_dir = Path(run_dir)
    out = run_dir / OUT_NAME
    t0 = time.monotonic()
    pcs = []            # (sample, {cpu: pc})
    with open(out, "w") as f:
        f.write(f"{reason}\ntest: {test}\narch: {arch}  kernel: {kernel}\n"
                f"time: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")
        qmp = None
        try:
            qmp = Qmp(run_dir / "qmp.sock")
            _section(f, "query-status")
            f.write(json.dumps(qmp.cmd("query-status")) + "\n")
            _section(f, "info cpus")
            f.write(qmp.hmp("info cpus"))
            for i in range(samples):
                if i:
                    sleep(gap)
                regs = qmp.hmp("info registers -a")
                _section(f, f"info registers -a, sample {i + 1}/{samples} "
                            f"(+{time.monotonic() - t0:.1f} s)")
                f.write(regs)
                pcs.append((i + 1, cpu_pcs(regs)))
        except Exception as e:
            f.write(f"\nQMP: {type(e).__name__}: {e}\n")
        finally:
            if qmp is not None:
                qmp.close()

        if pcs:
            _section(f, "PC per vCPU and sample")
            syms = {}
            if image and arch and kernel:
                try:
                    syms = symbolize(image, arch, kernel, {pc for _, s in pcs for pc in s.values()})
                except Exception as e:
                    f.write(f"(no symbols: {type(e).__name__}: {e})\n")
            for n, s in pcs:
                for cpu, pc in sorted(s.items()):
                    f.write(f"sample {n} cpu {cpu}: {pc:#x} {syms.get(pc, '')}\n".rstrip() + "\n")

        _section(f, f"console.log, last {CONSOLE_TAIL} lines")
        try:
            lines = (run_dir / "console.log").read_text(errors="replace").splitlines()
            f.write("\n".join(lines[-CONSOLE_TAIL:]) + "\n")
        except OSError as e:
            f.write(f"(no console.log: {e})\n")
        f.write(f"\n(diagnostics took {time.monotonic() - t0:.1f} s)\n")
    return out
