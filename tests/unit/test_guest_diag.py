"""tests/integration/test_target/guest_diag.py: diagnostics test.py writes
for a stalled or wedged test_target guest, and test.py's use of them."""
import importlib.util
import json
import socket
import threading
from pathlib import Path

import pytest

TT = Path(__file__).resolve().parents[1] / "integration" / "test_target"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gd = _load("guest_diag", TT / "guest_diag.py")
cs = _load("console_scan", TT / "console_scan.py")

# `info registers` excerpts, in the format of each QEMU target.
REGS = {
    "mipsel": ("pc=0x80160ba8 HI=0x0016d29d LO=0x34a1ed3c ds 0090 00000000 0\n"
               "GPR00: r0 00000000 at 1000a400 v0 00000000 v1 00000001\n"
               "CP0 Status  0x1000a400 Cause   0x50808008 EPC    0x80160ba8\n", 0x80160ba8),
    "x86_64": ("RAX=0000000000000000 RBX=ffffffff82a0e940 RCX=0000000000000001\n"
               "RIP=ffffffff81c4f2be RFL=00000246 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=1\n", 0xffffffff81c4f2be),
    "armel": ("R00=00000000 R01=c0b12345 R02=00000001 R03=00000000\n"
              "R12=00000000 R13=c0c01f48 R14=c0108f60 R15=c0108f7c\n"
              "PSR=60000093 -ZC- A svc32\n", 0xc0108f7c),
    "aarch64": (" PC=ffff800080a1b2c4 X00=0000000000000000 X01=ffff000003f0c000\n"
                "PSTATE=600003c5 -ZC- EL1h\n", 0xffff800080a1b2c4),
    "powerpc64": ("NIP c000000000056ac8   LR c000000000056ac0 CTR c0000000000948c0 XER 0000000020040000 CPU#0\n"
                  "MSR 800000000280b032 HID0 0000000000000000  HF 6c000004 iidx 3 didx 3\n", 0xc000000000056ac8),
    "riscv64": (" pc       ffffffff80002e6c\n mhartid  0000000000000000\n", 0xffffffff80002e6c),
    "loongarch64": (" PC=9000000000221234 FCSR0 0x00000000\n GPR00: r0 0000000000000000 ra 9000000000220000\n",
                    0x9000000000221234),
}


@pytest.mark.parametrize("arch", sorted(REGS))
def test_cpu_pcs_per_target(arch):
    text, pc = REGS[arch]
    assert gd.cpu_pcs(text) == {0: pc}


def test_cpu_pcs_all_vcpus():
    a, b = REGS["x86_64"][0], REGS["x86_64"][0].replace("81c4f2be", "81000010")
    assert gd.cpu_pcs(f"\nCPU#0\n{a}\nCPU#1\n{b}") == {0: 0xffffffff81c4f2be, 1: 0xffffffff81000010}
    assert gd.cpu_pcs("no registers here") == {}


class FakeQemu:
    """A QMP server on a UNIX socket: greets, then answers like QEMU."""

    def __init__(self, path, regs):
        self.regs = regs
        self.seen = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(path))
        self.srv.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.srv.accept()
        f = conn.makefile("rw")
        f.write(json.dumps({"QMP": {"version": {}, "capabilities": []}}) + "\n")
        f.flush()
        for line in f:
            msg = json.loads(line)
            self.seen.append(msg)
            cmd = msg["execute"]
            if cmd == "query-status":
                ret = {"status": "running", "running": True}
            elif cmd == "human-monitor-command":
                hmp = msg["arguments"]["command-line"]
                ret = "* CPU #0: thread_id=42\n" if hmp == "info cpus" else self.regs
                # an event in between, which the client must skip
                f.write(json.dumps({"event": "RTC_CHANGE", "data": {}}) + "\n")
            else:
                ret = {}
            f.write(json.dumps({"return": ret}) + "\n")
            f.flush()
        conn.close()


def _run_dir(tmp_path):
    # Longer than a UNIX socket path may be (108 bytes), like a CI checkout.
    d = tmp_path / ("x" * 60) / ("y" * 60) / "results" / "3"
    d.mkdir(parents=True)
    (d / "console.log").write_text("".join(f"line {i}\n" for i in range(100)) + "Running test hang.sh\n")
    return d


def test_capture_over_qmp(tmp_path, monkeypatch):
    d = _run_dir(tmp_path)
    assert len(str(d / "qmp.sock")) > 108
    regs = "\nCPU#0\n" + REGS["mipsel"][0]
    # bind through a short path; the client must reach it through the long one
    short = tmp_path / "q.sock"
    qemu = FakeQemu(short, regs)
    (d / "qmp.sock").symlink_to(short)
    looked_up = []

    def symbolize(image, arch, kernel, pcs, timeout=None):
        looked_up.append((image, arch, kernel, set(pcs)))
        return {0x80160ba8: "r4k_wait_irqoff+0x18"}

    monkeypatch.setattr(gd, "symbolize", symbolize)
    sleeps = []
    out = gd.capture(d, "guest console silent for 150 s during test hang.sh", "hang.sh",
                     "mipsel", "4.10", "img:tag", samples=3, sleep=sleeps.append)
    text = out.read_text()
    assert out == d / "stall_diagnostics.txt"
    assert text.startswith("guest console silent for 150 s during test hang.sh\ntest: hang.sh\n")
    assert '"status": "running"' in text and "thread_id=42" in text
    assert text.count("===== info registers -a, sample") == 3 and sleeps == [1.0, 1.0]
    assert "sample 3 cpu 0: 0x80160ba8 r4k_wait_irqoff+0x18" in text
    assert looked_up == [("img:tag", "mipsel", "4.10", {0x80160ba8})]
    assert "line 99\nRunning test hang.sh\n" in text and "line 39\n" not in text
    cmds = [m["execute"] for m in qemu.seen]
    assert cmds[:2] == ["qmp_capabilities", "query-status"]
    assert [m["arguments"]["command-line"] for m in qemu.seen[2:]] == ["info cpus"] + ["info registers -a"] * 3


def test_capture_without_qmp_still_writes_the_console(tmp_path):
    d = _run_dir(tmp_path)
    out = gd.capture(d, "why", "hang.sh", "mipsel", "4.10", None, sleep=lambda s: None)
    text = out.read_text()
    assert "\nQMP: " in text and "Running test hang.sh" in text and "PC per vCPU" not in text


def test_capture_symbol_failure_keeps_the_pcs(tmp_path, monkeypatch):
    d = _run_dir(tmp_path)
    short = tmp_path / "q.sock"
    FakeQemu(short, REGS["armel"][0])
    (d / "qmp.sock").symlink_to(short)

    def symbolize(*a, **kw):
        raise RuntimeError("no image")

    monkeypatch.setattr(gd, "symbolize", symbolize)
    text = gd.capture(d, "why", "t", "armel", "4.10", "img", samples=1).read_text()
    assert "(no symbols: RuntimeError: no image)" in text and "sample 1 cpu 0: 0xc0108f7c\n" in text


def test_symbolize_runs_in_the_image(monkeypatch):
    calls = []

    class R:
        returncode = 0
        stdout = "80160ba8 r4k_wait+0x8\nffff0000 ?\n"
        stderr = ""

    monkeypatch.setattr(gd.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or R())
    assert gd.symbolize("img", "aarch64", "6.13", {0xffff0000, 0x80160ba8}) == {
        0x80160ba8: "r4k_wait+0x8", 0xffff0000: "?"}
    cmd = calls[0]
    assert cmd[:6] == ["docker", "run", "--rm", "--entrypoint", "python3", "img"]
    assert cmd[-3:] == ["/igloo_static/kernels/6.13/cosi.arm64.json.xz", "80160ba8", "ffff0000"]
    assert gd.symbolize("img", "x86_64", "6.13", set()) == {}


# ---- test.py: the watcher stops a stalled run once, after diagnostics

@pytest.fixture
def ttpy(monkeypatch):
    pytest.importorskip("click")
    monkeypatch.syspath_prepend(str(TT))
    return _load("test_target_test_py", TT / "test.py")


class FakeProc:
    def __init__(self, life=None):
        self.life, self.polls, self.stopped = life, 0, False

    def poll(self):
        self.polls += 1
        return 1 if self.stopped or (self.life is not None and self.polls > self.life) else None


BOOT = "[    1.000000] Linux version 6.13.0\nRunning test a.sh\n/tests/a.sh PASS\nRunning test hang.sh\n"


def _watch(ttpy, monkeypatch, tmp_path, steps, life=None, diagnose=None, stall=150):
    run = tmp_path / "results" / "1"
    run.mkdir(parents=True)
    console = run / "console.log"
    clock = {"t": 0.0, "n": 0}
    proc = FakeProc(life)
    events = []

    def sleep(s):
        clock["t"] += s
        clock["n"] += 1
        if clock["n"] in steps:
            console.write_text(steps[clock["n"]])

    def stop(p, name):
        events.append(("stop", clock["t"]))
        p.stopped = True

    def diag(run_dir, what, test):
        events.append(("diag", clock["t"], run_dir, test))
        if diagnose:
            diagnose()
        return run_dir / "stall_diagnostics.txt"

    monkeypatch.setattr(ttpy.time, "sleep", sleep)
    monkeypatch.setattr(ttpy.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(ttpy, "latest_results", lambda: run)
    monkeypatch.setattr(ttpy, "_stop_run", stop)
    wedge = []
    ttpy._watch_console(proc, tmp_path / "results" / "0", cs.ConsoleWatch(quiet=120, stall=stall),
                        "test_target", wedge, diag)
    return events, wedge


def test_watcher_diagnoses_then_stops_a_stalled_run(ttpy, monkeypatch, tmp_path):
    events, wedge = _watch(ttpy, monkeypatch, tmp_path, {1: BOOT})
    assert [e[0] for e in events] == ["diag", "stop"]
    assert 2 + 150 <= events[0][1] <= 2 + 152 and events[0][3] == "hang.sh"
    assert events[0][2] == tmp_path / "results" / "1"
    assert wedge[0].startswith("guest console silent for 15") and "during test hang.sh" in wedge[0]


def test_watcher_stops_even_if_diagnostics_fail(ttpy, monkeypatch, tmp_path):
    def boom():
        raise OSError("disk full")

    events, wedge = _watch(ttpy, monkeypatch, tmp_path, {1: BOOT}, diagnose=boom)
    assert [e[0] for e in events] == ["diag", "stop"] and wedge


def test_watcher_leaves_chatty_and_finished_runs_alone(ttpy, monkeypatch, tmp_path):
    steps, text = {}, BOOT
    for n in range(1, 900, 60):             # a line every 120 s
        text += f"line {n}\n"
        steps[n] = text
    assert _watch(ttpy, monkeypatch, tmp_path, steps, life=900) == ([], [])
    done = {1: BOOT + "test_target kernel taint mask: 12288\n"}
    assert _watch(ttpy, monkeypatch, tmp_path / "b", done, life=900) == ([], [])


def test_watcher_wedge_also_gets_diagnostics(ttpy, monkeypatch, tmp_path):
    crash = BOOT + "[   12.000000] BUG: unable to handle page fault for address: ffffc90000123000\n"
    events, wedge = _watch(ttpy, monkeypatch, tmp_path, {1: crash}, stall=0)
    assert [e[0] for e in events] == ["diag", "stop"] and wedge[0].startswith("guest wedged after crash")


def test_qmp_socket_is_removed_after_the_run(ttpy, monkeypatch, tmp_path):
    run = tmp_path / "1"
    run.mkdir()
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(run / "qmp.sock"))
    s.close()
    monkeypatch.setattr(ttpy, "latest_results", lambda: run)
    ttpy._remove_qmp_socket(tmp_path / "0")
    assert not (run / "qmp.sock").exists()
    ttpy._remove_qmp_socket(tmp_path / "0")     # nothing there: no error
