"""task_report: tasks.yaml from a small made-up kernel in host memory.

The kernel's structs, symbols and memory are built here for a word size and byte
order; the plugin reads them through dwarffi as it does in a run.
"""
import struct
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from dwarffi.dffi import DFFI

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN = str(REPO_ROOT / "pyplugins" / "analysis" / "task_report.py")
FLAGS_KTHREAD = 0x200000

STRUCTS = {
    "list_head": [("next", "*list_head"), ("prev", "*list_head")],
    "clocksource": [("mult", "u32"), ("shift", "u32")],
    "rq": [("clock", "u64")],
    "cfs_rq": [("rq", "*rq")],
    "sched_entity": [("sum_exec_runtime", "u64"), ("cfs_rq", "*cfs_rq")],
    "signal_struct": [("thread_head", "list_head")],
    "task_struct": [("state", "long"), ("flags", "u32"), ("exit_state", "u32"), ("pid", "u32"),
                    ("tgid", "u32"), ("on_cpu", "u32"), ("comm", "char16"), ("se", "sched_entity"),
                    ("tasks", "list_head"), ("thread_node", "list_head"), ("stack", "*list_head"),
                    ("signal", "*signal_struct"), ("real_parent", "*task_struct"),
                    ("files", "*files_struct")],
    "files_struct": [("fdt", "*fdtable")],
    "fdtable": [("max_fds", "u32"), ("fd", "*list_head")],
    "path": [("mnt", "*vfsmount"), ("dentry", "*dentry")],
    "file": [("f_path", "path"), ("f_inode", "*inode")],
    "inode": [("i_mode", "u32"), ("i_ino", "long")],
    "qstr": [("name", "*list_head")],
    "dentry": [("d_parent", "*dentry"), ("d_name", "qstr")],
    "vfsmount": [("mnt_root", "*dentry")],
    "mount": [("mnt_parent", "*mount"), ("mnt_mountpoint", "*dentry"), ("mnt", "vfsmount")],
}


class Kernel:
    """Guest memory, its struct layouts and its symbols."""

    def __init__(self, bits, endian, pt_regs):
        self.state = "__state" if bits == 64 else "state"       # renamed in 5.14
        self.word, self.endian = bits // 8, endian
        self.memory, self.symbols, self.types = {}, {}, {}
        self.brk = 0x80100000
        self.unreadable = set()
        structs = dict(STRUCTS, pt_regs=pt_regs)
        if bits == 64:
            structs["task_struct"] = [("__state", "u32")] + STRUCTS["task_struct"][1:]
        for name in structs:
            self._layout(name, structs)
        self.isf = {
            "metadata": {"format": "6.2.0"}, "enums": {}, "symbols": {},
            "base_types": {n: {"kind": "int", "size": s, "signed": False, "endian": endian}
                           for n, s in (("u8", 1), ("u32", 4), ("u64", 8), ("long", self.word),
                                        ("pointer", self.word))},
            "user_types": {n: {"kind": "struct", "size": size, "fields": {
                f: {"offset": off, "type": t} for f, (off, _size, t) in fields.items()}}
                for n, (size, fields) in self.types.items()},
        }

    def _layout(self, name, structs):
        if name in self.types:
            return
        offset, fields = 0, {}
        for field, kind in structs[name]:
            if kind[0] == "*":
                size, t = self.word, {"kind": "pointer", "subtype": {"kind": "struct", "name": kind[1:]}}
            elif kind == "char16":
                size, t = 16, {"kind": "array", "count": 16, "subtype": {"kind": "base", "name": "u8"}}
            elif kind.startswith("words"):
                count = int(kind[5:])
                size = count * self.word
                t = {"kind": "array", "count": count, "subtype": {"kind": "base", "name": "long"}}
            elif kind in structs:
                self._layout(kind, structs)
                size, t = self.types[kind][0], {"kind": "struct", "name": kind}
            else:
                size, t = {"u32": 4, "u64": 8, "long": self.word}[kind], {"kind": "base", "name": kind}
            align = 8 if size % 8 == 0 else 4
            offset = -(-offset // align) * align
            fields[field] = (offset, size, t)
            offset += size
        self.types[name] = (-(-offset // 8) * 8, fields)

    def alloc(self, size):
        addr, self.brk = self.brk, self.brk + -(-size // 64) * 64
        self.memory[addr] = bytearray(size)
        return addr

    def write(self, addr, data):
        base = max(b for b in self.memory if b <= addr)
        self.memory[base][addr - base:addr - base + len(data)] = data

    def write_word(self, addr, value):
        self.write(addr, (value & (1 << 8 * self.word) - 1).to_bytes(self.word, self.endian))

    def read(self, addr, size):
        base = max((b for b in self.memory if b <= addr), default=0)
        data = self.memory.get(base, b"")
        if addr in self.unreadable or addr - base >= len(data):
            raise ValueError(f"Memory read failed at {addr:x}")
        return bytes(data[addr - base:addr - base + size]).ljust(size, b"\0")

    def at(self, type_, *path):
        offset = 0
        for field in path:
            off, _size, t = self.types[type_][1][field]
            offset, type_ = offset + off, t.get("name")
        return offset

    def set(self, addr, type_, **values):
        for field, value in values.items():
            off, size, _t = self.types[type_][1][field]
            data = value if isinstance(value, bytes) else (value & (1 << 8 * size) - 1).to_bytes(size, self.endian)
            self.write(addr + off, data)
        return addr

    def new(self, type_, **values):
        return self.set(self.alloc(self.types[type_][0]), type_, **values)

    def link(self, head, nodes):
        """A circular list."""
        ring = [head, *nodes]
        for node, after in zip(ring, ring[1:] + ring[:1]):
            self.write_word(node, after)

    def string(self, text):
        addr = self.alloc(len(text) + 1)
        self.write(addr, text.encode())
        return addr

    # ---- tasks and files ----

    def build(self, processes):
        """``processes``: lists of threads, each a dict for task()."""
        leaders = []
        for threads in processes:
            signal = self.new("signal_struct")
            tasks = [self.task(signal=signal, tgid=threads[0]["pid"], **t) for t in threads]
            self.link(signal, [t + self.at("task_struct", "thread_node") for t in tasks])
            leaders.append(tasks[0])
        init = self.symbols["init_task"]
        self.link(init + self.at("task_struct", "tasks"),
                  [t + self.at("task_struct", "tasks") for t in leaders])
        return leaders

    def task(self, name="", state=0, cpu_ns=0, regs=None, files=(), **fields):
        fields[self.state] = state
        addr = self.new("task_struct", comm=name.encode(), real_parent=self.symbols["init_task"], **fields)
        self.set(addr + self.at("task_struct", "se"), "sched_entity", sum_exec_runtime=cpu_ns)
        if regs is not None:
            words, stack_size, pad = regs
            stack = self.alloc(stack_size)
            self.set(addr, "task_struct", stack=stack)
            for i, value in words.items():
                self.write_word(stack + stack_size - pad - self.types["pt_regs"][0] + i * self.word, value)
        table = self.alloc(8 * self.word)
        for fd, f in enumerate(files):
            self.write_word(table + fd * self.word, f)
        fdt = self.new("fdtable", max_fds=8, fd=table)
        return self.set(addr, "task_struct", files=self.new("files_struct", fdt=fdt))

    def dentry(self, name, parent=None):
        addr = self.new("dentry")
        self.set(addr + self.at("dentry", "d_name"), "qstr", name=self.string(name))
        return self.set(addr, "dentry", d_parent=parent or addr)

    def mount(self, root, on=None, parent=None):
        addr = self.new("mount")
        self.set(addr, "mount", mnt_parent=parent or addr, mnt_mountpoint=on or root)
        self.write_word(addr + self.at("mount", "mnt"), root)
        return addr

    def file(self, mount, dentry, mode=0o100644, ino=7):
        addr = self.new("file", f_inode=self.new("inode", i_mode=mode, i_ino=ino))
        self.set(addr, "path", mnt=mount + self.at("mount", "mnt"), dentry=dentry)
        return addr


class Panda:
    """The parts of QemuCompat the plugin uses, without a machine."""

    def __init__(self, arch, bits, endian):
        self.arch_name = arch
        self.arch_family = {"mipsel": "mips"}.get(arch, arch)
        self.bits, self.endianness = bits, endian
        self.lib = SimpleNamespace(qemu_get_cpu=lambda i: "cpu")
        self.running, self.pauses, self.env = True, 0, None

    def run_bounded(self, fn, timeout):
        fn()
        return True

    def run_paused(self, fn):
        self.pauses += 1
        return fn(self.running)

    def cpu_env(self, cpu):
        return self.env


ARCHES = {
    "x86_64": (64, "little", [("regs", "words21")]),
    "arm": (32, "little", [("uregs", "words18")]),
    "mips": (32, "big", [("pad", "words8"), ("regs", "words32"), ("cp0_status", "long"), ("hi", "long"),
                         ("lo", "long"), ("bad", "long"), ("cp0_cause", "long"), ("epc", "long")]),
    "aarch64": (64, "little", [("regs", "words34")]),
}
CALLS = {"x86_64": 0, "arm": 3, "mips": 4003, "aarch64": 63}     # read


@pytest.fixture
def guest(tmp_path, monkeypatch):
    def make(arch="x86_64"):
        bits, endian, pt_regs = ARCHES[arch]
        k = Kernel(bits, endian, pt_regs)
        k.symbols["init_task"] = k.new("task_struct")
        k.symbols["jiffies_64"] = k.alloc(8)
        k.symbols["clocksource_jiffies"] = k.new("clocksource", mult=4_000_000 << 8, shift=8)   # 250 Hz
        k.symbols["rq"] = k.new("rq")
        k.set(k.symbols["init_task"] + k.at("task_struct", "se"), "sched_entity",
              cfs_rq=k.new("cfs_rq", rq=k.symbols["rq"]))
        k.symbols["sys_call_table"] = table = k.alloc(512 * k.word)
        k.write_word(table + (CALLS[arch] % 4000) * k.word, 0x1234)
        ffi = DFFI([k.isf])
        names = {0x1234: "__x64_sys_read" if arch == "x86_64" else "SyS_read"}
        ffi.get_symbols_by_address = lambda a: [SimpleNamespace(name=names[a])] if a in names else []
        kffi = SimpleNamespace(
            ffi=ffi, sizeof=ffi.sizeof, get_function_address=k.symbols.get,
            read_type_panda=lambda cpu, addr, t: ffi.from_buffer(
                t, bytearray(k.read(addr, ffi.sizeof(t))), address=addr))
        mem = SimpleNamespace(read_bytes_panda=lambda cpu, addr, size: k.read(addr, size))
        lp = load_pyplugin(PLUGIN, outdir=tmp_path, doubles={"kffi": kffi, "mem": mem})
        lp.plugin.panda = Panda(arch, bits, endian)
        monkeypatch.setitem(type(lp.plugin).write.__globals__, "INTERVAL", 0)

        def report():
            lp.plugin.drain_before_unload()
            return yaml.safe_load((tmp_path / "tasks.yaml").read_text())
        return SimpleNamespace(k=k, plugin=lp.plugin, panda=lp.plugin.panda, report=report)
    return make


def user_regs(arch, fd, irq=False):
    """(saved registers, stack size, bytes above them) of a task in read(fd), or interrupted in user mode."""
    if arch == "x86_64":
        return {15: -1 if irq else 0, 14: fd, 17: 0x33}, 16384, 0
    if arch == "arm":
        return {7: 3, 16: 0x10, 17: -1 if irq else fd}, 8192, 8
    return {8 + 2: 4003, 8 + 4: fd, 40: 0x10, 44: 0 if irq else 8 << 2}, 8192, 32


def limits(guest, **values):
    type(guest.plugin).write.__globals__.update(values)


@pytest.mark.parametrize("arch", ["x86_64", "arm"])
def test_fields_of_a_waiting_process(guest, arch):
    g = guest(arch)
    root = g.k.dentry("/")
    dev = g.k.dentry("dev", root)
    rootfs = g.k.mount(root)
    devroot = g.k.dentry("/")
    devfs = g.k.mount(devroot, on=dev, parent=rootfs)
    tty = g.k.file(devfs, g.k.dentry("ttyS1", devroot), mode=0o020600)
    g.k.build([
        [dict(name="httpd", pid=80, state=1, cpu_ns=5_000_000, files=[0, tty], regs=user_regs(arch, 1)),
         dict(name="worker", pid=81, state=2, regs=user_regs(arch, 0, irq=True))],
        [dict(name="kswapd", pid=9, state=0x402, flags=FLAGS_KTHREAD)],
        [dict(name="gone", pid=90, exit_state=0x20)],
    ])
    report = g.report()
    assert report["incomplete"] is None and report["missing"] == {}
    assert report["tasks"] == [
        {"name": "httpd", "pid": 80, "tgid": 80, "parent": 0, "state": "sleeping", "cpu_ms": 0.0,
         "cpu_total_ms": 5.0, "syscall": "read", "file": "/dev/ttyS1"},
        {"name": "worker", "pid": 81, "tgid": 80, "parent": 0, "state": "uninterruptible",
         "cpu_ms": 0.0, "cpu_total_ms": 0.0},
        {"name": "gone", "pid": 90, "tgid": 90, "parent": 0, "state": "zombie", "cpu_ms": 0.0,
         "cpu_total_ms": 0.0},
        {"name": "kswapd", "pid": 9, "tgid": 9, "parent": 0, "state": "idle", "cpu_ms": 0.0,
         "cpu_total_ms": 0.0, "kernel": True},
    ]


@pytest.mark.parametrize("arch", ["x86_64", "arm", "mips"])
def test_a_process_interrupted_in_user_mode_is_in_no_call(guest, arch):
    g = guest(arch)
    g.k.build([[dict(name="spin", pid=5, state=0, on_cpu=1, regs=user_regs(arch, 0, irq=True))]])
    task, = g.report()["tasks"]
    assert task["state"] == "running" and task["on_cpu"] is True
    assert "syscall" not in task and "error" not in task


def test_big_endian_call_and_special_files(guest):
    g = guest("mips")
    root = g.k.dentry("/")
    mnt = g.k.mount(root)
    files = [g.k.file(mnt, g.k.dentry("TCP"), mode=0o140777, ino=33),
             g.k.file(mnt, g.k.dentry(""), mode=0o010600, ino=34),
             g.k.file(mnt, g.k.dentry("[eventpoll]"), mode=0o600)]
    g.k.build([[dict(name="a", pid=1, state=1, files=files, regs=user_regs("mips", 0))],
               [dict(name="b", pid=2, state=1, files=files, regs=user_regs("mips", 1))],
               [dict(name="c", pid=3, state=1, files=files, regs=user_regs("mips", 2))],
               [dict(name="d", pid=4, state=1, files=files, regs=user_regs("mips", 5))]])
    assert [(t["syscall"], t["file"]) for t in g.report()["tasks"]] == [
        ("read", "socket:[33] TCP"), ("read", "pipe:[34]"), ("read", "anon_inode:[eventpoll]"),
        ("read", "fd 5 (not open)")]


def test_architecture_without_a_register_layout_says_so(guest):
    g = guest("aarch64")
    g.k.build([[dict(name="init", pid=1, state=1)]])
    report = g.report()
    assert report["incomplete"] is None
    assert "aarch64" in report["missing"]["syscall, file"]
    assert report["tasks"][0]["state"] == "sleeping"


def test_cpu_time_between_the_samples(guest):
    g = guest()
    spin, _ = g.k.build([[dict(name="spin", pid=5, cpu_ns=10_000_000)], [dict(name="idle", pid=6, state=1)]])
    run_paused = g.panda.run_paused

    def between(fn):
        if g.panda.pauses:
            g.k.set(spin + g.k.at("task_struct", "se"), "sched_entity", sum_exec_runtime=510_000_000)
            g.k.write(g.k.symbols["jiffies_64"], struct.pack("<Q", 50))
            g.k.set(g.k.symbols["rq"], "rq", clock=512_000_000)
        return run_paused(fn)
    g.panda.run_paused = between
    report = g.report()
    assert [t["cpu_ms"] for t in report["tasks"]] == [500.0, 0.0]
    assert report["timer_ticks"] == 50 and report["sample_seconds"] is not None
    assert report["scheduler_clock_seconds"] == 0.512 and report["missing"] == {}


def test_nothing_slow_runs_between_the_samples(guest):
    """The symbol index holds up the guest's calls into Python."""
    g = guest()
    g.k.build([[dict(name="a", pid=1, state=1, regs=user_regs("x86_64", 0))]])
    lookup, pauses_at_lookup = g.plugin.kffi.ffi.get_symbols_by_address, []

    def count(addr):
        pauses_at_lookup.append(g.panda.pauses)
        return lookup(addr)
    g.plugin.kffi.ffi.get_symbols_by_address = count
    g.report()
    assert pauses_at_lookup[0] == 0 and 1 not in pauses_at_lookup


@pytest.mark.parametrize("ticks,clock_ms,spin_ms,stood_still", [
    (62, 0, 0, True),           # MIPS after a missed wrap
    (62, 90, 90, True),         # ... that came between the samples: some time is counted
    (62, 512, 512, False),      # ticks lost on a busy host, but a good clock
    (62, 512, 0, False),        # an idle guest
    (1, 0, 0, False),           # one tick can fall right after the first sample
    (0, 0, 0, False)])          # stuck with interrupts off
def test_a_scheduler_clock_that_stands_still(guest, ticks, clock_ms, spin_ms, stood_still):
    g = guest()
    spin, _ = g.k.build([[dict(name="spin", pid=5, on_cpu=1)], [dict(name="other", pid=6, state=1)]])
    run_paused = g.panda.run_paused

    def between(fn):
        if g.panda.pauses:
            g.k.write(g.k.symbols["jiffies_64"], struct.pack("<Q", ticks))
            g.k.set(g.k.symbols["rq"], "rq", clock=clock_ms * 1_000_000)
            g.k.set(spin + g.k.at("task_struct", "se"), "sched_entity", sum_exec_runtime=spin_ms * 1_000_000)
        return run_paused(fn)
    g.panda.run_paused = between
    report = g.report()
    assert [t["cpu_ms"] for t in report["tasks"]] == ([None, None] if stood_still else [spin_ms, 0.0])
    assert ("stood still" in report["missing"].get("cpu_ms", "")) == stood_still
    assert report["scheduler_clock_seconds"] == clock_ms / 1000


def test_a_kernel_whose_scheduler_clock_cannot_be_read(guest):
    g = guest()
    g.k.build([[dict(name="init", pid=1, state=1)]])
    del g.k.symbols["clocksource_jiffies"]
    report = g.report()
    assert report["incomplete"] is None and report["scheduler_clock_seconds"] is None
    assert report["tasks"][0]["cpu_ms"] == 0.0


def test_a_stopped_guest_is_read_once(guest):
    g = guest()
    g.k.build([[dict(name="init", pid=1, state=1)]])
    g.panda.running = False
    report = g.report()
    assert g.panda.pauses == 1
    assert "cpu_ms" in report["missing"] and report["tasks"][0]["cpu_ms"] is None


@pytest.mark.parametrize("kind", ["tasks", "threads"])
def test_a_looping_list_ends_the_walk_and_keeps_what_was_read(guest, kind):
    g = guest()
    leaders = g.k.build([[dict(name=f"p{i}", pid=i, state=1)] for i in range(1, 4)])
    node = g.k.at("task_struct", "tasks" if kind == "tasks" else "thread_node")
    g.k.write_word(leaders[1] + node, leaders[1] + node)
    report = g.report()
    assert "loops" in report["incomplete"]
    assert [t["name"] for t in report["tasks"]] == ["p1", "p2"]


def test_an_unreadable_task_ends_the_walk(guest):
    g = guest()
    leaders = g.k.build([[dict(name=f"p{i}", pid=i, state=1)] for i in range(1, 4)])
    g.k.unreadable.add(leaders[2])
    report = g.report()
    assert "Memory read failed" in report["incomplete"] and len(report["tasks"]) == 2


def test_the_walk_is_bounded_in_tasks_and_time(guest, monkeypatch):
    g = guest()
    g.k.build([[dict(name=f"p{i}", pid=i, state=1)] for i in range(1, 9)])
    monkeypatch.setitem(type(g.plugin).write.__globals__, "MAX_TASKS", 3)
    report = g.report()
    assert "more than 3 tasks" in report["incomplete"] and len(report["tasks"]) == 3
    monkeypatch.setitem(type(g.plugin).write.__globals__, "WALK_LIMIT", -1)
    assert "took more than" in g.report()["incomplete"]


def test_a_failure_is_reported_not_raised(guest):
    g = guest()

    def broken(fn):
        raise RuntimeError("the machine is not running")
    g.panda.run_paused = broken
    report = g.report()
    assert report["incomplete"] == "the machine is not running" and report["tasks"] == []


def test_giving_up_on_vcpus_that_do_not_pause(guest):
    g = guest()
    g.panda.run_bounded = lambda fn, timeout: False
    assert "gave up" in g.report()["incomplete"]


def test_user_mode_cpu_state_is_put_back(guest):
    """While the vCPU runs user code, kernel addresses do not translate."""
    g = guest("mips")
    g.k.build([[dict(name="spin", pid=5)]])
    g.panda.env = env = SimpleNamespace(hflags=0x1002)
    seen, read = [], g.plugin.mem.read_bytes_panda

    def checked(cpu, addr, size):
        if env.hflags & 3 == 2:
            raise ValueError("no permission")
        seen.append(env.hflags)
        return read(cpu, addr, size)
    g.plugin.mem.read_bytes_panda = checked
    report = g.report()
    assert report["incomplete"] is None and set(seen) == {0x1000}
    assert env.hflags == 0x1002


# ---- QemuCompat.run_paused and run_bounded ----

class Lib:
    """QEMU's side: records calls, with the BQL held or not."""

    def __init__(self, locked=False, stopped=False, in_vcpu=False):
        self.calls, self.stopped, self.in_vcpu = [], stopped, in_vcpu
        self.owner = threading.get_ident() if locked else None
        self.lock, self.notified = threading.Lock(), threading.Event()
        if locked:
            self.lock.acquire()

    def qemu_get_cpu(self, i):
        return "cpu"

    def cpu_is_stopped(self, cpu):
        return self.stopped

    def qemu_in_vcpu_thread(self):
        return self.in_vcpu

    def pause_all_vcpus(self):
        self.calls.append("pause")

    def resume_all_vcpus(self):
        self.calls.append("resume")

    def main_loop_wait(self, nonblocking):
        """Blocks without the BQL until it is notified."""
        self.calls.append("main_loop")
        self.bql_unlock()
        assert self.notified.wait(5)
        self.notified.clear()
        self.bql_lock_impl(b"", 0)

    def qemu_notify_event(self):
        self.notified.set()

    def bql_locked(self):
        return self.owner == threading.get_ident()

    def bql_lock_impl(self, file, line):
        assert self.lock.acquire(timeout=5)
        self.owner = threading.get_ident()

    def bql_unlock(self):
        self.owner = None
        self.lock.release()


def compat(lib):
    from pyplugins.compat.qemu_compat import QemuCompat
    q = QemuCompat.__new__(QemuCompat)
    q.lib, q.ffi = lib, SimpleNamespace(NULL=None)
    return q


def test_run_paused_always_resumes():
    lib = Lib()

    def fail(running):
        assert lib.bql_locked()
        raise ValueError("bad read")
    with pytest.raises(ValueError):
        compat(lib).run_paused(fail)
    assert lib.calls == ["pause", "resume"] and not lib.bql_locked()


def test_run_paused_leaves_a_stopped_guest_stopped():
    lib = Lib(stopped=True)
    assert compat(lib).run_paused(lambda running: running) is False
    assert lib.calls == []


def test_run_paused_without_a_machine():
    lib = Lib()
    lib.qemu_get_cpu = lambda i: None
    with pytest.raises(RuntimeError, match="not running"):
        compat(lib).run_paused(lambda running: None)


@pytest.mark.parametrize("locked", [False, True])
def test_run_bounded_gives_up_and_keeps_the_callers_lock(locked):
    lib, release = Lib(locked=locked), threading.Event()
    start = time.monotonic()
    assert compat(lib).run_bounded(release.wait, 0.1) is False
    release.set()
    assert time.monotonic() - start < 2 and lib.bql_locked() is locked


def test_run_bounded_turns_the_main_loop_when_it_holds_the_lock():
    """At pre-shutdown QEMU's main loop has returned; the helper needs the
    lock this thread holds, and the guest's timers need the main loop."""
    lib = Lib(locked=True)
    q, got = compat(lib), []
    assert q.run_bounded(lambda: q.run_paused(got.append), 5) is True
    assert got == [True] and "main_loop" in lib.calls


def test_run_bounded_raises_what_the_function_raised():
    def fail():
        raise KeyError("x")
    with pytest.raises(KeyError):
        compat(Lib()).run_bounded(fail, 5)
    with pytest.raises(RuntimeError, match="vCPU"):
        compat(Lib(in_vcpu=True)).run_bounded(fail, 5)
