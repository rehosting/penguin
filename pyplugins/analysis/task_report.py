"""
Task Report (task_report.py)
============================

Writes ``tasks.yaml`` at the end of a run: every guest task, its state, the
CPU time it used and, where possible, the system call and the file it waits
on. It answers "what is each process waiting for?".

The tasks are read from guest memory by the host, with the vCPUs paused. No
guest code runs, so the report also works when the guest kernel is stuck.

How it works
------------

- ``drain_before_unload`` runs once, before any plugin's ``uninit``, however
  the run ends. The guest is paused for one sample, runs for ``INTERVAL``
  seconds, and is paused for a second one. The difference is the CPU time.
- The kernel measures CPU time with its scheduler clock. If that stood still
  between the samples, the report says so instead of giving wrong times. On
  MIPS the clock is a 32-bit counter that wraps after 27 s, and the kernel
  timer that handles the wrap never starts (64-bit 6.13) or comes too late (a
  guest that gets less than half of its timer ticks, on a busy host).
- The walk follows ``init_task``'s task list and each process's thread list,
  with the struct layouts Penguin ships for its kernels.
- Everything is bounded: tasks per walk, seconds per walk, and seconds
  overall. A failure is logged and written to ``incomplete``.
- The system call comes from the registers the kernel saved when the task
  entered it. Where they are is known for x86_64 and for 32-bit ARM and MIPS
  (``_saved_syscall``); other architectures leave ``syscall`` and ``file`` out.

See docs/plugins.md for the fields.
"""

import re
import time
from contextlib import contextmanager
from os.path import join

from penguin import Plugin, plugins, yaml

INTERVAL = 0.5        # seconds the guest runs between the two samples
WALK_LIMIT = 1.0      # seconds one walk may take (the guest is paused)
TOTAL_LIMIT = 5.0     # seconds the whole report may hold up the shutdown
MAX_TASKS = 4096

PF_KTHREAD = 0x00200000
S_IFMT, S_IFSOCK, S_IFIFO = 0o170000, 0o140000, 0o010000
STATES = ((1, "sleeping"), (2, "uninterruptible"), (4, "stopped"), (8, "traced"))
TASK_IDLE = 0x402     # TASK_UNINTERRUPTIBLE | TASK_NOLOAD
EXIT_ZOMBIE = 0x20

# System calls whose first argument is the file they work on.
FD_CALLS = frozenset("""
    accept accept4 connect dup epoll_pwait epoll_pwait2 epoll_wait fallocate
    fcntl fcntl64 fdatasync flock fsync ftruncate ftruncate64 getdents
    getdents64 ioctl pread64 preadv preadv2 pwrite64 pwritev pwritev2 read
    readv recv recvfrom recvmmsg recvmsg send sendmmsg sendmsg sendto splice
    write writev
""".split())
SYSCALL_SYMBOL = re.compile(r"(?:__[a-z0-9]+_)?(?:sys|SyS)_(\w+)")

# On these architectures QEMU translates a kernel address with the vCPU's
# current rights, so it fails while the vCPU runs user code. (field, index,
# mask, value) of the CPU state that makes it kernel mode; put back before the
# guest runs on. ARM reads work in either mode.
KERNEL_MODE = {
    "x86_64": (("cr", 3, 0x1000, 0),),              # PTI: the kernel's page tables
    "mips": (("hflags", None, 0x3, 0),),
    "ppc": (("hflags", None, 1 << 29, 1 << 29), ("msr", None, 1 << 14, 0)),
    "riscv64": (("priv", None, 0x3, 1),),
    "loongarch64": (("CSR_CRMD", None, 0x3, 0),),
}


class TaskReport(Plugin):
    drain_first = True

    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.kffi = plugins.kffi
        self.mem = plugins.mem
        self.cpu = None
        self._tick_seconds = 0.0
        self._syscall_names = {}

    # ---- the report ----

    def drain_before_unload(self) -> None:
        self.write("tasks.yaml")

    def write(self, name: str) -> None:
        """Write a report of the guest's tasks now to ``name`` in the results
        folder. Not from a guest callback: the vCPU must be free to pause."""
        start = time.monotonic()
        # Each sample: (time, kernel timer ticks, {address: task}, problem, scheduler clock in ns)
        samples = []
        problem = None
        try:
            if not self.panda.run_bounded(lambda: self._sample_twice(samples, start + TOTAL_LIMIT),
                                          TOTAL_LIMIT):
                problem = f"gave up after {TOTAL_LIMIT:g} s"
        except Exception as e:
            problem = str(e) or repr(e)
        report = self._report(list(samples), problem)
        if report["incomplete"]:
            self.logger.warning(f"{name} is incomplete: {report['incomplete']}")
        with open(join(self.outdir, name), "w") as f:
            yaml.safe_dump(report, f, sort_keys=False, default_flow_style=None, width=1000)
        self.logger.debug(f"{len(report['tasks'])} tasks in {time.monotonic() - start:.3f}s")

    def _sample_twice(self, samples, deadline) -> None:
        def sample(was_running, last=False):
            # The caller may have given up while this waited for the vCPUs.
            if time.monotonic() < deadline:
                # The first of two samples is only for the CPU times.
                calls = self._layout_known() and (last or not was_running)
                with self._kernel_mode():
                    samples.append(self._sample(calls))
            return was_running

        if self._layout_known():
            # The first lookup of a symbol by address builds an index, which
            # takes up to a second and keeps every other Python thread
            # waiting. Not between the samples: a guest that calls into
            # Python then stands still, and a busy loop looks idle.
            self.kffi.ffi.get_symbols_by_address(0)
        if self.panda.run_paused(sample):
            time.sleep(INTERVAL)
            self.panda.run_paused(lambda running: sample(running, last=True))

    def _report(self, samples, problem) -> dict:
        missing = {}
        if not self._layout_known():
            missing["syscall, file"] = f"saved registers are not decoded on {self.panda.arch_name}"
        tasks, seconds, ticks, clock = [], None, None, None
        if samples:
            when, tick, found, walk_problem, clock_ns = samples[-1]
            problem = problem or walk_problem
            before = {}
            if len(samples) > 1:
                before = samples[0][2]
                seconds = round(when - samples[0][0], 3)
                ticks = tick - samples[0][1]
                if None not in (clock_ns, samples[0][4]):
                    clock = round((clock_ns - samples[0][4]) / 1e9, 3)
            else:
                missing["cpu_ms"] = "only one sample" + ("" if problem else ": the guest was already stopped")
            if found and not any("on_cpu" in t for t in found.values()):
                missing["on_cpu"] = "not recorded by this single-CPU kernel"
            for addr, task in found.items():
                old = before.get(addr)
                if old and old["pid"] == task["pid"]:
                    task["cpu_ms"] = round(task["cpu_total_ms"] - old["cpu_total_ms"], 3)
                elif len(samples) > 1 and not samples[0][3]:
                    task["cpu_ms"] = task["cpu_total_ms"]       # started in between
                if not task.get("on_cpu"):
                    task.pop("on_cpu", None)
                tasks.append(task)
            # Every tick updates the scheduler clock, so it must have moved on
            # by the time between the first and the last tick. All CPU times
            # are differences of this clock.
            if clock is not None and clock < (ticks - 1) * self._tick_seconds / 2:
                missing["cpu_ms"] = (f"the kernel's scheduler clock stood still: it advanced {clock:g} s "
                                     f"in {ticks} timer ticks")
                for task in tasks:
                    task["cpu_ms"] = None
            tasks.sort(key=lambda t: "kernel" in t)     # stable: firmware first
        return {
            "schema_version": 1,
            "arch": self.panda.arch_name,
            "incomplete": problem,
            "missing": missing,
            "sample_seconds": seconds,
            "timer_ticks": ticks,
            "scheduler_clock_seconds": clock,
            "tasks": tasks,
        }

    # ---- reading, with the vCPUs paused ----

    def _read(self, addr: int, type_: str):
        return self.kffi.read_type_panda(self.cpu, addr, type_)

    def _int(self, addr: int, size: int) -> int:
        return int.from_bytes(self.mem.read_bytes_panda(self.cpu, addr, size), self.panda.endianness)

    def _str(self, addr: int) -> str:
        """A string of at most 255 bytes that does not leave its page."""
        data = self.mem.read_bytes_panda(self.cpu, addr, min(255, 4096 - addr % 4096))
        return data.split(b"\0")[0].decode("utf-8", "replace")

    def _offset(self, type_: str, field: str) -> int:
        return self.kffi.ffi.get_type(type_).fields[field].offset

    @contextmanager
    def _kernel_mode(self):
        """Set ``self.cpu`` to a vCPU that can read kernel memory now."""
        self.cpu = self.panda.lib.qemu_get_cpu(0)
        init_task = self.kffi.get_function_address("init_task")
        if not init_task:
            raise RuntimeError("no init_task in the kernel's symbols")
        try:
            self._int(init_task, 4)
        except ValueError:
            changes = KERNEL_MODE.get(self.panda.arch_name) or KERNEL_MODE.get(self.panda.arch_family)
            if changes is None:
                raise
        else:
            yield
            return
        env = self.panda.cpu_env(self.cpu)
        saved = []
        try:
            for field, index, mask, value in changes:
                target, key = (env, field) if index is None else (getattr(env, field), index)
                get, put = (getattr, setattr) if index is None else (
                    lambda t, k: t[k], lambda t, k, v: t.__setitem__(k, v))
                old = get(target, key)
                saved.append((put, target, key, old))
                put(target, key, int(old) & ~mask | value)
            yield
        finally:
            for put, target, key, old in reversed(saved):
                put(target, key, old)

    def _sample(self, calls: bool):
        now = time.monotonic()
        ticks = self._int(self.kffi.get_function_address("jiffies_64"), 8)
        clock = self._scheduler_clock()
        found = {}
        problem = None
        try:
            self._walk(found, now + WALK_LIMIT, calls)
        except Exception as e:
            problem = f"the task list could not be read to its end: {e}"
        return now, ticks, found, problem, clock

    def _scheduler_clock(self) -> int | None:
        """The clock of CPU 0's run queue in ns; also sets the length of a tick.
        None if this kernel does not have it where Penguin's kernels do."""
        try:
            jiffies = self._read(self.kffi.get_function_address("clocksource_jiffies"), "clocksource")
            self._tick_seconds = (jiffies.mult >> jiffies.shift) / 1e9
            idle = self._read(self.kffi.get_function_address("init_task"), "task_struct")
            return self._read(self._read(idle.se.cfs_rq.address, "cfs_rq").rq.address, "rq").clock
        except Exception as e:
            self.logger.debug(f"no scheduler clock: {e!r}")
            return None

    def _walk(self, found: dict, deadline: float, calls: bool) -> None:
        """Every thread of every process on ``init_task``'s list."""
        def entries(head, first, offset):
            node, seen = first, set()
            while node != head:
                if node in seen:
                    raise RuntimeError("a list loops")
                if len(found) >= MAX_TASKS:
                    raise RuntimeError(f"more than {MAX_TASKS} tasks")
                if time.monotonic() > deadline:
                    raise RuntimeError(f"it took more than {WALK_LIMIT:g} s")
                seen.add(node)
                task = self._read(node - offset, "task_struct")
                yield node - offset, task
                node = (task.tasks if offset == tasks_at else task.thread_node).next.address

        tasks_at = self._offset("task_struct", "tasks")
        threads_at = self._offset("task_struct", "thread_node")
        init = self.kffi.get_function_address("init_task")
        first = self._read(init, "task_struct").tasks.next.address
        for addr, leader in entries(init + tasks_at, first, tasks_at):
            found[addr] = self._task(addr, leader, calls)
            signal = leader.signal.address
            first_thread = self._read(signal, "signal_struct").thread_head.next.address
            head = signal + self._offset("signal_struct", "thread_head")
            for thread_addr, thread in entries(head, first_thread, threads_at):
                if thread_addr not in found:
                    found[thread_addr] = self._task(thread_addr, thread, calls)

    def _task(self, addr: int, t, calls: bool) -> dict:
        out = {
            "name": bytes(t.comm).split(b"\0")[0].decode("utf-8", "replace"),
            "pid": t.pid,
            "tgid": t.tgid,
            "parent": None,
            "state": self._state(addr, t),
            "cpu_ms": None,
            "cpu_total_ms": round(t.se.sum_exec_runtime / 1e6, 3),
        }
        on_cpu = getattr(t, "on_cpu", None)
        if on_cpu is not None:
            out["on_cpu"] = bool(on_cpu)
        if t.flags & PF_KTHREAD:
            out["kernel"] = True
        try:
            out["parent"] = self._read(t.real_parent.address, "task_struct").tgid
            if calls and "kernel" not in out and not t.exit_state:
                call = self._saved_syscall(t, out["state"])
                if call:
                    out["syscall"] = name = self._syscall_name(call[0])
                    if name in FD_CALLS:
                        out["file"] = self._file(t, call[1] & 0xFFFFFFFF)
        except Exception as e:
            out["error"] = str(e)
        return out

    def _state(self, addr: int, t) -> str:
        if t.exit_state:
            return "zombie" if t.exit_state & EXIT_ZOMBIE else "dead"
        if "__state" in self.kffi.ffi.get_type("task_struct").fields:   # since 5.14
            # dwarffi gives no attribute for a name that starts with "__"
            state = self._int(addr + self._offset("task_struct", "__state"), 4)
        else:
            state = t.state
        if state & TASK_IDLE == TASK_IDLE:
            return "idle"
        return next((name for bit, name in STATES if state & bit),
                    f"{state:#x}" if state else "running")

    # ---- the system call ----

    def _layout_known(self) -> bool:
        return self.panda.arch_name in ("x86_64", "arm", "mips", "mipsel")

    def _saved_syscall(self, t, state: str):
        """(number, first argument) of the system call the task is in, or None.
        The kernel saves a task's user registers at the top of its stack.
        Checks that what is there came from user mode, so that a wrong
        layout gives nothing rather than nonsense."""
        size = self.kffi.sizeof("pt_regs")
        word = self.panda.bits // 8

        def words(top):
            data = self.mem.read_bytes_panda(self.cpu, t.stack.address + top - size, size)
            return [int.from_bytes(data[i:i + word], self.panda.endianness)
                    for i in range(0, size, word)]

        arch = self.panda.arch_name
        if arch == "x86_64":
            regs = words(16384)
            number, cs = regs[15], regs[17] & 0xFFFF
            # 0x33: 64-bit user code. An interrupt or fault saves -1 or -vector.
            return (number, regs[14]) if cs == 0x33 and number < 1 << 31 else None
        if arch == "arm":
            regs = words(8192 - 8)
            # An interrupt or fault saves -1 as the original r0, but so does
            # wait4(-1): only a running task can have been interrupted.
            if regs[16] & 0x1F != 0x10 or (regs[17] == 0xFFFFFFFF and state != "sleeping"):
                return None
            return regs[7], regs[17]
        regs = words(8192 - 32)
        gpr, status, cause = (self._offset("pt_regs", f) // word
                              for f in ("regs", "cp0_status", "cp0_cause"))
        if regs[status] & 0x18 != 0x10 or (regs[cause] >> 2) & 0x1F != 8:
            return None
        return regs[gpr + 2], regs[gpr + 4]

    def _syscall_name(self, number: int) -> str:
        """The name of the function the kernel's own table has for it."""
        if number not in self._syscall_names:
            name = str(number)
            table = self.kffi.get_function_address("sys_call_table")
            index = number - (4000 if self.panda.arch_family == "mips" else 0)
            if table and 0 <= index < 1024:
                word = self.panda.bits // 8
                func = self._int(table + index * word, word)
                for sym in self.kffi.ffi.get_symbols_by_address(func):
                    if m := SYSCALL_SYMBOL.fullmatch(sym.name):
                        name = m[1]
                        break
            self._syscall_names[number] = name
        return self._syscall_names[number]

    # ---- the file ----

    def _file(self, t, fd: int) -> str:
        """The path of the task's open file ``fd``, as in /proc/<pid>/fd."""
        fdt = self._read(self._read(t.files.address, "files_struct").fdt.address, "fdtable")
        if fd >= fdt.max_fds:
            return f"fd {fd} (not open)"
        word = self.panda.bits // 8
        addr = self._int(fdt.fd.address + fd * word, word)
        if not addr:
            return f"fd {fd} (not open)"
        file = self._read(addr, "file")
        inode = self._read(file.f_inode.address, "inode")
        dentry = self._read(file.f_path.dentry.address, "dentry")
        name = self._str(dentry.d_name.name.address)
        kind = inode.i_mode & S_IFMT
        if kind == S_IFSOCK:
            return f"socket:[{inode.i_ino}] {name}".rstrip()
        if dentry.d_parent.address == file.f_path.dentry.address and name != "/":
            # A file with no place in any directory: a pipe, epoll, ...
            return f"pipe:[{inode.i_ino}]" if kind == S_IFIFO else f"anon_inode:{name}"
        return self._path(file.f_path)

    def _path(self, path) -> str:
        """Walk up from ``path``, crossing mount points, to the root."""
        dentry = path.dentry.address
        mount_addr = path.mnt.address - self._offset("mount", "mnt")
        parts = []
        for _ in range(64):
            d = self._read(dentry, "dentry")
            mount = self._read(mount_addr, "mount")
            if d.d_parent.address == dentry or dentry == mount.mnt.mnt_root.address:
                if mount.mnt_parent.address == mount_addr:
                    break
                dentry = mount.mnt_mountpoint.address
                mount_addr = mount.mnt_parent.address
                continue
            parts.append(self._str(d.d_name.name.address))
            dentry = d.d_parent.address
        return "/" + "/".join(reversed(parts))
