"""
Send a few web requests to the firmware and record what each one causes.

The database plugins already record every system call, process start and exit.
This plugin adds the three things they do not have:

- ``Payload`` rows: the bytes that crossed sockets and pipes and the bytes
  written to files, with the process and guest time of the call. They are what
  ties two processes together (same pipe, same message).
- ``FileCopy`` rows: a file's contents before its first change in a scenario
  and at the end of it, plus the kernel's hostname.
- ``Mark`` rows: when each scenario started and ended.

After each scenario, outside the recorded time, it also has the router's own
``nft`` list the firewall rules the kernel holds.

report.py turns the database into the page.
"""

import http.client
import json
import posixpath
import re
import threading
import time
from typing import Optional

from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from penguin import Plugin, plugins
from pengutils.events import Event

MAX_PAYLOAD = 65536
MAX_FILE = 262144
QUIET = 12           # seconds without a new process before a scenario starts
WINDOW = 25          # seconds recorded for each scenario
KERNEL_FILES = ("/proc/sys/kernel/hostname",)
O_ACCMODE, O_CREAT, O_TRUNC = 0o3, 0o100, 0o1000
MSG_PEEK = 2
MARK_URL = "/one-click-mark"    # a page that does not exist
RULES = "/tmp/one-click.rules"


class Payload(Event):
    __tablename__ = "payload"
    id: Mapped[int] = mapped_column(ForeignKey("event.id"), primary_key=True)
    time_ns: Mapped[int]
    call: Mapped[str]
    out: Mapped[bool]
    fd: Mapped[int]
    fname: Mapped[str]
    size: Mapped[int]
    data: Mapped[bytes]
    __mapper_args__ = {"polymorphic_identity": "payload"}


class FileCopy(Event):
    __tablename__ = "file_copy"
    id: Mapped[int] = mapped_column(ForeignKey("event.id"), primary_key=True)
    scenario: Mapped[str]
    path: Mapped[str]
    after: Mapped[bool]
    data: Mapped[Optional[bytes]]
    __mapper_args__ = {"polymorphic_identity": "file_copy"}


class Mark(Event):
    __tablename__ = "mark"
    id: Mapped[int] = mapped_column(ForeignKey("event.id"), primary_key=True)
    scenario: Mapped[str]
    start: Mapped[bool]
    time_ns: Mapped[int]
    info: Mapped[str]
    __mapper_args__ = {"polymorphic_identity": "mark"}


class OneClick(Plugin):
    def __init__(self):
        self.DB = plugins.DB
        self.pending = None          # the mark to take when MARK_URL arrives
        self.scenario = None
        self.copied = set()
        self.last_exec = time.monotonic()
        self.web = None
        self.ptr = plugins.mem.ptr_size

        hook = plugins.syscalls.syscall
        for name in ("write", "pwrite64", "sendto"):
            hook(f"on_sys_{name}_return", read_only=True)(self.on_buf_out)
        hook("on_sys_read_return", read_only=True)(self.on_buf_in)
        hook("on_sys_recvfrom_return", read_only=True)(self.on_recvfrom)
        for name in ("bind", "connect"):
            hook(f"on_sys_{name}_return", read_only=True)(self.on_address)
        hook("on_sys_writev_return", read_only=True)(self.on_writev)
        hook("on_sys_readv_return", read_only=True)(self.on_readv)
        hook("on_sys_sendmsg_return", read_only=True)(self.on_sendmsg)
        hook("on_sys_recvmsg_return", read_only=True)(self.on_recvmsg)
        hook("on_sys_openat_enter", read_only=True)(self.on_openat)
        hook("on_sys_renameat_enter", read_only=True)(self.on_renameat)
        hook("on_sys_renameat2_enter", read_only=True)(self.on_renameat)
        hook("on_sys_unlinkat_enter", read_only=True)(self.on_unlinkat)
        plugins.subscribe(plugins.Execs, "exec_event", self.on_exec)
        plugins.subscribe(plugins.VPN, "on_bind", self.on_bind)

    # ---- payloads ----

    def record(self, syscall, fd, out, data, size):
        name = (yield from plugins.OSI.get_fd_name(fd)) or "?"
        if not out and not name.startswith(("socket:", "pipe:")):
            return
        if callable(data):
            data = yield from data()
        self.DB.add_event(Payload, {
            "proc_id": int(syscall.tgid), "time_ns": int(syscall.time_ns),
            "procname": bytes(syscall.comm).split(b"\0")[0].decode("latin-1"),
            "call": syscall.name, "out": out, "fd": int(fd) & 0xFFFFFFFF, "fname": name,
            "size": size, "data": data})
        # Files are read as the current process sees them, and some daemons run
        # in a chroot. Whoever receives this URL (Penguin's network helper, then
        # the web server) sees the whole file system.
        if self.pending and not out and MARK_URL.encode() in data:
            yield from self.take_mark(syscall)

    def buf(self, syscall, fd, addr, out):
        n = int(syscall.retval)
        if n > 0:
            yield from self.record(
                syscall, fd, out, lambda: plugins.mem.read_bytes(addr, min(n, MAX_PAYLOAD)), n)

    def iov(self, syscall, fd, iov, count, out):
        n = int(syscall.retval)
        if n <= 0:
            return

        def gather():
            data = b""
            for i in range(min(int(count), 64)):
                base = yield from plugins.mem.read_ptr(iov + i * 2 * self.ptr)
                size = yield from plugins.mem.read_ptr(iov + (i * 2 + 1) * self.ptr)
                size = min(size, n - len(data), MAX_PAYLOAD - len(data))
                if size > 0:
                    data += yield from plugins.mem.read_bytes(base, size)
            return data
        yield from self.record(syscall, fd, out, gather, n)

    def msg(self, syscall, fd, msg, out):
        if int(syscall.retval) > 0:
            iov = yield from plugins.mem.read_ptr(msg + 2 * self.ptr)
            count = yield from plugins.mem.read_ptr(msg + 3 * self.ptr)
            yield from self.iov(syscall, fd, iov, count, out)

    def on_buf_out(self, regs, proto, syscall, fd, addr, *rest):
        yield from self.buf(syscall, fd, addr, True)

    def on_buf_in(self, regs, proto, syscall, fd, addr, *rest):
        yield from self.buf(syscall, fd, addr, False)

    def on_recvfrom(self, regs, proto, syscall, fd, addr, size, flags, *rest):
        if not int(flags) & MSG_PEEK:
            yield from self.buf(syscall, fd, addr, False)

    def on_address(self, regs, proto, syscall, fd, addr, length):
        yield from self.record(syscall, fd, True, lambda: plugins.mem.read_bytes(
            addr, min(int(length), 128)), 0)

    def on_writev(self, regs, proto, syscall, fd, iov, count):
        yield from self.iov(syscall, fd, iov, count, True)

    def on_readv(self, regs, proto, syscall, fd, iov, count):
        yield from self.iov(syscall, fd, iov, count, False)

    def on_sendmsg(self, regs, proto, syscall, fd, msg, flags):
        yield from self.msg(syscall, fd, msg, True)

    def on_recvmsg(self, regs, proto, syscall, fd, msg, flags):
        if not int(flags) & MSG_PEEK:
            yield from self.msg(syscall, fd, msg, False)

    # ---- file contents ----

    def copy(self, path, after):
        try:
            # not read_file(): it cannot tell an empty file from a missing one
            data = yield from plugins.fs.read_file_seq(path, size=MAX_FILE)
        except Exception:
            data = None
        self.DB.add_event(FileCopy, {"scenario": self.scenario, "path": path,
                                     "after": after, "data": data})

    def changing(self, dfd, path_ptr):
        """The process is about to change this file: keep what it has now."""
        if not self.scenario:
            return
        path = yield from plugins.mem.read_str(path_ptr)
        if not path:
            return
        if not path.startswith("/"):
            base = yield from plugins.OSI.get_fd_name(dfd)
            path = f"{base}/{path}"
        path = posixpath.normpath(path)
        if path in self.copied or path.startswith(("/dev/", "/proc/", "/sys/")):
            return
        self.copied.add(path)
        yield from self.copy(path, False)

    def on_openat(self, regs, proto, syscall, dfd, path, flags, mode):
        if int(flags) & (O_ACCMODE | O_CREAT | O_TRUNC):
            yield from self.changing(dfd, path)

    def on_renameat(self, regs, proto, syscall, olddfd, old, newdfd, new, *rest):
        yield from self.changing(olddfd, old)
        yield from self.changing(newdfd, new)

    def on_unlinkat(self, regs, proto, syscall, dfd, path, flag):
        yield from self.changing(dfd, path)

    # ---- marks ----

    def mark(self, scenario, what, info=None):
        """Ask for MARK_URL; the hook that sees it arrive does the rest.
        what: start, end, or rules (keep the listing `end` asked for)."""
        done = threading.Event()
        self.pending = (scenario, what, info, done)
        self.request("GET", MARK_URL)
        if not done.wait(30):
            raise RuntimeError(f"{scenario}: the guest did not take the mark")

    def take_mark(self, syscall):
        (scenario, what, info, done), self.pending = self.pending, None
        if what == "rules":
            rules = yield from plugins.fs.read_file_seq(RULES, size=MAX_FILE)
            self.DB.add_event(FileCopy, {"scenario": scenario, "path": "kernel firewall rules",
                                         "after": True, "data": rules})
            done.set()
            return
        start = what == "start"
        if start:
            self.scenario, self.copied = scenario, set()
        for path in list(KERNEL_FILES) + ([] if start else sorted(self.copied)):
            yield from self.copy(path, not start)
        if not start:
            self.scenario = None
        self.DB.add_event(Mark, {"scenario": scenario, "start": start,
                                 "time_ns": int(syscall.time_ns), "info": json.dumps(info)})
        if not start:
            yield from plugins.fs.exec_program(
                "/bin/sh", ["sh", "-c", f"/usr/sbin/nft -s list ruleset > {RULES}"])
        done.set()

    # ---- the person at the browser ----

    def on_exec(self, event):
        self.last_exec = time.monotonic()

    def on_bind(self, proto, guest_ip, guest_port, host_port, host_ip, procname):
        if proto == "tcp" and guest_port == 80 and not self.web:
            self.web = (host_ip, host_port)
            threading.Thread(target=self.browse, daemon=True).start()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(*self.web, timeout=120)
        conn.request(method, path, body, headers or {})
        r = conn.getresponse()
        text = r.read().decode("utf-8", "replace")
        conn.close()
        self.logger.info(f"{method} {path}: {r.status} {text[:200]!r}")
        return r, text

    def settle(self):
        while time.monotonic() - self.last_exec < QUIET:
            time.sleep(1)

    def browse(self):
        try:
            self.scenarios()
        except Exception:
            self.logger.exception("one_click: a request failed")
        self.plugins.request_shutdown(self, "one_click: finished")

    def play(self, name, title, method=None, path=None, body=None, headers=None):
        """Record one scenario: at most one web request, then WINDOW seconds."""
        self.settle()
        info = {"title": title, "method": method, "path": path, "body": body, "window": WINDOW}
        self.logger.info(f"scenario {name}")
        self.mark(name, "start", info)
        time.sleep(2)
        t = time.monotonic()
        if method:
            r, text = self.request(method, path, body, {**headers, "X-One-Click": name})
            info.update(status=r.status, reply=text[:2000])
        time.sleep(max(0, WINDOW - (time.monotonic() - t)))
        self.mark(name, "end", info)
        self.last_exec = time.monotonic()    # nft is starting
        self.settle()
        self.mark(name, "rules")

    def scenarios(self):
        self.settle()
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        r, _ = self.request("POST", "/cgi-bin/luci/", "luci_username=root&luci_password=", form)
        sid = re.search(r"sysauth\w*=([0-9a-f]{32})", r.getheader("Set-Cookie") or "").group(1)

        def ubus(*calls):
            """What LuCI's page sends: one POST holding a list of calls."""
            return json.dumps([{"jsonrpc": "2.0", "id": i, "method": "call",
                                "params": [sid, *call]} for i, call in enumerate(calls)])
        js = {"Content-Type": "application/json"}
        apply = ("uci", "apply", {"rollback": False})
        self.play("idle", "Nothing (control)")
        self.play("firewall", "Open TCP port 8443", "POST", "/ubus/", ubus(
            ("uci", "add", {"config": "firewall", "type": "rule", "values": {
                "name": "one-click", "src": "wan", "proto": "tcp", "dest_port": "8443",
                "target": "ACCEPT"}}), apply), js)
        self.play("hostname", "Rename the router", "POST", "/ubus/", ubus(
            ("uci", "set", {"config": "system", "section": "@system[0]",
                            "values": {"hostname": "one-click"}}), apply), js)
        self.play("login", "Fail to log in", "POST", "/cgi-bin/luci/",
                  "luci_username=admin&luci_password=admin", form)
