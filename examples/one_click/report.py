#!/usr/bin/env python3
"""
Turn a run's plugins.db into one HTML page: what each web request caused.

    python3 report.py projects/openwrt/results/latest -o index.html

How a cause is followed. Every process has a current cause, or none. The web
server gets one when it reads the request. From there:

- a child process starts with the cause its parent had at that moment;
- whoever reads bytes from a pipe or socket gets the cause of whoever wrote
  those bytes (matched by position in the stream);
- a parent that collects a finished child gets the child's cause;
- a process that is sent a signal gets the sender's cause;
- a process that was running before the click loses its cause when it goes back
  to waiting for events, so unrelated work it does later is not counted.

All of that is read from recorded system calls. One link is a guess: a process
that handled one of these messages wakes from its own timer soon after, and
then starts a child or sends a message. A timer lives inside the process, so no
call ties the two together. The link is made only if the process did no such
thing in the idle recording, and it is marked as inferred, unless what it then
sends contains a token (16 characters or more) from the request itself.
"""

import argparse
import ast
import bisect
import difflib
import json
import os
import re
import sqlite3
import struct
from collections import Counter, defaultdict

POLL = {"epoll_pwait", "epoll_pwait2", "epoll_wait", "ppoll", "poll", "pselect6", "select", "_newselect"}
FORK = {"clone", "clone3", "fork", "vfork"}
BROKER = "ubusd"             # passes messages on between the others
TIMER_MAX = 5 * 10**9        # longest wait an inferred timer link may span
AF_NETLINK, NETFILTER = 16, 12
QUOTED = re.compile(r'\("((?:[^"\\]|\\.)*)"\)')


# ---- reading ubus (OpenWrt's message bus) ----

UBUS = ["hello", "status", "data", "ping", "lookup", "invoke", "add object", "remove object",
        "subscribe", "unsubscribe", "notify", "monitor"]
STATUS, OBJPATH, OBJID, METHOD, DATA = 1, 2, 3, 4, 7


def blob_attrs(b):
    """[(id, extended, value)] of a run of blob attributes."""
    out = []
    while len(b) >= 4:
        head, = struct.unpack(">I", b[:4])
        size = head & 0xFFFFFF
        if size < 4 or size > len(b):
            break
        out.append(((head >> 24) & 0x7F, head >> 31, b[4:size]))
        b = b[(size + 3) & ~3:]
    return out


def blobmsg(b, array=False):
    out = [] if array else {}
    for kind, ext, v in blob_attrs(b):
        name = ""
        if ext and len(v) >= 2:
            n, = struct.unpack(">H", v[:2])
            name = v[2:2 + n].decode("utf-8", "replace")
            v = v[(2 + n + 1 + 3) & ~3:]
        if kind in (1, 2):
            v = blobmsg(v, kind == 1)
        elif kind == 3:
            v = v.rstrip(b"\0").decode("utf-8", "replace")
        elif kind == 7:
            v = bool(v[:1] != b"\0")
        elif kind in (4, 5, 6):
            v = int.from_bytes(v, "big", signed=True)
        else:
            v = None
        if array:
            out.append(v)
        else:
            out[name] = v
    return out


def ubus_messages(data):
    """[(type name, {attribute: value})] in one write."""
    out = []
    while len(data) >= 12:
        version, kind = data[0], data[1]
        size, = struct.unpack(">I", data[8:12])
        size &= 0xFFFFFF
        if version or kind >= len(UBUS) or size < 4 or size > len(data) - 8:
            return out
        out.append((UBUS[kind], {i: v for i, _, v in blob_attrs(data[12:8 + size])}))
        data = data[8 + size:]
    return out


# ---- reading netlink (how programs change the kernel's network state) ----

NFT = {0: "table", 3: "chain", 6: "rule", 9: "set", 12: "set element", 18: "object", 22: "flowtable"}
NFT_DEL = {2: "table", 5: "chain", 8: "old rules", 11: "set", 14: "set element", 20: "object", 24: "flowtable"}
ROUTE = {16: "network interface set", 17: "network interface removed", 20: "address added",
         21: "address removed", 24: "route added", 25: "route removed", 28: "neighbour added",
         29: "neighbour removed", 32: "routing rule added", 33: "routing rule removed"}


def netlink_changes(data, proto):
    """Counter of the state-changing requests in one send."""
    out = Counter()
    while len(data) >= 16:
        size, kind = struct.unpack("<IH", data[:6])
        if size < 16 or size > len(data):
            break
        if proto == NETFILTER and kind >> 8 == 10:
            if kind & 255 in NFT:
                out[f"{NFT[kind & 255]} added"] += 1
            elif kind & 255 in NFT_DEL:
                out[f"{NFT_DEL[kind & 255]} removed"] += 1
        elif proto == 0 and kind in ROUTE:
            out[ROUTE[kind]] += 1
        data = data[(size + 3) & ~3:]
    return out


def netlink_error(data):
    """The first errno the kernel answered with, or 0."""
    while len(data) >= 20:
        size, kind = struct.unpack("<IH", data[:6])
        if kind == 2:
            err, = struct.unpack("<i", data[16:20])
            if err:
                return -err
        if size < 16:
            break
        data = data[(size + 3) & ~3:]
    return 0


def sockaddr(b):
    if len(b) < 2:
        return None
    family, = struct.unpack("<H", b[:2])
    if family == 1:
        return "unix " + b[2:].split(b"\0")[0].decode("latin-1") if b[2:3] != b"\0" else None
    if family == 2 and len(b) >= 8:
        return "%d.%d.%d.%d:%d" % (*b[4:8], struct.unpack(">H", b[2:4])[0])
    if family == 10 and len(b) >= 24:
        groups = struct.unpack(">8H", b[8:24])
        host = "::" if not any(groups) else ":".join(f"{g:x}" for g in groups)
        return "[%s]:%d" % (host, struct.unpack(">H", b[2:4])[0])
    return None


# ---- the recording ----

def text(b, limit=20000):
    return b[:limit].decode("utf-8", "replace")


def quoted(rep):
    """The string inside a syscall row's argument, unescaped."""
    m = QUOTED.search(rep or "")
    if not m:
        return None
    return m.group(1).encode("latin-1", "backslashreplace").decode("unicode_escape", "replace")


class Run:
    def __init__(self, path):
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        self.db = db
        self.calls = db.execute(
            "SELECT e.proc_id pid, s.* FROM syscall s JOIN event e USING (id) ORDER BY s.time_ns, s.id"
        ).fetchall()
        self.times = [r["time_ns"] for r in self.calls]
        self.payloads = [dict(r) for r in db.execute(
            "SELECT e.proc_id pid, p.* FROM payload p JOIN event e USING (id) ORDER BY p.time_ns, p.id")]
        self.payload_at = {(p["pid"], p["time_ns"]): p for p in self.payloads}
        self.marks = defaultdict(dict)
        for r in db.execute("SELECT * FROM mark ORDER BY id"):
            self.marks[r["scenario"]][bool(r["start"])] = (r["time_ns"], json.loads(r["info"]))
        self.rulesets = {r["scenario"]: r["data"] for r in db.execute(
            "SELECT scenario, data FROM file_copy WHERE path = 'kernel firewall rules'")}
        self.first_seen = {}
        self.netlink = defaultdict(list)     # (pid, fd) -> [(time, protocol)]
        for r in self.calls:
            self.first_seen.setdefault(r["pid"], r["time_ns"])
            if r["name"] == "sys_socket" and r["retno"] >= 0:
                self.netlink[r["pid"], r["retno"]].append(
                    (r["time_ns"], r["arg2"] if r["arg0"] == AF_NETLINK else None))
        self.signals = {r["pid"]: r["reason"] for r in db.execute("SELECT pid, reason FROM proc_exit")}
        self.objects = {}                    # ubus object id -> name
        self.triggers = {}                   # command -> the rule that makes procd run it
        self._streams()
        for p in self.payloads:
            for kind, a in (ubus_messages(p["data"]) if p["out"] else []):
                if kind == "data" and OBJPATH in a and OBJID in a:
                    self.objects[a[OBJID]] = text(a[OBJPATH].rstrip(b"\0"))
                elif kind == "invoke" and a.get(METHOD, b"").rstrip(b"\0") in (b"set", b"add"):
                    for t in blobmsg(a.get(DATA, b"")).get("triggers") or []:
                        self._trigger(p["time_ns"], t)

    def _trigger(self, when, t):
        """[event, ["if", ["eq", "package", name], ["run_script", *command]], delay]"""
        try:
            event, (word, test, run) = t[0], t[1]
            if word == "if" and run[0] == "run_script":
                self.triggers.setdefault(tuple(run[1:]), []).append(
                    {"t": when, "event": event, "test": test, "delay": t[2] if len(t) > 2 else None})
        except (IndexError, TypeError, ValueError):
            pass                             # some other kind of trigger

    def window(self, a, b):
        return self.calls[bisect.bisect_left(self.times, a):bisect.bisect_right(self.times, b)]

    def netlink_proto(self, pid, fd, t):
        proto = None
        for when, p in self.netlink.get((pid, fd), []):
            if when <= t:
                proto = p
        return proto

    def _streams(self):
        """For each read, find the writes its bytes came from: p["src"]."""
        ins, outs = defaultdict(list), defaultdict(list)
        for p in self.payloads:
            if p["call"] in ("bind", "connect"):
                continue
            side = outs if p["out"] else ins
            if p["fname"].startswith(("socket:", "pipe:")):
                p["at"] = side[p["fname"]][-1]["at"] + side[p["fname"]][-1]["size"] if side[p["fname"]] else 0
                side[p["fname"]].append(p)
        whole = {}

        def stream(side, name):
            if (id(side), name) not in whole:
                whole[id(side), name] = b"".join(p["data"] for p in side[name])[:65536]
            return whole[id(side), name]

        def fits(a, b):
            n = min(len(a), len(b))
            return n if n and a[:n] == b[:n] else 0

        # The two ends of a connection: what one end was sent is what the other read.
        peers = {name: name for name in ins if name.startswith("pipe:")}
        socks = [n for n in ins if n.startswith("socket:")]
        by_head = defaultdict(list)
        for n in outs:
            if n.startswith("socket:"):
                by_head[stream(outs, n)[:8]].append(n)
        for n in socks:
            got = stream(ins, n)
            best = max(((fits(got, stream(outs, m)), fits(stream(outs, n), stream(ins, m)) if n in outs else 0, m)
                        for m in by_head.get(got[:8], ()) if m != n
                        and len(stream(outs, m)) >= len(got)), default=None)
            if best and best[0] >= 12:
                peers[n] = best[2]
        for n, m in peers.items():
            writes, i = outs.get(m, []), 0
            for p in ins[n]:
                while i < len(writes) and writes[i]["at"] + writes[i]["size"] <= p["at"]:
                    i += 1
                j, src = i, []
                while j < len(writes) and writes[j]["at"] < p["at"] + p["size"]:
                    src.append(writes[j])
                    j += 1
                p["src"] = src
        # Datagrams have no peer: take the latest send of the same bytes.
        recent = defaultdict(list)
        for p in self.payloads:
            if not p["fname"].startswith("socket:") or p["call"] in ("bind", "connect"):
                continue
            if p["out"]:
                recent[p["data"]].append(p)
            elif not p.get("src") and p["size"] >= 12:
                p["src"] = [q for q in recent[p["data"]]
                            if q["fname"] != p["fname"] and p["time_ns"] - q["time_ns"] < 2 * 10**9][-1:]


# ---- following the cause ----

class Cause:
    """Why a process did something: `src` handed it over at time `t`."""

    def __init__(self, kind, src, t, up, note="", proven=True):
        self.kind, self.src, self.t, self.up, self.note, self.proven = kind, src, t, up, note, proven


class Proc:
    def __init__(self, pid):
        self.pid, self.parent, self.argv, self.comm = pid, None, [], ""
        self.start = self.end = self.exit = None
        self.born = False            # started inside the window
        self.first = None            # first cause
        self.active, self.files, self.kernel, self.messages = [], {}, [], []
        self.calls = self.caused = 0
        self.kills, self.stdin, self.replies, self.syslog, self.opened = [], [], [], [], {}


class Scenario:
    def __init__(self, run, name, habits=frozenset()):
        self.run, self.name, self.habits = run, name, habits
        self.begin, _ = run.marks[name][True]
        self.finish, self.info = run.marks[name][False]
        self.procs, self.cur, self.base = {}, {}, {}
        self.polled, self.timer, self.signalled = set(), {}, {}
        self.t0 = self.seed = None
        self.sent = {}               # payload id -> cause when it was written
        self.timer_ok = set()
        self.timer_acts = set()      # (pid, "fork" or "send") done on a timer
        self.guesses = []
        self.tokens = set(re.findall(rb"[A-Za-z0-9_-]{16,}", (self.info.get("body") or "").encode()))
        self.follow()

    def proc(self, r):
        p = self.procs.get(r["pid"])
        if not p:
            p = self.procs[r["pid"]] = Proc(r["pid"])
        return p

    def give(self, pid, cause):
        self.cur[pid] = cause
        p = self.procs.get(pid)
        if cause and p and not p.first:
            p.first = cause

    def birth(self, child, parent, t):
        if child in self.procs and self.procs[child].born:
            return
        c = self.procs[child] = Proc(child)
        c.born, c.parent, c.start = True, parent, t
        up = self.cur.get(parent)
        if up:
            cause = Cause("child", parent, t, up)
            self.base[child] = cause
            self.give(child, cause)

    def follow(self):
        rows = self.run.window(self.begin, self.finish)
        parent_of = {r["retno"]: r["pid"] for r in rows
                     if r["name"][4:] in FORK and r["retno"] > 0
                     and self.run.first_seen.get(r["retno"], 0) >= self.begin}
        accept = None
        marker = f"X-One-Click: {self.name}\r\n".encode()
        for r in rows:
            pid, t, call = r["pid"], r["time_ns"], r["name"][4:]
            if pid in parent_of and not (pid in self.procs and self.procs[pid].born):
                self.birth(pid, parent_of[pid], t)
            p = self.proc(r)
            p.comm = r["comm"] or p.comm
            p.calls += 1
            before, p.end = p.end or t, t
            pay = self.run.payload_at.get((pid, t))

            if pid in self.signalled:
                self.give(pid, self.signalled.pop(pid))
            elif call in POLL:
                self.polled.add(pid)
                self.cur[pid] = self.base.get(pid)
                self.timer_ok.discard(pid)
                waited = (t - before) / 1e6 + 1
                if r["retno"] == 0 or call.startswith("epoll") and 0 <= r["arg3"] <= waited:
                    self.timer_ok.add(pid)       # a timer of its own may have run out
            if call == "wait4" and r["retno"] > 0:
                child = self.procs.get(r["retno"])
                last = self.cur.get(r["retno"]) or self.base.get(r["retno"])
                if child and last and pid not in self.base:
                    self.give(pid, Cause("ended", child.pid, t, last))
                    self.timer[pid] = self.cur[pid]
            if pay and not pay["out"]:
                if marker in pay["data"]:
                    self.seed = Cause("request", None, t, None)
                    self.t0 = accept if accept and accept <= t else t
                    self.give(pid, self.seed)
                    self.timer[pid] = self.seed
                    p.messages.append({"t": t, "text": "the request arrives"})
                else:
                    self.read(p, r, pay)
            if call in FORK and r["retno"] > 0:
                self.guess_timer(p, t, "fork")
                self.birth(r["retno"], pid, t)
            if call == "accept" and r["retno"] >= 0 or call == "accept4" and r["retno"] >= 0:
                accept = t

            if pay and pay["out"] and pay["size"]:
                self.guess_timer(p, t, "send")
            cause = self.cur.get(pid)
            if pay and pay["out"]:
                self.sent[pay["id"]] = cause
                if cause:
                    self.confirm_timer(p, t, pay["data"])
            if cause:
                p.caused += 1
                if p.active and t - p.active[-1][1] < 60 * 10**6:
                    p.active[-1][1] = t
                else:
                    p.active.append([t, t])
                self.touch(p, r, call, pay)
            if call in ("exit", "exit_group"):
                p.exit = r["arg0"]

    def guess_timer(self, p, t, act):
        if self.cur.get(p.pid) or p.pid not in self.timer_ok:
            return
        self.timer_acts.add((p.pid, act))
        last = self.timer.get(p.pid)
        if last and (p.pid, act) not in self.habits and t - last.t < TIMER_MAX:
            cause = Cause("timer", p.pid, t, last, f"{(t - last.t) / 1e9:.3g}", proven=False)
            self.guesses.append(cause)
            self.give(p.pid, cause)

    def confirm_timer(self, p, t, data):
        for c in self.guesses:
            if c.src == p.pid and not c.proven and t - c.t < 10**9 and any(k in data for k in self.tokens):
                c.proven = True

    def read(self, p, r, pay):
        src = pay.get("src") or []
        if any(w["pid"] != p.pid for w in src):
            self.timer_ok.discard(p.pid)
        if not src:
            return                       # from outside, or from the kernel
        for w in src:
            if w["id"] not in self.sent and w["time_ns"] >= self.begin:
                self.sent[w["id"]] = self.cur.get(w["pid"])   # its write had not returned yet
        causes = [(w, self.sent.get(w["id"])) for w in src]
        good = [(w, c) for w, c in causes if c]
        if good:
            w, c = good[-1]
            if w["pid"] == p.pid:
                self.give(p.pid, c)
                return
            cause = Cause("message", w["pid"], r["time_ns"], c)
            self.give(p.pid, cause)
            if p.pid not in self.base:
                self.timer[p.pid] = cause
        elif src[-1]["pid"] != p.pid and (p.pid not in self.base or p.pid in self.polled):
            self.cur[p.pid] = None       # someone else's message

    # ---- what a process did because of the click ----

    def file(self, p, path):
        return p.files.setdefault(path, {"path": path, "how": set(), "wrote": 0, "text": ""})

    def touch(self, p, r, call, pay):
        t = r["time_ns"]
        if call == "execve" or call == "execveat":
            argv = re.search(r"\((\[.*\])\)$", r["arg1_repr"] or "", re.S)
            try:
                argv = [a if isinstance(a, str) else "..." for a in ast.literal_eval(argv.group(1))]
            except (AttributeError, SyntaxError, ValueError):
                argv = [quoted(r["arg0_repr"]) or "?"]
            if not p.argv or p.argv[-1]["argv"] != argv:
                p.argv.append({"t": t, "argv": argv})
        elif call in ("openat", "open") and r["retno"] >= 0:
            i = 1 if call == "openat" else 0
            path = self.path(r, i)
            flags = r[f"arg{i + 1}"]
            if path and not path.startswith("/dev/"):
                p.opened[r["retno"]] = path
                self.file(p, path)["how"].add("write" if flags & 3 or flags & 0o1000 else "read")
        elif call in ("renameat", "renameat2") and r["retno"] == 0:
            self.file(p, self.path(r, 1))["how"].add("moved away")
            self.file(p, self.path(r, 3))["how"].add("replace")
        elif call == "unlinkat" and r["retno"] == 0:
            self.file(p, self.path(r, 1))["how"].add("delete")
        elif call == "kill" and r["retno"] == 0 and r["arg0"] > 0 and r["arg1"]:
            p.kills.append({"t": t, "pid": r["arg0"], "signal": r["arg1"]})
            self.signalled[r["arg0"]] = Cause("signal", p.pid, t, self.cur[p.pid], note=str(r["arg1"]))
        if not pay:
            return
        if call == "bind":
            addr = sockaddr(pay["data"])
            if r["retno"] == 0 and addr:
                p.kernel.append({"t": t, "kind": "port", "text": f"bound to {addr}"})
        elif pay["out"] and pay["fname"].startswith("/"):
            # the name it was opened by: the descriptor's has symbolic links resolved
            path = p.opened.get(pay["fd"], "")
            path = path if os.path.basename(path) == os.path.basename(pay["fname"]) else pay["fname"]
            if path.startswith("/dev/"):
                return
            f = self.file(p, path)
            f["how"].add("write")
            f["wrote"] += pay["size"]
            if len(f["text"]) < 4000:
                f["text"] += text(pay["data"], 4000)
            if pay["fname"].startswith(("/proc/sys/", "/sys/")):
                p.kernel.append({"t": t, "kind": "sysctl",
                                 "text": f"{pay['fname']} set to {text(pay['data'], 200).strip()!r}"})
        elif pay["fname"].startswith("socket:") and call != "connect":
            proto = self.run.netlink_proto(p.pid, pay["fd"], t)
            if proto is not None:
                if pay["out"]:
                    done = netlink_changes(pay["data"], proto)
                    if done:
                        p.kernel.append({"t": t, "kind": "netlink", "proto": proto, "counts": dict(done),
                                         "error": 0, "text": ", ".join(f"{n} × {k}" for k, n in done.items())})
                elif p.kernel and p.kernel[-1]["kind"] == "netlink":
                    p.kernel[-1]["error"] = p.kernel[-1]["error"] or netlink_error(pay["data"])
            elif pay["out"]:
                self.message(p, t, pay)
        elif pay["fname"].startswith("pipe:") and not pay["out"] and pay["fd"] == 0:
            p.stdin.append(pay["data"])

    def path(self, r, i):
        path = quoted(r[f"arg{i}_repr"]) or ""
        if not path.startswith("/"):
            m = re.search(r"\((/.*)\)$", r[f"arg{i - 1}_repr"] or "") if i else None
            path = os.path.normpath(f"{m.group(1)}/{path}") if m else path
        return os.path.normpath(path) if path else "?"

    def message(self, p, t, pay):
        if pay["data"].startswith(b"HTTP/1.") or p.replies and pay["fname"] == p.replies[0]["sock"]:
            p.replies.append({"sock": pay["fname"], "data": pay["data"]})
            return
        m = re.match(rb"<(\d+)>", pay["data"])
        if m:
            p.syslog.append({"t": t, "text": text(pay["data"][m.end():], 500).strip()})
            return
        if p.comm == BROKER:
            return
        for kind, a in ubus_messages(pay["data"]):
            if kind not in ("invoke", "notify"):
                continue
            args = blobmsg(a.get(DATA, b""))
            args.pop("ubus_rpc_session", None)
            name = self.run.objects.get(a.get(OBJID), "")
            method = text(a.get(METHOD, b"").rstrip(b"\0"))
            p.messages.append({"t": t, "text": f"{name} {method}".strip(), "object": name, "method": method,
                               "args": args, "kind": kind})

    # ---- the page's data ----

    def sender(self, c):
        """The process behind a message: the bus only passes it on."""
        while c and c.kind == "message" and self.procs[c.src].comm == BROKER and c.up and c.up.kind == "message":
            c = c.up
            if self.procs.get(c.src) and self.procs[c.src].comm != BROKER:
                return c.src, True
        return (c.src if c else None), False

    def title(self, p):
        if not p.argv:
            return p.comm
        argv = p.argv[-1]["argv"]
        if len(p.argv) > 1 and p.argv[0]["argv"][0].startswith("/www"):
            argv = p.argv[0]["argv"]
        if argv[0].endswith("ash") or argv[0] in ("sh", "/bin/sh"):
            argv = argv[1:] or argv
        return " ".join(a if len(a) < 60 else a[:57] + "..." for a in argv)[:160]

    def data(self):
        caused = {pid: p for pid, p in self.procs.items() if p.first}
        copies = defaultdict(dict)
        for r in self.run.db.execute("SELECT * FROM file_copy WHERE scenario = ? AND path LIKE '/%' ORDER BY id", (self.name,)):
            copies[r["path"]][bool(r["after"])] = r["data"]
        files, other_files = [], []
        for path, c in sorted(copies.items()):
            before, after = c.get(False), c.get(True)
            if before == after or not (before or after) and "lock" in path:
                continue
            who = [p.pid for p in caused.values() if path in p.files and p.files[path]["how"] - {"read"}]
            entry = {"path": path, "by": who, "new": before is None, "gone": after is None,
                     "diff": diff(before, after), "settings": settings(before, after)}
            (files if who else other_files).append(entry)
        rules = self.rules(caused)

        for pid, p in caused.items():
            c = p.first
            src, via = self.sender(c) if c.kind == "message" else (c.src, False)
            p.up = p.parent if p.born else src
            p.via = via
        order, kids = [], defaultdict(list)
        for pid, p in sorted(caused.items(), key=lambda kv: kv[1].first.t):
            kids[p.up if p.up in caused and p.up != pid else None].append(pid)

        weight = {}

        def big(pid):
            """Worth its own row: it changed something, asked for something, or leads to one that did."""
            p = caused[pid]
            down = [big(k) for k in kids[pid]]
            changed = any(pid in f["by"] for f in files) or pid in rules
            weight[pid] = (not p.born or changed or p.kernel or p.kills or p.syslog
                           or any(m.get("kind") == "invoke" and m["method"] != "event" for m in p.messages)
                           or not caused.get(p.parent, p).born or any(down))
            return weight[pid]

        for root in kids[None]:
            big(root)

        def walk(pid, depth):
            order.append((pid, depth))
            for k in kids[pid]:
                walk(k, depth + 1)

        for root in kids[None]:
            walk(root, 0)
        t0 = self.t0 or self.begin

        def rel(t):
            return round((t - t0) / 1e9, 4)

        procs = []
        for pid, depth in order:
            p = caused[pid]
            c = p.first
            row = {
                "pid": pid, "depth": depth, "up": p.up if p.up in caused else None, "name": p.comm,
                "title": self.title(p), "argv": [a["argv"] for a in p.argv], "born": p.born,
                "big": bool(weight[pid]), "ppid": p.parent,
                "start": rel(p.start) if p.born else None, "end": rel(p.end), "exit": p.exit,
                "why": {"kind": c.kind if not p.born else "child", "src": p.up, "via": p.via, "t": rel(c.t),
                        "proven": c.proven},
                "active": [[rel(a), rel(b)] for a, b in p.active], "calls": p.caused, "all": p.calls,
                "files": [{"path": f["path"], "how": sorted(f["how"]), "wrote": f["wrote"],
                           "text": f["text"] if f["path"].startswith(("/proc", "/sys")) else ""}
                          for f in p.files.values()],
                "kernel": [{**k, "t": rel(k["t"])} for k in p.kernel],
                "messages": [{"t": rel(m["t"]), "text": m["text"], "kind": m.get("kind"), "args": m.get("args")} for m in p.messages],
                "syslog": [{**m, "t": rel(m["t"])} for m in p.syslog],
                "kills": [{**k, "t": rel(k["t"]), "name": self.procs[k["pid"]].comm if k["pid"] in self.procs
                           else "?"} for k in p.kills],
                "rules": rules.get(pid),
                "reply": text(b"".join(m["data"] for m in p.replies), 3000),
            }
            if p.born and p.argv and p.parent in caused and not caused[p.parent].born:
                row["why"]["rule"] = self.rule(p, caused, rel)
            if p.born and c.up and not c.up.proven:
                row["why"].update(proven=False, note=c.up.note)
            procs.append(row)
        background = Counter()
        for pid, p in self.procs.items():
            if p.calls - p.caused:
                background[p.comm] += p.calls - p.caused
        return {
            "id": self.name, **{k: self.info.get(k) for k in ("title", "method", "path", "body", "status", "reply")},
            "readBack": self.read_back(), "seconds": rel(self.finish), "procs": procs, "files": files, "otherFiles": other_files,
            "started": sum(p.born for p in caused.values()),
            "otherStarted": sum(p.born for pid, p in self.procs.items() if pid not in caused),
            "background": background.most_common(),
            "backgroundCalls": sum(background.values()), "calls": sum(p.caused for p in caused.values()),
            "relayed": sum(1 for q in self.run.payloads if q["id"] in self.sent and self.sent[q["id"]]
                           and self.procs[q["pid"]].comm == BROKER),
        }

    def read_back(self):
        """What the kernel's own list of firewall rules gained and lost since
        the scenario before, or None if it was not read."""
        names = list(self.run.marks)
        i = names.index(self.name)
        now, before = self.run.rulesets.get(self.name), self.run.rulesets.get(names[i - 1]) if i else None
        return diff(before, now) if now and before else None

    def rule(self, p, caused, rel):
        """The rule, registered with procd at boot, that asks for this command,
        and the latest message that matches it."""
        for rule in self.run.triggers.get(tuple(p.argv[0]["argv"]), ()):
            for m in sorted((m for q in caused.values() for m in q.messages if m.get("method") == "event"),
                            key=lambda m: -m["t"]):
                name = (m["args"].get("data") or {}).get("package")
                if rule["t"] < p.start and m["t"] < p.start and m["args"].get("type") == rule["event"] \
                        and name and f'"{name}"' in json.dumps(rule["test"]):
                    return {"event": rule["event"], "package": name, "delay": rule["delay"], "asked": rel(m["t"])}
        return None

    def rules(self, caused):
        """Processes that were fed a whole new state on stdin (nft -f): what
        differs from the last time the same command ran."""
        out = {}
        for pid, p in caused.items():
            argv = p.argv[-1]["argv"] if p.argv else []
            if argv[:2] != ["nft", "-f"] or not p.stdin:
                continue
            old = None
            for r in self.run.calls:
                if r["time_ns"] >= self.begin:
                    break
                if r["name"] == "sys_execve" and "['nft', '-f'" in (r["arg1_repr"] or ""):
                    old = r["pid"]
            before = b"".join(q["data"] for q in self.run.payloads
                              if q["pid"] == old and not q["out"] and q["fname"].startswith("pipe:"))
            now = b"".join(p.stdin)
            out[pid] = {"lines": now.count(b"\n"), "had": bool(before), "diff": diff(before, now)}
        return out


def settings(a, b):
    """The diff of a configuration file without comments, quotes and spacing,
    or [] if that is not much shorter than the plain one."""
    def lines(x):
        out = [re.sub(r"\s+", " ", re.sub("['\"]", "", n)).strip() for n in text(x, 200000).splitlines()]
        return "\n".join(n for n in out if n and not n.startswith("#")).encode()
    if not a or not b:
        return []
    short = diff(lines(a), lines(b))
    return short if len(short) * 2 < len(diff(a, b)) else []


def diff(a, b):
    a, b = (text(x or b"", 200000) for x in (a, b))
    if "\0" in a + b:
        return [["@", f"binary, {len(a)} to {len(b)} bytes"]]
    out = []
    for line in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "", "", "", "", 2, ""))[2:]:
        out.append([line[:1], line[1:] if line[0] != "@" else ""])
    return out[:400]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("results", help="a results directory of the run (or its plugins.db)")
    ap.add_argument("-o", "--output", default="index.html")
    ap.add_argument("--json", help="also write the page's data here")
    args = ap.parse_args()
    path = args.results if args.results.endswith(".db") else os.path.join(args.results, "plugins.db")
    run = Run(path)
    names = [n for n, m in run.marks.items() if len(m) == 2]
    control = Scenario(run, "idle")
    habits = control.timer_acts
    out = {"control": control.data(), "scenarios": [Scenario(run, n, habits).data()
                                                    for n in names if n != "idle"]}
    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=1)
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "page.html"), encoding="utf-8") as f:
        page = f.read()
    # < > & escaped: guest text cannot end the script element
    blob = json.dumps(out).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(page.replace("/*DATA*/null", blob))
    for s in out["scenarios"]:
        print(f"{s['id']}: {len(s['procs'])} processes involved, {s['started']} started, "
              f"{len(s['files'])} files changed")


if __name__ == "__main__":
    main()
