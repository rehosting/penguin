#!/usr/bin/env python3
"""Kernel console crash scanner for test_target.

    console_scan.py [--allow FILE] [--arch ARCH] [--kernel VER] [--taint-ok FLAGS]
                    [--warn-report-only] [--json] <console.log>...

test.py runs this on results/latest/console.log after every guest. The run
fails if the console holds any kernel crash or warning that the allowlist
(console_scan_allow.yaml) does not cover. It replaces per-test
``file_not_contains`` checks on console.log ("Oops", "WARNING:", ...): those
miss most of the ways a kernel reports a crash, differ per arch and per
kernel version, and say nothing about which test was running.

What counts as a splat (first match per line wins, see SIGS):

  init-death  "Attempted to kill init!" with a non-zero exit code
  panic       any "Kernel panic - not syncing" other than the normal end of a
              test_target run ("Attempted to kill init! exitcode=0x00000000")
  kasan       "BUG: KASAN: ..."
  ubsan       "UBSAN: ..."
  memory      SLUB/SLAB debug reports, "Bad page", list corruption,
              "refcount_t:", "ODEBUG:", "kernel BUG at mm/..."
  locking     lockdep reports, "sleeping function called from invalid
              context", "scheduling while atomic", "Voluntary context switch
              within RCU read-side critical section", "suspicious RCU usage"
  stall       RCU stalls, soft/hard lockups, hung tasks
  crash       "Oops", "Unable to handle kernel", ARM "Internal error:" and
              "Unhandled prefetch abort", x86 "general protection fault" and
              "BUG: kernel NULL pointer dereference", MIPS "Kernel bug
              detected" and "Reserved instruction in kernel", "kernel BUG at"
  bug         any other "BUG: " line
  warn        "WARNING:", plus "kernfs: ns required", "sysctl duplicate
              entry" and "sysfs: cannot create duplicate filename", which
              4.10 prints without a WARNING: line

  taint       a kernel taint flag outside --taint-ok (default "OE": igloo.ko
              is out of tree and unsigned) in the "test_target kernel taint
              mask: N" line scripts/run_tests.sh prints after the last test;
              one entry per flag, e.g. W (a WARN fired), D (an oops), B (bad
              page), L (soft lockup). It needs no report text, so it catches
              reports that were garbled on the console or printed below the
              console loglevel. Not every report taints: lockdep and RCU
              lockdep reports do not.

Only kernel lines count: a line must carry a printk timestamp ("[   1.234]")
anywhere on it, unless the console has none at all. Test output (no
timestamp) never matches. A signature line with no timestamp, which happens
when guest output lands in the middle of a kernel line, still counts when the
next timestamped line, within a few lines, is part of a report (Modules
linked in, CPU/PID, a register or stack dump, ...).
Everything from the normal end-of-run panic on is ignored (its stack dump is
expected). Consecutive lines of one report are grouped into one splat, which
records the test that was running ("Running test <name>" from
scripts/run_tests.sh; "boot" before the first test), the faulting location
(PC/RIP/epc/NIP/era) and the task.

Allowlist (YAML, a list of entries; every given field must match):

  - kind: locking                  # optional; a kind above, or "*"
    match: "Voluntary context switch within RCU"   # regex, header lines
    trace: "strncpy_from_user"     # optional regex, the whole report
    arch: [x86_64]                 # optional
    kernel: ["6.13"]               # optional
    reason: "why this is known, and when to delete the entry"

A report that taints the kernel (a WARN sets W, an oops D) also fails the
run through its taint flag, so allowing it takes a second entry for that
flag: `kind: taint`, `match: "kernel taint W:"`.

Warnings as report-only (--warn-report-only, test.py's flag of the same
name): splats of kind "warn" and the taint flag W (which only a warning sets)
are still listed in every report, marked "report only", but do not fail the
run. Every other kind stays fatal. Penguin's own CI passes it; the driver CI
does not, so a new WARN in igloo_driver still fails there.

Wedged guests (ConsoleWatch, used by test.py while the guest runs): after a
crash-class splat (WEDGE_KINDS) the run is stopped once the console has been
quiet for a while (``quiet``, 120 s by default).

Stalled guests (ConsoleWatch ``stall``): a guest whose console has been
silent for ``stall`` seconds before the suite finished counts as stalled, crash
or no crash. test.py then records diagnostics and stops the run. A run that
is slow but still printing is never stopped by either check.

Exit status of the CLI: 0 clean (or every splat allowed or report-only), 1 at
least one splat that fails the run, 2 usage error.
"""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
TS = re.compile(r"\[\s*\d+\.\d+\]")
NORMAL_END = re.compile(r"Kernel panic - not syncing: Attempted to kill init! exitcode=0x0*0\b")
INIT_DEATH = re.compile(r"Attempted to kill init! exitcode=(0x[0-9a-fA-F]+)")
TEST_MARKER = re.compile(r"Running test ([^\s\[]+)")
TAINT_LINE = re.compile(r"test_target kernel taint mask: (\d+)")
# Bit -> (letter, meaning), from kernel/panic.c taint_flags.
TAINT_FLAGS = {
    0: ("P", "proprietary module loaded"), 1: ("F", "module force-loaded"),
    2: ("S", "SMP with CPUs not designed for it / out-of-spec system"),
    3: ("R", "module force-unloaded"), 4: ("M", "machine check"),
    5: ("B", "bad page reference or unexpected page flags"),
    6: ("U", "taint requested by userspace"), 7: ("D", "kernel died (oops or BUG)"),
    8: ("A", "ACPI table overridden"), 9: ("W", "kernel issued a warning"),
    10: ("C", "staging driver loaded"), 11: ("I", "firmware bug workaround"),
    12: ("O", "out-of-tree module loaded"), 13: ("E", "unsigned module loaded"),
    14: ("L", "soft lockup"), 15: ("K", "kernel live-patched"),
    16: ("X", "auxiliary taint"), 17: ("T", "struct randomization plugin"),
    18: ("N", "in-kernel test run"),
}
DEFAULT_TAINT_OK = "OE"

SEVERITY = {"panic": 9, "init-death": 9, "crash": 8, "kasan": 7, "memory": 7,
            "ubsan": 6, "locking": 6, "stall": 5, "bug": 5, "taint": 4, "warn": 3}

# (kind, regex). Order matters: the first match wins for a line.
SIGS = [
    ("init-death", INIT_DEATH),
    ("panic", re.compile(r"Kernel panic - not syncing")),
    ("kasan", re.compile(r"BUG: KASAN: |KASAN: .*(out-of-bounds|use-after-free|double-free|invalid-free)")),
    ("ubsan", re.compile(r"UBSAN: ")),
    # SLUB_DEBUG: "BUG kmalloc-64 (Tainted: G O): Poison overwritten"; SLAB: "Slab corruption"
    ("memory", re.compile(r"BUG [\w.-]+ \((Not tainted|Tainted)[^)]*\): |Slab corruption|slab error in|"
                          r"Redzone overwritten|Poison overwritten|Object already free|"
                          r"BUG: Bad page (state|map)|Bad page state|list_(add|del) corruption|"
                          r"refcount_t: |ODEBUG: |kernel BUG at mm/|double free or corruption")),
    ("locking", re.compile(r"possible circular locking dependency|possible recursive locking|"
                           r"inconsistent lock state|suspicious RCU usage|"
                           r"sleeping function called from invalid context|"
                           r"scheduling while atomic|"
                           r"Voluntary context switch within RCU read-side critical section|"
                           r"possible irq lock inversion|held lock freed|"
                           r"lock held when returning to user space|"
                           r"workqueue leaked lock|bad unlock balance|"
                           r"BUG: (spinlock|rwlock) |DEBUG_LOCKS_WARN_ON|"
                           r"BUG: MAX_LOCKDEP|BUG: Invalid wait context|possible deadlock")),
    ("stall", re.compile(r"rcu.{0,40}detected stalls?|self-detected stall|"
                         r"INFO: rcu_\w+ detected|BUG: soft lockup|soft lockup - CPU|"
                         r"Watchdog detected hard LOCKUP|hard LOCKUP|"
                         r"INFO: task .{1,40} blocked for more than|blocked for more than \d+ seconds")),
    ("crash", re.compile(r"Internal error:|Unhandled prefetch abort|Unhandled fault:|"
                         r"Unable to handle kernel|unable to handle kernel|"
                         r"BUG: unable to handle|BUG: kernel NULL pointer|"
                         r"general protection fault|invalid opcode: |double fault: |"
                         r"Kernel bug detected|Reserved instruction in kernel|"
                         r"Unhandled kernel unaligned access|Kernel BUG|kernel BUG at|"
                         r"Oops[:\[ ]|\bOops$|Kernel stack overflow|kernel stack overflow|"
                         r"stack-protector: Kernel stack is corrupted|"
                         r"Machine check|Instruction bus error|Data bus error|"
                         r"Bad mode in|Unexpected kernel BRK")),
    ("bug", re.compile(r"BUG: ")),
    ("warn", re.compile(r"WARNING: |WARNING:$|kernfs: ns required|sysctl duplicate entry|"
                        r"cannot create duplicate filename|------------\[ cut here \]------------")),
]
# Kinds that usually leave the guest dead or stuck. ConsoleWatch stops a run
# whose console goes quiet after one of these. "warn", "ubsan" and "locking"
# reports let the kernel carry on, so they never stop a run.
WEDGE_KINDS = frozenset({"panic", "init-death", "crash", "bug", "kasan", "memory", "stall"})
# Splat kinds --warn-report-only reports without failing, and the taint flag
# that only a warning sets.
WARN_KINDS = frozenset({"warn"})
WARN_TAINT_FLAGS = frozenset({"W"})
DEFAULT_WEDGE_QUIET = 120.0
# Console silence before a guest counts as stalled, crash or no crash. The
# longest silences in passing local TCG runs of the whole suite were 28-58 s
# (owned_iface.sh, which sleeps 30 s); CI runners under load run the suite up
# to ~1.5x slower than that. 180 s leaves about 3x on the longest seen.
DEFAULT_STALL_QUIET = 180.0

# do_ade (MIPS address error) is only a frame name; count it only on its own.
DO_ADE = re.compile(r"\bdo_ade\b")
WHERE = re.compile(r"(PC is at \S+|pc : \S+|RIP: [0-9a-f]+:\S+|RIP: \S+|epc\s*:\s*\S+(\s+\S+)?|"
                   r"NIP \[[0-9a-f]+\] \S+|NIP:\s+\S+|era\s*:\s*\S+(\s+\S+)?|"
                   r"at [\w./-]+\.[ch]:\d+ \S+)")
COMM = re.compile(r"(?:Comm|comm): ?(\S+)")
END_BLOCK = re.compile(r"---\[ end trace|---\[ end Kernel panic")
CUT_HERE = re.compile(r"\[ cut here \]")
# The start of a report's stack dump. A signature line after this belongs to
# a new report, even when it comes within GROUP_LINES of the last one.
STACK = re.compile(r"Call Trace:|Call trace:|Backtrace:|\((unwind|dump)_backtrace\)|^Stack : |"
                   r"^\[<[0-9a-f]+>\]|^\[[0-9a-f]{8,16}\] \[[0-9a-f]{8,16}\]")
# Lines that follow a report's first line. An untimestamped signature line
# counts only when the next timestamped line is one of these.
REPORT_FOLLOW = re.compile(r"Modules linked in:|CPU: \d+ (UID: \d+ )?PID: \d+|Hardware name:|"
                           r"PC is at|LR is at|pc : |RIP: |epc\s*:|NIP[: ]|era\s*:|"
                           r"WARNING: CPU: \d+ PID:|---\[ end trace|in_atomic\(\)|"
                           r"Read of size|Write of size|\[ cut here \]")
FOLLOW_LINES = 4     # how far after an untimestamped signature to look for that
GROUP_LINES = 15     # a new signature this close to an open splat belongs to it
DETAIL_LINES = 60    # lines after a splat's start searched for where/comm/trace
BODY_LINES = 80      # lines kept per splat for allowlist `trace` matching


def _signature(ln):
    for kind, rx in SIGS:
        if rx.search(ln):
            return kind
    return None


def _followed_by_report(lines, i):
    """True if the first timestamped line within FOLLOW_LINES after lines[i-1]
    is part of a report (and not the normal end-of-run panic)."""
    for nxt in lines[i:i + FOLLOW_LINES]:
        t = TS.search(nxt)
        if not t:
            continue
        rest = nxt[t.end():]
        return bool(not NORMAL_END.search(nxt) and (REPORT_FOLLOW.search(rest) or STACK.search(rest.strip())))
    return False


def _taint_letters(mask):
    out = [TAINT_FLAGS.get(b, (f"bit{b}", ""))[0] for b in range(mask.bit_length()) if mask >> b & 1]
    return sorted(out, key=lambda f: (len(f), f))


def taint_flags(mask):
    """Letters for the bits set in a /proc/sys/kernel/tainted value, e.g. 4608 -> "OW"."""
    return "".join(_taint_letters(mask))


def scan_text(text, taint_ok=DEFAULT_TAINT_OK):
    """Return (splats, summary) for one console's text.

    ``taint_ok`` is the set of taint letters a clean run may have.
    """
    lines = [ANSI.sub("", ln).replace("\r", "") for ln in text.splitlines()]
    have_ts = any(TS.search(ln) for ln in lines)
    ctx = "boot"
    splats = []
    cur = None
    normal_end = False
    init_exit = None
    tests_seen = 0
    taint = None
    taint_line = None
    for i, ln in enumerate(lines, 1):
        ts = TS.search(ln)
        m = TEST_MARKER.search(ln)
        # A kernel line can land on the marker's line; the marker still counts
        # when it comes before the timestamp.
        if m and (not ts or m.start() < ts.start()):
            ctx = m.group(1)
            tests_seen += 1
            cur = None
            if not ts:
                continue
        m = TAINT_LINE.search(ln)
        if m:
            taint, taint_line = int(m.group(1)), i
        m = INIT_DEATH.search(ln)
        if m:
            init_exit = m.group(1)
        if NORMAL_END.search(ln):
            normal_end = True
            break           # the rest is the expected end-of-run panic dump
        untimestamped = False
        if have_ts and not ts:
            # Guest output that landed in the middle of a kernel line can push
            # its timestamp onto another line. Count such a line only if it
            # is a signature followed by a timestamped report.
            if not (_signature(ln) and _followed_by_report(lines, i)):
                continue
            untimestamped = True
        body = ln[ts.end():].strip() if ts else ln.strip()
        if cur and i - cur["line"] <= BODY_LINES and not cur.get("closed"):
            cur["body"].append(body)
        if END_BLOCK.search(ln):
            if cur:
                cur["closed"] = True
            cur = None
            continue
        if cur and STACK.search(body):
            cur["stack"] = True
        if cur and i - cur["line"] <= DETAIL_LINES:
            if not cur.get("where"):
                w = WHERE.search(ln)
                if w:
                    cur["where"] = w.group(0)[:100]
            if not cur.get("comm"):
                c = COMM.search(ln)
                if c:
                    cur["comm"] = c.group(1)
        hit = _signature(ln)
        if hit is None and DO_ADE.search(ln) and not (cur and i - cur["line"] <= DETAIL_LINES):
            hit = "crash"
        if hit is None:
            continue
        is_cut = bool(CUT_HERE.search(ln))
        # One report, several signature lines: "Unhandled prefetch abort" then
        # "Internal error:"; "cut here" then "WARNING:"; "BUG: KASAN" then
        # its "Read of size" lines. Keep the most severe as the headline.
        if (cur and i - cur["line"] <= GROUP_LINES and not cur.get("stack")
                and not (is_cut and not cur["cut"])):
            if cur["cut"] or SEVERITY[hit] > SEVERITY[cur["kind"]]:
                if not cur["cut"]:
                    cur["also"].append(cur["text"][:120])
                cur["kind"] = hit
                cur["text"] = body[:200]
                cur["cut"] = is_cut
            elif body[:200] != cur["text"] and len(cur["also"]) < 4 and body[:120] not in cur["also"]:
                cur["also"].append(body[:120])
            continue
        cur = {"kind": hit, "line": i, "test": ctx, "text": body[:200], "cut": is_cut,
               "also": [], "body": [body]}
        if untimestamped:
            cur["untimestamped"] = True
        w = WHERE.search(ln)
        if w:
            cur["where"] = w.group(0)[:100]
        c = COMM.search(ln)
        if c:
            cur["comm"] = c.group(1)
        splats.append(cur)
    out = []
    for s in splats:
        if CUT_HERE.search(s["text"]):
            continue        # a lone "cut here" with no report after it
        s.pop("cut", None)
        s.pop("closed", None)
        s.pop("stack", None)
        s["severity"] = SEVERITY[s["kind"]]
        out.append(s)
    flags = taint_flags(taint) if taint is not None else None
    if taint is not None:
        for f in _taint_letters(taint):
            if f in taint_ok:
                continue
            bit = next((b for b, (lt, _) in TAINT_FLAGS.items() if lt == f), None)
            desc = TAINT_FLAGS[bit][1] if bit is not None else "unknown taint bit"
            text = f"kernel taint {f}: {desc} (/proc/sys/kernel/tainted={taint}, flags {flags})"
            out.append({"kind": "taint", "flag": f, "line": taint_line, "test": "end-of-run",
                        "text": text, "also": [], "body": [text], "severity": SEVERITY["taint"]})
    summary = {"normal_end": normal_end, "init_exit": init_exit,
               "tests_seen": tests_seen, "last_test": ctx, "lines": len(lines),
               "taint": taint, "taint_flags": flags, "taint_ok": taint_ok}
    return out, summary


def _as_list(v):
    if v is None:
        return None
    return [str(x) for x in (v if isinstance(v, list) else [v])]


def load_allowlist(path):
    """Read an allowlist YAML file (see the module docstring)."""
    if not path:
        return []
    import yaml  # test.py already depends on PyYAML
    data = yaml.safe_load(Path(path).read_text()) or []
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of entries")
    entries = []
    for n, e in enumerate(data):
        if not isinstance(e, dict) or "match" not in e or not e.get("reason"):
            raise ValueError(f"{path}: entry {n} needs at least 'match' and 'reason'")
        unknown = set(e) - {"kind", "match", "trace", "arch", "kernel", "reason"}
        if unknown:
            raise ValueError(f"{path}: entry {n} has unknown keys {sorted(unknown)}")
        kind = e.get("kind", "*")
        if kind != "*" and kind not in SEVERITY:
            raise ValueError(f"{path}: entry {n} has unknown kind {kind!r}")
        entries.append({
            "kind": kind,
            "match": re.compile(e["match"]),
            "trace": re.compile(e["trace"]) if e.get("trace") else None,
            "arch": _as_list(e.get("arch")),
            "kernel": _as_list(e.get("kernel")),
            "reason": " ".join(str(e["reason"]).split()),
        })
    return entries


def _allowed_by(s, allow, arch, kernel):
    head = " ".join([s["text"], s.get("where", "")] + s["also"])
    body = "\n".join(s["body"])
    for e in allow:
        if e["kind"] != "*" and e["kind"] != s["kind"]:
            continue
        if e["arch"] is not None and arch not in e["arch"]:
            continue
        if e["kernel"] is not None and kernel not in e["kernel"]:
            continue
        if not e["match"].search(head):
            continue
        if e["trace"] is not None and not e["trace"].search(body):
            continue
        return e
    return None


def is_warn_class(s):
    """True for a splat --warn-report-only does not fail on: a WARN, or the
    taint flag W."""
    return s["kind"] in WARN_KINDS or (s["kind"] == "taint" and s.get("flag") in WARN_TAINT_FLAGS)


def fails_run(s):
    """True if this splat fails the run (not allowed, not report-only)."""
    return not s["allowed"] and not s.get("report_only")


def scan_console(path, allow=(), arch=None, kernel=None, taint_ok=DEFAULT_TAINT_OK,
                 warn_report_only=False):
    """Scan one console.log. Returns a dict: summary + splats.

    Each splat is marked ``allowed`` (by the allowlist) and, with
    ``warn_report_only``, a warning that is not allowed is marked
    ``report_only``. ``summary["unallowed"]`` counts only the splats that fail
    the run; ``summary["report_only"]`` counts the rest that are not allowed.
    """
    p = Path(path)
    splats, summary = scan_text(p.read_text(errors="replace"), taint_ok)
    for s in splats:
        e = _allowed_by(s, allow, arch, kernel)
        s["allowed"] = e is not None
        if e is not None:
            s["allowed_reason"] = e["reason"]
        elif warn_report_only and is_warn_class(s):
            s["report_only"] = True
    summary.update({
        "console": str(p), "arch": arch, "kernel": kernel,
        "warn_report_only": warn_report_only,
        "splats": len(splats),
        "unallowed": sum(1 for s in splats if fails_run(s)),
        "report_only": sum(1 for s in splats if s.get("report_only")),
        "kinds": sorted({s["kind"] for s in splats if fails_run(s)}),
    })
    return {"summary": summary, "splats": splats}


class ConsoleWatch:
    """Spot a wedged guest from its console while it runs.

    Call ``update(text, now)`` with the whole console so far, then
    ``wedged(now)``. The guest counts as wedged once the console holds a
    crash-class splat (WEDGE_KINDS, not covered by the allowlist) and then has
    not grown for ``quiet`` seconds. Any new console output restarts the quiet
    period. With no crash-class splat, ``wedged`` is always None, and so it is
    once the normal end of the run is on the console (penguin may then spend a
    while on its own shutdown with a quiet console).
    """

    def __init__(self, quiet=DEFAULT_WEDGE_QUIET, allow=(), arch=None, kernel=None, stall=0):
        self.quiet = quiet
        self.stall = stall
        self.allow = allow
        self.arch = arch
        self.kernel = kernel
        self.size = None
        self.last_change = None
        self.crash = None
        self.ended = False
        # The suite printed its last line (the taint line run_tests.sh prints
        # after the last test, or the normal end): what follows is shutdown.
        self.finished = False
        self.test = "boot"
        self.last_line = ""
        # Longest console silence so far while the suite ran, and its test.
        self.longest = (0.0, "boot")

    def update(self, text, now):
        if self.size is not None and len(text) == self.size:
            return
        if self.last_change is not None and not self.finished:
            gap = now - self.last_change
            if gap > self.longest[0]:
                self.longest = (gap, self.test)
        # The new output, from the start of the line it continues.
        start = text.rfind("\n", 0, self.size) + 1 if self.size is not None and len(text) > self.size else 0
        new = text[start:]
        self.size = len(text)
        self.last_change = now
        tests = TEST_MARKER.findall(new)
        if tests:
            self.test = tests[-1]
        lines = [ln for ln in ANSI.sub("", new).splitlines() if ln.strip()]
        if lines:
            self.last_line = lines[-1].strip()
        if NORMAL_END.search(text):
            self.ended = True
        if self.ended or TAINT_LINE.search(new):
            self.finished = True
        if self.crash is None:
            # The taint flags only appear at the end of the run; skip them.
            splats, _ = scan_text(text, taint_ok="")
            for s in splats:
                if s["kind"] in WEDGE_KINDS and not _allowed_by(s, self.allow, self.arch, self.kernel):
                    self.crash = s
                    break

    def wedged(self, now):
        """The crash-class splat the guest is wedged after, or None."""
        if self.crash is None or self.ended or now - self.last_change < self.quiet:
            return None
        return self.crash

    def stalled(self, now):
        """True once the console has been silent ``stall`` seconds before the
        suite finished (0 disables)."""
        return bool(self.stall and self.last_change is not None and not self.finished
                    and now - self.last_change >= self.stall)


def describe_stall(watch, now):
    """One line for a stalled run, naming the test that was running."""
    crash = f"; earlier {watch.crash['kind']} splat at console.log:{watch.crash['line']}" if watch.crash else ""
    return (f"guest console silent for {now - watch.last_change:.0f} s during test {watch.test} "
            f"(last line: {watch.last_line[:120]!r}{crash}); run stopped, see stall_diagnostics.txt")


def describe_wedge(s, quiet):
    """One line for a wedged run, e.g. for logs and the scan report."""
    return (f"guest wedged after {s['kind']} splat during test {s['test']} "
            f"(console.log:{s['line']}: {s['text'][:120]}); console quiet for {quiet:.0f} s, run stopped")


def _one_line(s):
    where = f"  [{s['where']}]" if s.get("where") else ""
    comm = f"  comm={s['comm']}" if s.get("comm") else ""
    nots = "  (no timestamp on this line)" if s.get("untimestamped") else ""
    return f"{s['kind']:<10} test={s['test']}  console.log:{s['line']}  {s['text']}{where}{comm}{nots}"


def _taint_note(summ):
    if summ.get("taint") is None:
        return "Kernel taint: no taint line on the console"
    return f"Kernel taint: {summ['taint']} ({summ['taint_flags'] or 'none'}; expected at most {summ['taint_ok']})"


def format_text(result, label=None):
    """Human-readable report: one line per splat, then a verdict line."""
    summ = result["summary"]
    label = label or summ["console"]
    out = []
    bad = [s for s in result["splats"] if fails_run(s)]
    warn = [s for s in result["splats"] if s.get("report_only")]
    ok = [s for s in result["splats"] if s["allowed"]]
    if bad:
        out.append(f"Kernel console scan FAILED for {label}: {len(bad)} splat(s) not in the allowlist")
        out += ["  " + _one_line(s) for s in bad]
    else:
        out.append(f"Kernel console scan clean for {label}"
                   + (f" (apart from {len(warn)} report-only warning(s))" if warn else ""))
    if summ.get("wedged"):
        out.append(f"  {summ['wedged']}")
    if warn:
        out.append(f"  {len(warn)} warning(s), report only (--warn-report-only), not failing the run:")
        out += ["    " + _one_line(s) for s in warn]
    if ok:
        out.append(f"  {len(ok)} allowed splat(s):")
        out += ["    " + _one_line(s) + f"\n      allowed: {s['allowed_reason']}" for s in ok]
    out.append("  " + _taint_note(summ))
    if not summ["normal_end"]:
        out.append(f"  note: no normal end of run on the console (init exit {summ['init_exit']}, "
                   f"last test {summ['last_test']})")
    return "\n".join(out)


def format_markdown(result, label):
    """A short Markdown section for a CI job summary."""
    summ = result["summary"]
    bad = [s for s in result["splats"] if fails_run(s)]
    warn = [s for s in result["splats"] if s.get("report_only")]
    ok = [s for s in result["splats"] if s["allowed"]]
    head = f"### Kernel console, {label}: "
    head += (f"**{len(bad)} splat(s) not allowed**" if bad else "clean")
    if warn:
        head += f", **{len(warn)} warning(s)** (report only)"
    if ok:
        head += f", {len(ok)} allowed"
    rows = ["", head, ""]
    if summ.get("wedged"):
        rows += [f"**{summ['wedged']}**", ""]
    rows += [_taint_note(summ), ""]
    if result["splats"]:
        rows += ["| kind | test | console.log line | first line | where | allowed |",
                 "|---|---|---|---|---|---|"]
        for s in result["splats"]:
            text = s["text"].replace("|", "\\|")
            verdict = "yes" if s["allowed"] else ("report only" if s.get("report_only") else "**no**")
            rows.append(f"| {s['kind']} | {s['test']} | {s['line']} | {text} | {s.get('where', '')} "
                        f"| {verdict} |")
    return "\n".join(rows) + "\n"


def write_junit(result, path, label):
    """JUnit XML: one testcase per test that had splats, plus one overall case."""
    bad = [s for s in result["splats"] if fails_run(s)]
    wedged = result["summary"].get("wedged")
    by_test = {}
    for s in result["splats"]:
        by_test.setdefault(s["test"], []).append(s)
    suite = ET.Element("testsuite", name=f"console_scan {label}")
    total = ET.SubElement(suite, "testcase", classname="console_scan", name="kernel_console_clean")
    if bad or wedged:
        msg = f"{len(bad)} kernel splat(s) not in the allowlist" + (f"; {wedged}" if wedged else "")
        f = ET.SubElement(total, "failure", message=msg)
        f.text = "\n".join(([wedged] if wedged else []) + [_one_line(s) for s in bad])
    failures = 1 if bad or wedged else 0
    for test, splats in by_test.items():
        tc = ET.SubElement(suite, "testcase", classname="console_scan", name=f"kernel_console:{test}")
        t_bad = [s for s in splats if fails_run(s)]
        detail = "\n\n".join(_one_line(s) + "\n" + "\n".join(s["body"][:40]) for s in splats)
        if t_bad:
            failures += 1
            f = ET.SubElement(tc, "failure", message=f"{len(t_bad)} kernel splat(s) during {test}")
            f.text = detail
        else:
            ET.SubElement(tc, "system-out").text = detail
    suite.set("tests", str(1 + len(by_test)))
    suite.set("failures", str(failures))
    suite.set("errors", "0")
    ET.ElementTree(suite).write(path, encoding="unicode", xml_declaration=True)


def default_allowlist():
    return Path(__file__).resolve().parent / "console_scan_allow.yaml"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("consoles", nargs="+", help="console.log files")
    ap.add_argument("--allow", default=str(default_allowlist()),
                    help="allowlist YAML (default: console_scan_allow.yaml next to this script; '' for none)")
    ap.add_argument("--arch", help="guest arch, for arch-scoped allowlist entries")
    ap.add_argument("--kernel", help="kernel version (4.10, 6.13), for kernel-scoped entries")
    ap.add_argument("--taint-ok", default=DEFAULT_TAINT_OK,
                    help="taint letters a clean run may have (default %(default)s)")
    ap.add_argument("--warn-report-only", action="store_true",
                    help="report warnings (kind warn, taint W) without failing")
    ap.add_argument("--json", action="store_true", help="print one JSON object per console")
    a = ap.parse_args(argv)
    try:
        allow = load_allowlist(a.allow) if a.allow else []
    except (OSError, ValueError) as e:
        print(f"console_scan: {e}", file=sys.stderr)
        return 2
    rc = 0
    for c in a.consoles:
        if not Path(c).is_file():
            print(f"console_scan: {c}: no such file", file=sys.stderr)
            return 2
        result = scan_console(c, allow, a.arch, a.kernel, a.taint_ok, a.warn_report_only)
        if result["summary"]["unallowed"]:
            rc = 1
        if a.json:
            print(json.dumps(result))
        else:
            print(format_text(result))
    return rc


if __name__ == "__main__":
    sys.exit(main())
