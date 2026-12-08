#!/usr/bin/env python3
"""Kernel console crash scanner for test_target.

    console_scan.py [--allow FILE] [--arch ARCH] [--kernel VER] [--json] <console.log>...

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

Only kernel lines count: a line must carry a printk timestamp ("[   1.234]"),
unless the console has none at all. Test output (no timestamp) never matches.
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

Exit status of the CLI: 0 clean (or every splat allowed), 1 at least one
splat not allowed, 2 usage error.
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
TEST_MARKER = re.compile(r"Running test (\S+)")

SEVERITY = {"panic": 9, "init-death": 9, "crash": 8, "kasan": 7, "memory": 7,
            "ubsan": 6, "locking": 6, "stall": 5, "bug": 5, "warn": 3}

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
GROUP_LINES = 15     # a new signature this close to an open splat belongs to it
DETAIL_LINES = 60    # lines after a splat's start searched for where/comm/trace
BODY_LINES = 80      # lines kept per splat for allowlist `trace` matching


def scan_text(text):
    """Return (splats, summary) for one console's text."""
    lines = [ANSI.sub("", ln).replace("\r", "") for ln in text.splitlines()]
    have_ts = any(TS.search(ln) for ln in lines)
    ctx = "boot"
    splats = []
    cur = None
    normal_end = False
    init_exit = None
    tests_seen = 0
    for i, ln in enumerate(lines, 1):
        m = TEST_MARKER.search(ln)
        if m and not TS.search(ln):
            ctx = m.group(1)
            tests_seen += 1
            cur = None
            continue
        m = INIT_DEATH.search(ln)
        if m:
            init_exit = m.group(1)
        if NORMAL_END.search(ln):
            normal_end = True
            break           # the rest is the expected end-of-run panic dump
        if have_ts and not TS.search(ln):
            continue
        body = ln[TS.search(ln).end():].strip() if TS.search(ln) else ln.strip()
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
        hit = None
        for kind, rx in SIGS:
            if rx.search(ln):
                hit = kind
                break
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
    summary = {"normal_end": normal_end, "init_exit": init_exit,
               "tests_seen": tests_seen, "last_test": ctx, "lines": len(lines)}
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


def scan_console(path, allow=(), arch=None, kernel=None):
    """Scan one console.log. Returns a dict: summary + splats (each marked allowed or not)."""
    p = Path(path)
    splats, summary = scan_text(p.read_text(errors="replace"))
    for s in splats:
        e = _allowed_by(s, allow, arch, kernel)
        s["allowed"] = e is not None
        if e is not None:
            s["allowed_reason"] = e["reason"]
    summary.update({
        "console": str(p), "arch": arch, "kernel": kernel,
        "splats": len(splats),
        "unallowed": sum(1 for s in splats if not s["allowed"]),
        "kinds": sorted({s["kind"] for s in splats}),
    })
    return {"summary": summary, "splats": splats}


def _one_line(s):
    where = f"  [{s['where']}]" if s.get("where") else ""
    comm = f"  comm={s['comm']}" if s.get("comm") else ""
    return f"{s['kind']:<10} test={s['test']}  console.log:{s['line']}  {s['text']}{where}{comm}"


def format_text(result, label=None):
    """Human-readable report: one line per splat, then a verdict line."""
    summ = result["summary"]
    label = label or summ["console"]
    out = []
    bad = [s for s in result["splats"] if not s["allowed"]]
    ok = [s for s in result["splats"] if s["allowed"]]
    if bad:
        out.append(f"Kernel console scan FAILED for {label}: {len(bad)} splat(s) not in the allowlist")
        out += ["  " + _one_line(s) for s in bad]
    else:
        out.append(f"Kernel console scan clean for {label}")
    if ok:
        out.append(f"  {len(ok)} allowed splat(s):")
        out += ["    " + _one_line(s) + f"\n      allowed: {s['allowed_reason']}" for s in ok]
    if not summ["normal_end"]:
        out.append(f"  note: no normal end of run on the console (init exit {summ['init_exit']}, "
                   f"last test {summ['last_test']})")
    return "\n".join(out)


def format_markdown(result, label):
    """A short Markdown section for a CI job summary."""
    summ = result["summary"]
    bad = [s for s in result["splats"] if not s["allowed"]]
    head = f"### Kernel console, {label}: "
    head += (f"**{len(bad)} splat(s) not allowed**" if bad else "clean")
    if summ["splats"] - len(bad):
        head += f", {summ['splats'] - len(bad)} allowed"
    rows = ["", head, ""]
    if result["splats"]:
        rows += ["| kind | test | console.log line | first line | where | allowed |",
                 "|---|---|---|---|---|---|"]
        for s in result["splats"]:
            text = s["text"].replace("|", "\\|")
            rows.append(f"| {s['kind']} | {s['test']} | {s['line']} | {text} | {s.get('where', '')} "
                        f"| {'yes' if s['allowed'] else '**no**'} |")
    return "\n".join(rows) + "\n"


def write_junit(result, path, label):
    """JUnit XML: one testcase per test that had splats, plus one overall case."""
    bad = [s for s in result["splats"] if not s["allowed"]]
    by_test = {}
    for s in result["splats"]:
        by_test.setdefault(s["test"], []).append(s)
    suite = ET.Element("testsuite", name=f"console_scan {label}")
    total = ET.SubElement(suite, "testcase", classname="console_scan", name="kernel_console_clean")
    if bad:
        f = ET.SubElement(total, "failure", message=f"{len(bad)} kernel splat(s) not in the allowlist")
        f.text = "\n".join(_one_line(s) for s in bad)
    failures = 1 if bad else 0
    for test, splats in by_test.items():
        tc = ET.SubElement(suite, "testcase", classname="console_scan", name=f"kernel_console:{test}")
        t_bad = [s for s in splats if not s["allowed"]]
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
        result = scan_console(c, allow, a.arch, a.kernel)
        if result["summary"]["unallowed"]:
            rc = 1
        if a.json:
            print(json.dumps(result))
        else:
            print(format_text(result))
    return rc


if __name__ == "__main__":
    sys.exit(main())
