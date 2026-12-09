"""tests/integration/test_target/console_scan.py: the kernel console crash scanner
test_target runs after every guest.

The synthetic consoles use the exact printk formats of the 4.10 and 6.13
kernels for each signature. The REAL_* excerpts are trimmed from real
test_target consoles (armel 4.10, aarch64 6.13 and x86_64 6.13 guests).
"""
import importlib.util
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

TT = Path(__file__).resolve().parents[1] / "integration" / "test_target"
_spec = importlib.util.spec_from_file_location("console_scan", TT / "console_scan.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)

TS = "[   12.345678] "


def k(*lines):
    return "\n".join(TS + ln for ln in lines)


END = k("Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000000",
        "CPU: 0 PID: 1 Comm: run_tests.sh Not tainted 6.13.0 #1",
        "Call Trace:", " <TASK>", " dump_stack_lvl+0x5d/0x80", " panic+0x118/0x2e0",
        " do_exit+0x8a6/0xab0", "WARNING: CPU: 0 PID: 1 at kernel/smp.c:1 smp_call",
        "---[ end Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000000 ]---")

# name -> (console text, [(kind, test, substring of headline/where)])
SYNTH = {
    "riscv Kernel BUG": ("Running test sysfs_test.sh\n" + k(
        "------------[ cut here ]------------",
        "kernel BUG at fs/sysfs/file.c:330!",
        "Kernel BUG [#1]",
        "Modules linked in: igloo(O)",
        "CPU: 0 UID: 0 PID: 120 Comm: busybox Tainted: G O 6.13.0 #1",
        "epc : sysfs_create_file_ns+0x40/0x44"), [("crash", "sysfs_test.sh", "Kernel BUG")]),
    "mips RI": ("Running test kffi_test.sh\n" + k(
        "Reserved instruction in kernel code[#1]:",
        "CPU: 0 PID: 99 Comm: kffi Tainted: G O 4.10.0 #1",
        "epc   : 8030abcd igloo_portal+0x10/0x80 [igloo]"), [("crash", "kffi_test.sh", "Reserved instruction")]),
    "mips kernel bug": (k("Kernel bug detected[#1]:",
                          "CPU: 0 PID: 1 Comm: init Tainted: G O 4.10.0 #1"), [("crash", "boot", "Kernel bug detected")]),
    "mips unaligned": (k("Unhandled kernel unaligned access[#1]:",
                         "CPU: 0 PID: 1 Comm: init Not tainted 4.10.0 #1"), [("crash", "boot", "unaligned")]),
    "x86 4.10 gpf": ("Running test portal.sh\n" + k(
        "general protection fault: 0000 [#1] SMP",
        "Modules linked in: igloo(O)",
        "CPU: 0 PID: 300 Comm: busybox Tainted: G O 4.10.0 #1",
        "RIP: 0010:[<ffffffff8130abcd>]  [<ffffffff8130abcd>] kernfs_find_ns+0x1d/0xc0"),
        [("crash", "portal.sh", "general protection fault")]),
    "x86 4.10 invalid opcode": (k("invalid opcode: 0000 [#1] SMP",
                                  "RIP: 0010:[<ffffffff8130abcd>] sysfs_create_file_ns+0x40/0x50"),
                                [("crash", "boot", "invalid opcode")]),
    "x86 6.13 BUG unable": (k("BUG: unable to handle page fault for address: ffffc90000123000",
                              "#PF: supervisor read access in kernel mode",
                              "Oops: Oops: 0000 [#1] PREEMPT SMP NOPTI"), [("crash", "boot", "BUG: unable to handle")]),
    "arm unhandled fault": (k("Unhandled fault: alignment exception (0x001) at 0xdeadbeef",
                              "Internal error: : 1 [#1] SMP ARM",
                              "PC is at igloo_sock_bind+0x10/0x40 [igloo]"), [("crash", "boot", "Unhandled fault")]),
    "arm unable to handle": (k("Unable to handle kernel paging request at virtual address 6b6b6dd3",
                               "pgd = c0004000",
                               "Internal error: Oops: 5 [#1] SMP ARM",
                               "PC is at module_put+0x1c/0x80"), [("crash", "boot", "PC is at module_put")]),
    "rcu stall 6.13": ("Running test kprobes_test.sh\n" + k(
        "rcu: INFO: rcu_sched self-detected stall on CPU",
        "rcu:     0-....: (2100 ticks this GP) idle=1234/1/0x4000000000000002",
        "NIP [c00000000008a1b0] optinsn_slot+0x110/0x10000"), [("stall", "kprobes_test.sh", "self-detected stall")]),
    "rcu stall 4.10": (k("INFO: rcu_sched detected stalls on CPUs/tasks:"), [("stall", "boot", "detected stalls")]),
    "soft lockup": (k("watchdog: BUG: soft lockup - CPU#0 stuck for 22s! [busybox:120]"), [("stall", "boot", "soft lockup")]),
    "hung task": ("Running test sysfs_netdev_delete.sh\n" + k(
        "INFO: task busybox:130 blocked for more than 120 seconds.",
        "      Tainted: G O 6.13.0 #1"), [("stall", "sysfs_netdev_delete.sh", "blocked for more than")]),
    "kasan": ("Running test syscall_strfilter.sh\n" + k(
        "==================================================================",
        "BUG: KASAN: slab-use-after-free in check_str_exact+0x40/0x80 [igloo]",
        "Read of size 1 at addr ffff888004a1b2c0 by task busybox/131",
        "CPU: 0 UID: 0 PID: 131 Comm: busybox Tainted: G O 6.13.0 #1"),
        [("kasan", "syscall_strfilter.sh", "BUG: KASAN: slab-use-after-free")]),
    "ubsan": (k("UBSAN: shift-out-of-bounds in drivers/igloo/x.c:10:5"), [("ubsan", "boot", "UBSAN")]),
    "lockdep circular": (k("======================================================",
                           "WARNING: possible circular locking dependency detected",
                           "6.13.0 #1 Tainted: G O"), [("locking", "boot", "circular locking")]),
    "suspicious rcu": (k("=============================",
                         "WARNING: suspicious RCU usage",
                         "include/linux/rcupdate.h:409 Illegal context switch in RCU read-side critical section!"),
                       [("locking", "boot", "suspicious RCU usage")]),
    "sleep in atomic": (k("BUG: sleeping function called from invalid context at mm/slab.h:500",
                          "in_atomic(): 0, irqs_disabled(): 0, non_block: 0, pid: 99, name: busybox"),
                        [("locking", "boot", "sleeping function")]),
    "scheduling while atomic": ("Running test netdevs.sh\n" + k("BUG: scheduling while atomic: busybox/12/0x00000002"),
                                [("locking", "netdevs.sh", "scheduling while atomic")]),
    "slub debug": (k("=============================================================================",
                     "BUG kmalloc-64 (Tainted: G           O      ): Poison overwritten",
                     "-----------------------------------------------------------------------------"),
                   [("memory", "boot", "Poison overwritten")]),
    "slab 4.10": (k("Slab corruption (Tainted: G O): kmalloc-64 start=c7a0b000, len=64"), [("memory", "boot", "Slab corruption")]),
    "odebug": (k("------------[ cut here ]------------",
                 "ODEBUG: free active (active state 0) object: c7a0b000 object type: rcu_head hint: 0x0",
                 "WARNING: CPU: 0 PID: 99 at lib/debugobjects.c:612 debug_print_object+0x80/0xa0"),
               [("memory", "boot", "ODEBUG")]),
    "generic BUG": (k("BUG: Bad rss-counter state mm:c7a0b000 type:MM_FILEPAGES val:1"), [("bug", "boot", "rss-counter")]),
    "warn only": ("Running test netdevs.sh\n" + k(
        "------------[ cut here ]------------",
        "WARNING: CPU: 0 PID: 293 at fs/sysfs/dir.c:32 sysfs_warn_dup+0x60/0x80",
        "Modules linked in: igloo(O)", "---[ end trace 0000000000000000 ]---"),
        [("warn", "netdevs.sh", "sysfs_warn_dup")]),
    "4.10 warnings without WARNING:": (k(
        "kernfs: ns required in 'net' for 'mx0'",
        "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x",
        "sysctl duplicate entry: /net/ipv4/conf/br5/proxy_arp",
        "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x",
        "sysfs: cannot create duplicate filename '/class/mem/null'"),
        [("warn", "boot", "kernfs: ns required"), ("warn", "boot", "sysctl duplicate"),
         ("warn", "boot", "duplicate filename")]),
    "two warns in one test": ("Running test a.sh\n" + k(
        "------------[ cut here ]------------", "WARNING: CPU: 0 PID: 1 at a.c:1 f+0x1/0x2",
        "---[ end trace 0000000000000000 ]---",
        "------------[ cut here ]------------", "WARNING: CPU: 0 PID: 1 at b.c:2 g+0x1/0x2",
        "---[ end trace 0000000000000000 ]---"), [("warn", "a.sh", "a.c:1"), ("warn", "a.sh", "b.c:2")]),
    "back-to-back reports, no end marker": (k(
        "BUG: sleeping function called from invalid context at lib/strncpy_from_user.c:44",
        "in_atomic(): 1, irqs_disabled(): 0, pid: 156, name: hyp_file_op",
        "[<c010fe9c>] (unwind_backtrace) from [<c010b9d4>] (show_stack+0x10/0x14)",
        "BUG: sleeping function called from invalid context at lib/strncpy_from_user.c:44",
        "in_atomic(): 1, irqs_disabled(): 0, pid: 186, name: tar"),
        [("locking", "boot", "pid: 156"), ("locking", "boot", "tar")]),
    "non-end panic": (k("Kernel panic - not syncing: Fatal exception"), [("panic", "boot", "Fatal exception")]),
    "init sigsegv": (k("Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000000b"),
                     [("init-death", "boot", "0x0000000b")]),
    "taint W": ("Running test a.sh\n/tests/a.sh PASS\ntest_target kernel taint mask: 4608\n" + END,
                [("taint", "end-of-run", "kernel taint W: kernel issued a warning")]),
    # ---- garbled lines: guest output landed in the middle of a kernel line
    "split timestamp": ("Running test b.sh\n" + "[   12.3456hello from b\n"
                        "78] WARNING: CPU: 0 PID: 5 at fs/sysfs/dir.c:32 sysfs_warn_dup+0x60/0x80\n"
                        + k("Modules linked in: igloo(O)", "---[ end trace 0000000000000000 ]---"),
                        [("warn", "b.sh", "sysfs_warn_dup")]),
    "timestamp mid-line": ("Running test c.sh\nsome output[   12.345678] BUG: KASAN: "
                           "slab-use-after-free in f+0x1/0x2\n",
                           [("kasan", "c.sh", "slab-use-after-free")]),
    "kernel line on the test marker": ("Running test d.sh[   12.345678] BUG: scheduling while atomic: "
                                       "busybox/12/0x00000002\n",
                                       [("locking", "d.sh", "scheduling while atomic")]),
    # ---- false positives
    "FP untimestamped signature, no report after": (
        "Running test e.sh\nWARNING: CPU: 0 PID: 5 at x.c:1 echoed by a test\n"
        + k("random: crng init done", "Modules linked in: igloo(O)"), []),
    "FP clean taint": ("Running test a.sh\ntest_target kernel taint mask: 4096\n" + END, []),
    "FP powerpc64 taint (unsigned module)": ("test_target kernel taint mask: 12288\n", []),
    "FP end-of-run dump": ("Running test vfs_read.sh\n/tests/vfs_read.sh PASS\n" + END, []),
    "FP userspace text": ("Running test crashes.sh\nSegmentation fault (core dumped)\n"
                          "WARNING: this is userspace text without a timestamp\n"
                          "Oops: and so is this\n"
                          + k("random: crng init done") + "\n" + END, []),
    "FP rebooting": (k("Rebooting in 1 seconds.."), []),
    "FP lone cut here": (k("------------[ cut here ]------------", "random: crng init done"), []),
    "FP rcu boot banner": (k("rcu: Preemptible hierarchical RCU implementation.",
                             "rcu: RCU calculated value of scheduler-enlistment delay is 25 jiffies."), []),
}

# armel 4.10, a NULL proto_op called from sock_ioctl (trimmed)
REAL_ARMEL_410 = """\
\x1b[90m[\x1b[0m2023-01-01T00:00:28Z \x1b[32mINFO \x1b[0m guesthopper\x1b[90m]\x1b[0m Max concurrent sessions: 64
Running test anonfs_sock_ops.sh
[   28.921868] Unhandled prefetch abort: page domain fault (0x01b) at 0x00000000
[   28.922677] Internal error: : 1b [#1] SMP ARM
[   28.922979] Modules linked in: igloo(O)
[   28.923572] CPU: 0 PID: 364 Comm: send_syscall Tainted: G           O    4.10.0 #1
[   28.923824] Hardware name: Generic DT based system
[   28.924357] PC is at 0x0
[   28.924553] LR is at sock_ioctl+0x90/0x2d4
[   28.924713] pc : [<00000000>]    lr : [<c08657d0>]    psr: a0000013
[   28.926460] Stack: (0xedb8ded0 to 0xedb8e000)
[   28.931037] [<c08657d0>] (sock_ioctl) from [<c025b014>] (vfs_ioctl+0x20/0x38)
[   28.931333] [<c025b014>] (vfs_ioctl) from [<c025b1e4>] (do_vfs_ioctl+0x98/0x88c)
[   28.931500] ---[ end trace 7d1e0c0a2b3c4d5e ]---
[   29.101868] Unhandled prefetch abort: page domain fault (0x01b) at 0x00000000
[   29.102677] Internal error: : 1b [#2] SMP ARM
[   29.103572] CPU: 0 PID: 366 Comm: send_syscall Tainted: G      D    O    4.10.0 #1
[   29.104357] PC is at 0x0
[   29.104553] LR is at SyS_setsockopt+0x6c/0xa8
[   29.105500] ---[ end trace 7d1e0c0a2b3c4d5f ]---
/tests/anonfs_sock_ops.sh FAIL
Running test anonfs_test.sh
/tests/anonfs_test.sh PASS
[   40.000000] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000000
[   40.000100] CPU: 0 PID: 1 Comm: run_tests.sh Tainted: G      D    O    4.10.0 #1
[   40.000200] [<c010fe9c>] (unwind_backtrace) from [<c010b9d4>] (show_stack+0x10/0x14)
"""

# aarch64 6.13, the same bug (trimmed)
REAL_AARCH64_613 = """\
Running test anonfs_sock_ops.sh
[   20.415403] Unable to handle kernel NULL pointer dereference at virtual address 0000000000000000
[   20.415893] Mem abort info:
[   20.416021]   ESR = 0x0000000086000006
[   20.416202]   EC = 0x21: IABT (current EL), IL = 32 bits
[   20.419053] Internal error: Oops: 0000000086000006 [#1] SMP
[   20.419533] Modules linked in: igloo(O)
[   20.420489] CPU: 0 UID: 0 PID: 290 Comm: send_syscall Tainted: G           O       6.13.0 #1
[   20.421858] pc : 0x0
[   20.422277] lr : sock_do_ioctl+0x60/0x118
[   20.425811] Call trace:
[   20.426174]  0x0 (P)
[   20.426593]  sock_ioctl+0x148/0x320
[   20.429040] ---[ end trace 0000000000000000 ]---
"""

# x86_64 6.13, the RCU warning older drivers print (trimmed)
REAL_X86_RCU = """\
Running test anonfs_stat_test.py
[   18.538337] ------------[ cut here ]------------
[   18.538556] Voluntary context switch within RCU read-side critical section!
[   18.538997] WARNING: CPU: 0 PID: 294 at kernel/rcu/tree_plugin.h:331 rcu_note_context_switch+0x4e0/0x5d0
[   18.539827] Modules linked in: igloo(O)
[   18.540595] CPU: 0 UID: 0 PID: 294 Comm: python3 Tainted: G           O       6.13.0 #1
[   18.541537] RIP: 0010:rcu_note_context_switch+0x4e0/0x5d0
[   18.544482] Call Trace:
[   18.545465]  <TASK>
[   18.547003]  __schedule+0x6e/0x7c0
[   18.547561]  schedule+0x22/0xd0
[   18.547975]  filemap_fault+0xf2/0xc80
[   18.548725]  asm_exc_page_fault+0x26/0x30
[   18.549028] RIP: 0010:strncpy_from_user+0x5d/0xe0
[   18.560000] ---[ end trace 0000000000000000 ]---
/tests/anonfs_stat_test.py PASS
"""


def check(splats, exp):
    got = [(s["kind"], s["test"]) for s in splats]
    assert got == [(a, b) for a, b, _ in exp]
    for s, (_, _, sub) in zip(splats, exp):
        blob = " ".join([s["text"], s.get("where", ""), s.get("comm", "")] + s["also"] + s["body"])
        assert sub in blob, (sub, s)


@pytest.mark.parametrize("name", list(SYNTH))
def test_synthetic(name):
    text, exp = SYNTH[name]
    splats, _ = cs.scan_text(text)
    check(splats, exp)


def test_real_armel_410():
    splats, summ = cs.scan_text(REAL_ARMEL_410)
    check(splats, [("crash", "anonfs_sock_ops.sh", "sock_ioctl"),
                   ("crash", "anonfs_sock_ops.sh", "SyS_setsockopt")])
    assert splats[0]["where"] == "PC is at 0x0"
    assert splats[0]["comm"] == "send_syscall"
    assert summ["normal_end"] and summ["tests_seen"] == 2


def test_real_aarch64_613():
    splats, summ = cs.scan_text(REAL_AARCH64_613)
    check(splats, [("crash", "anonfs_sock_ops.sh", "Unable to handle kernel NULL")])
    assert not summ["normal_end"]


def test_real_x86_rcu_warning():
    splats, _ = cs.scan_text(REAL_X86_RCU)
    check(splats, [("locking", "anonfs_stat_test.py", "Voluntary context switch")])


def _allow(tmp_path, text):
    p = tmp_path / "allow.yaml"
    p.write_text(text)
    return cs.load_allowlist(p)


def _scan(tmp_path, text, allow, arch, kernel):
    c = tmp_path / "console.log"
    c.write_text(text)
    return cs.scan_console(c, allow, arch, kernel)


def test_shipped_allowlist_is_empty(tmp_path):
    # The one entry (an RCU warning from igloo_driver before v0.0.102) went
    # when penguin pinned a fixed driver, so that splat fails the run again.
    allow = cs.load_allowlist(TT / "console_scan_allow.yaml")
    assert allow == []
    assert _scan(tmp_path, REAL_X86_RCU, allow, "x86_64", "6.13")["summary"]["unallowed"] == 1
    for arch, kernel in [("armel", "4.10"), ("aarch64", "6.13"), ("x86_64", "6.13")]:
        assert _scan(tmp_path, REAL_ARMEL_410, allow, arch, kernel)["summary"]["unallowed"] == 2


def test_allowlist_fields(tmp_path):
    allow = _allow(tmp_path, """
- kind: crash
  match: "Unhandled prefetch abort"
  arch: armel
  kernel: "4.10"
  reason: test
""")
    r = _scan(tmp_path, REAL_ARMEL_410, allow, "armel", "4.10")
    assert r["summary"]["unallowed"] == 0 and r["summary"]["splats"] == 2
    assert _scan(tmp_path, REAL_ARMEL_410, allow, "armel", "6.13")["summary"]["unallowed"] == 2
    wrong_kind = _allow(tmp_path, "- kind: warn\n  match: prefetch\n  reason: test\n")
    assert _scan(tmp_path, REAL_ARMEL_410, wrong_kind, "armel", "4.10")["summary"]["unallowed"] == 2
    # `trace` looks at the whole report, not only its headline
    by_trace = _allow(tmp_path, "- match: prefetch\n  trace: SyS_setsockopt\n  reason: test\n")
    r = _scan(tmp_path, REAL_ARMEL_410, by_trace, "armel", "4.10")
    assert [s["allowed"] for s in r["splats"]] == [False, True]


@pytest.mark.parametrize("bad", [
    "- match: x\n",                               # no reason
    "- reason: r\n",                              # no match
    "- match: x\n  reason: r\n  arches: [x]\n",   # unknown key
    "- kind: oops\n  match: x\n  reason: r\n",    # unknown kind
    "match: x\n",                                 # not a list
])
def test_allowlist_rejects_bad_entries(tmp_path, bad):
    with pytest.raises(ValueError):
        _allow(tmp_path, bad)


def test_reports(tmp_path):
    r = _scan(tmp_path, REAL_ARMEL_410, [], "armel", "4.10")
    txt = cs.format_text(r, "armel 4.10")
    assert "FAILED for armel 4.10: 2 splat(s)" in txt
    assert "test=anonfs_sock_ops.sh" in txt and "console.log:3" in txt
    md = cs.format_markdown(r, "armel 4.10")
    assert "**2 splat(s) not allowed**" in md and md.count("| crash |") == 2
    xml = tmp_path / "console_scan.xml"
    cs.write_junit(r, xml, "armel 4.10")
    root = ET.parse(xml).getroot()
    assert root.get("failures") == "2" and root.get("tests") == "2"
    names = [tc.get("name") for tc in root.iter("testcase")]
    assert names == ["kernel_console_clean", "kernel_console:anonfs_sock_ops.sh"]
    clean = _scan(tmp_path, SYNTH["FP end-of-run dump"][0], [], "armel", "4.10")
    assert cs.format_text(clean, "x").startswith("Kernel console scan clean for x")
    cs.write_junit(clean, xml, "x")
    assert ET.parse(xml).getroot().get("failures") == "0"


def test_cli(tmp_path, capsys):
    c = tmp_path / "console.log"
    c.write_text(REAL_X86_RCU)
    allow = tmp_path / "allow.yaml"
    allow.write_text('- match: "Voluntary context switch"\n  arch: x86_64\n  kernel: "6.13"\n  reason: test\n')
    assert cs.main([str(c), "--arch", "x86_64", "--kernel", "6.13", "--allow", str(allow)]) == 0
    assert cs.main([str(c), "--arch", "x86_64", "--kernel", "4.10", "--allow", str(allow)]) == 1
    assert cs.main([str(c), "--arch", "x86_64", "--kernel", "6.13"]) == 1
    assert cs.main([str(c), "--allow", "", "--json"]) == 1
    line = capsys.readouterr().out.strip().splitlines()[-1]
    assert json.loads(line)["summary"]["unallowed"] == 1
    assert cs.main([str(tmp_path / "missing.log")]) == 2


def test_every_signature_kind_has_a_case():
    kinds = {kind for text, exp in SYNTH.values() for kind, _, _ in exp}
    assert kinds == set(cs.SEVERITY), set(cs.SEVERITY) - kinds


def test_no_driver_or_test_specific_allowances_in_the_code():
    # Known splats belong in the allowlist file, where they carry a reason.
    src = (TT / "console_scan.py").read_text()
    assert not re.search(r"anonfs|strncpy_from_user|igloo_", src.split("def scan_text")[1])


def test_taint_summary_and_options():
    _, summ = cs.scan_text("Running test a.sh\ntest_target kernel taint mask: 4096\n" + END)
    assert (summ["taint"], summ["taint_flags"]) == (4096, "O")
    _, summ = cs.scan_text(REAL_ARMEL_410)
    assert summ["taint"] is None
    # D and W and B, each its own splat; a bit the table does not know still fails
    text = "test_target kernel taint mask: %d\n" % (1 << 7 | 1 << 9 | 1 << 5 | 1 << 12 | 1 << 30)
    splats, summ = cs.scan_text(text)
    assert summ["taint_flags"] == "BDOWbit30"
    assert [s["text"].split(":")[0] for s in splats] == [
        "kernel taint B", "kernel taint D", "kernel taint W", "kernel taint bit30"]
    splats, _ = cs.scan_text(text, taint_ok="BDOW")
    assert [s["text"].split(":")[0] for s in splats] == ["kernel taint bit30"]
    assert cs.taint_flags(0) == ""


def test_taint_allowlist_and_report(tmp_path):
    text = "Running test a.sh\ntest_target kernel taint mask: 4608\n" + END
    r = _scan(tmp_path, text, [], "x86_64", "6.13")
    assert r["summary"]["unallowed"] == 1 and r["summary"]["kinds"] == ["taint"]
    assert "Kernel taint: 4608 (OW; expected at most OE)" in cs.format_text(r, "x")
    allow = _allow(tmp_path, '- kind: taint\n  match: "kernel taint W:"\n  reason: test\n')
    assert _scan(tmp_path, text, allow, "x86_64", "6.13")["summary"]["unallowed"] == 0
    clean = _scan(tmp_path, SYNTH["FP clean taint"][0], [], "x86_64", "6.13")
    assert "Kernel taint: 4096 (O; expected at most OE)" in cs.format_markdown(clean, "x")
    c = tmp_path / "console.log"
    c.write_text(text)
    assert cs.main([str(c), "--allow", ""]) == 1
    assert cs.main([str(c), "--allow", "", "--taint-ok", "OEW"]) == 0


def test_untimestamped_splat_is_marked():
    splats, _ = cs.scan_text(SYNTH["split timestamp"][0])
    assert splats[0]["untimestamped"] and "no timestamp" in cs._one_line(splats[0])
    splats, _ = cs.scan_text(SYNTH["warn only"][0])
    assert "untimestamped" not in splats[0]


# ---- --warn-report-only: warnings are listed but do not fail the run

WARN_AND_TAINT = (SYNTH["warn only"][0] + "\ntest_target kernel taint mask: 4608\n" + END)


def test_warn_report_only(tmp_path):
    r = _scan(tmp_path, WARN_AND_TAINT, [], "x86_64", "6.13")
    assert r["summary"]["unallowed"] == 2           # default: WARN and taint W both fail
    c = tmp_path / "console.log"
    r = cs.scan_console(c, [], "x86_64", "6.13", warn_report_only=True)
    assert (r["summary"]["unallowed"], r["summary"]["report_only"], r["summary"]["kinds"]) == (0, 2, [])
    assert [s["kind"] for s in r["splats"] if s.get("report_only")] == ["warn", "taint"]
    txt = cs.format_text(r, "x")
    assert txt.startswith("Kernel console scan clean for x (apart from 2 report-only warning(s))")
    assert "2 warning(s), report only" in txt and "sysfs_warn_dup" in txt
    md = cs.format_markdown(r, "x")
    assert "clean, **2 warning(s)** (report only)" in md and md.count("| report only |") == 2
    xml = tmp_path / "console_scan.xml"
    cs.write_junit(r, xml, "x")
    root = ET.parse(xml).getroot()
    assert root.get("failures") == "0" and "sysfs_warn_dup" in ET.tostring(root, encoding="unicode")
    assert cs.main([str(c), "--allow", ""]) == 1
    assert cs.main([str(c), "--allow", "", "--warn-report-only"]) == 0


@pytest.mark.parametrize("name", ["x86 6.13 BUG unable", "kasan", "soft lockup", "lockdep circular",
                                  "ubsan", "slub debug", "generic BUG", "init sigsegv"])
def test_warn_report_only_keeps_the_rest_fatal(tmp_path, name):
    _scan(tmp_path, SYNTH[name][0], [], "x86_64", "6.13")
    r = cs.scan_console(tmp_path / "console.log", [], "x86_64", "6.13", warn_report_only=True)
    assert r["summary"]["unallowed"] >= 1 and r["summary"]["report_only"] == 0


def test_warn_report_only_keeps_other_taint_fatal(tmp_path):
    # D (an oops) next to W: W is report-only, D still fails the run
    c = tmp_path / "console.log"
    c.write_text("test_target kernel taint mask: %d\n" % (1 << 7 | 1 << 9 | 1 << 12))
    r = cs.scan_console(c, [], warn_report_only=True)
    assert [(s["flag"], bool(s.get("report_only"))) for s in r["splats"]] == [("D", False), ("W", True)]
    assert r["summary"]["unallowed"] == 1 and r["summary"]["kinds"] == ["taint"]


# ---- ConsoleWatch: stop a run whose guest is wedged after a crash

CRASH = SYNTH["x86 6.13 BUG unable"][0]
BOOT = k("Linux version 6.13.0", "Run /init as init process") + "\nRunning test a.sh\n/tests/a.sh PASS\n"


def _feed(watch, steps, after=300):
    """steps: (seconds since start, console text). Returns the first time
    watch.wedged() fires, polling every 2 s up to the last step + ``after``."""
    steps = list(steps)
    t, text = 0.0, ""
    end = steps[-1][0] + after
    while t <= end:
        while steps and steps[0][0] <= t:
            text = steps.pop(0)[1]
        watch.update(text, t)
        if watch.wedged(t):
            return t
        t += 2
    return None


def test_watch_crash_then_silence_stops():
    w = cs.ConsoleWatch(quiet=120)
    fired = _feed(w, [(0, BOOT), (30, BOOT + CRASH)])
    assert fired is not None and 150 <= fired <= 154
    assert w.crash["kind"] == "crash"
    line = cs.describe_wedge(w.crash, w.quiet)
    assert line.startswith("guest wedged after crash splat during test a.sh")
    assert "unable to handle page fault" in line and "quiet for 120 s" in line


def test_watch_crash_then_output_does_not_stop():
    # Output keeps coming after the crash: the guest is alive, never stop.
    steps = [(0, BOOT), (30, BOOT + CRASH)]
    text = BOOT + CRASH
    for t in range(60, 1200, 60):
        text += f"\nRunning test t{t}.sh\n/tests/t{t}.sh PASS"
        steps.append((t, text))
    w = cs.ConsoleWatch(quiet=120)
    assert _feed(w, steps, after=0) is None and w.crash["kind"] == "crash"
    # ...nor when it then ends normally, however long penguin's own shutdown
    # keeps the console quiet
    w = cs.ConsoleWatch(quiet=120)
    assert _feed(w, steps[:-1] + [(steps[-1][0], text + END)], after=600) is None
    # ...but once that output stops, the quiet period runs from the last line
    w = cs.ConsoleWatch(quiet=120)
    fired = _feed(w, steps)
    assert fired is not None and 1140 + 120 <= fired <= 1140 + 124


def test_watch_crash_then_output_resets_quiet_period():
    w = cs.ConsoleWatch(quiet=120)
    for t, text in [(0, BOOT + CRASH), (100, BOOT + CRASH + "\nmore"), (200, BOOT + CRASH + "\nmore\nmore")]:
        w.update(text, t)
        assert not w.wedged(t)
    assert not w.wedged(319) and w.wedged(320)


def test_watch_no_crash_never_stops():
    # A slow, silent guest (no splat, or only report-level ones) is never stopped.
    for text in [BOOT, BOOT + SYNTH["warn only"][0], BOOT + SYNTH["lockdep circular"][0],
                 BOOT + SYNTH["ubsan"][0], SYNTH["FP end-of-run dump"][0], WARN_AND_TAINT]:
        w = cs.ConsoleWatch(quiet=120)
        assert _feed(w, [(0, text)]) is None, text


def test_watch_normal_end_never_stops():
    w = cs.ConsoleWatch(quiet=1)
    assert _feed(w, [(0, BOOT + END)]) is None


@pytest.mark.parametrize("name", ["kasan", "soft lockup", "hung task", "non-end panic", "init sigsegv",
                                  "slub debug", "generic BUG", "arm unable to handle"])
def test_watch_crash_class_kinds(name):
    w = cs.ConsoleWatch(quiet=60)
    assert _feed(w, [(0, BOOT + SYNTH[name][0])]) is not None


def test_watch_respects_the_allowlist(tmp_path):
    allow = _allow(tmp_path, '- kind: crash\n  match: "unable to handle page fault"\n  reason: test\n')
    assert _feed(cs.ConsoleWatch(60, allow, "x86_64", "6.13"), [(0, BOOT + CRASH)]) is None
    assert _feed(cs.ConsoleWatch(60, allow, "x86_64", "6.13"),
                 [(0, BOOT + CRASH + "\n" + SYNTH["kasan"][0])]) is not None


def test_wedge_in_reports(tmp_path):
    r = _scan(tmp_path, BOOT + CRASH, [], "x86_64", "6.13")
    w = cs.ConsoleWatch(quiet=120)
    w.update(BOOT + CRASH, 0)
    r["summary"]["wedged"] = cs.describe_wedge(w.wedged(120), 120)
    assert "guest wedged after crash" in cs.format_text(r, "x")
    assert "**guest wedged after crash" in cs.format_markdown(r, "x")
    xml = tmp_path / "console_scan.xml"
    cs.write_junit(r, xml, "x")
    total = ET.parse(xml).getroot().find("testcase")
    assert "guest wedged after crash" in total.find("failure").get("message")


# ---- test.py's watcher thread: runs `penguin down` on a wedge, and only then

@pytest.fixture
def ttpy(monkeypatch):
    pytest.importorskip("click")
    monkeypatch.syspath_prepend(str(TT))
    spec = importlib.util.spec_from_file_location("test_target_test_py", TT / "test.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeProc:
    """A run that lasts until stopped, or until `life` polls have passed."""

    def __init__(self, life=None):
        self.life = life
        self.polls = 0
        self.stopped = False

    def poll(self):
        self.polls += 1
        if self.stopped or (self.life is not None and self.polls > self.life):
            return 1
        return None


def _run_watcher(ttpy, monkeypatch, tmp_path, console_steps, life=None):
    """Drive _watch_console with a fake clock (2 s per poll) and a console
    that changes as console_steps says ({poll number: text})."""
    run = tmp_path / "results" / "1"
    run.mkdir(parents=True)
    console = run / "console.log"
    clock = {"t": 0.0, "n": 0}
    proc = FakeProc(life)
    downs = []

    def sleep(s):
        clock["t"] += s
        clock["n"] += 1
        if clock["n"] in console_steps:
            console.write_text(console_steps[clock["n"]])

    def stop(p, name):
        downs.append((name, clock["t"]))
        p.stopped = True

    monkeypatch.setattr(ttpy.time, "sleep", sleep)
    monkeypatch.setattr(ttpy.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(ttpy, "latest_results", lambda: run)
    monkeypatch.setattr(ttpy, "_stop_run", stop)
    wedge = []
    ttpy._watch_console(proc, tmp_path / "results" / "0", cs.ConsoleWatch(quiet=120), "test_target", wedge)
    return downs, wedge


def test_watcher_stops_wedged_run(ttpy, monkeypatch, tmp_path):
    downs, wedge = _run_watcher(ttpy, monkeypatch, tmp_path, {1: BOOT, 10: BOOT + CRASH})
    assert len(downs) == 1 and downs[0][0] == "test_target"
    assert 20 + 120 <= downs[0][1] <= 20 + 124
    assert wedge and wedge[0].startswith("guest wedged after crash")


def test_watcher_leaves_live_runs_alone(ttpy, monkeypatch, tmp_path):
    # crash then steady output, and a slow run with no crash: never stopped
    steps = {1: BOOT, 10: BOOT + CRASH}
    for n in range(20, 600, 20):
        steps[n] = steps[max(steps)] + f"\nline {n}"
    assert _run_watcher(ttpy, monkeypatch, tmp_path, steps, life=600) == ([], [])
    assert _run_watcher(ttpy, monkeypatch, tmp_path / "b", {1: BOOT}, life=600) == ([], [])


def test_stop_run_sends_sigterm_to_the_named_container(ttpy, monkeypatch):
    calls = []
    monkeypatch.setattr(ttpy.subprocess, "run", lambda cmd, **kw: calls.append(cmd))

    class P:
        def wait(self, timeout=None):
            return 1

    monkeypatch.delenv("PENGUIN_NAME_SUFFIX", raising=False)
    ttpy._stop_run(P(), "test_target")
    monkeypatch.setenv("PENGUIN_NAME_SUFFIX", "pod7")
    ttpy._stop_run(P(), "test_target")
    assert calls == [["docker", "stop", "-t", "60", "test_target"],
                     ["docker", "stop", "-t", "60", "test_target-pod7"]]


# ---- ConsoleWatch stall: a console silent for `stall` s before the suite
# finished, crash or no crash

def _feed_stall(watch, steps, after=600):
    """Like _feed, for watch.stalled()."""
    steps = list(steps)
    t, text = 0.0, ""
    end = steps[-1][0] + after
    while t <= end:
        while steps and steps[0][0] <= t:
            text = steps.pop(0)[1]
        watch.update(text, t)
        if watch.stalled(t):
            return t
        t += 2
    return None


TAINT_END = "test_target kernel taint mask: 12288\n"


def test_stall_silent_console_stops_and_names_the_test():
    text = BOOT + "Running test slow.sh\n"
    w = cs.ConsoleWatch(quiet=120, stall=150)
    fired = _feed_stall(w, [(0, BOOT), (40, text)])
    assert fired is not None and 40 + 150 <= fired <= 40 + 152
    assert w.crash is None and w.test == "slow.sh" and w.last_line == "Running test slow.sh"
    line = cs.describe_stall(w, fired)
    assert line.startswith("guest console silent for 150 s during test slow.sh")
    assert "'Running test slow.sh'" in line and "stall_diagnostics.txt" in line


def test_stall_steady_output_never_stops():
    steps, text = [], BOOT
    for t in range(0, 3000, 140):           # a line every 140 s, for 50 minutes
        text += f"Running test t{t}.sh\n"
        steps.append((t, text))
    assert _feed_stall(cs.ConsoleWatch(stall=150), steps, after=0) is None


def test_stall_output_resets_the_silence():
    w = cs.ConsoleWatch(stall=150)
    for t, text in [(0, BOOT), (140, BOOT + "x\n"), (280, BOOT + "x\ny\n")]:
        w.update(text, t)
        assert not w.stalled(t)
    assert not w.stalled(429) and w.stalled(430)


def test_stall_not_after_the_suite_finished():
    # penguin's own shutdown after the last test can be quiet for a long time
    for tail in [TAINT_END, TAINT_END + END, END]:
        w = cs.ConsoleWatch(stall=150)
        assert _feed_stall(w, [(0, BOOT), (60, BOOT + tail)], after=1200) is None, tail
        assert w.finished


def test_stall_disabled_by_zero():
    assert _feed_stall(cs.ConsoleWatch(stall=0), [(0, BOOT)], after=3000) is None


def test_stall_before_wedge_mentions_the_crash():
    w = cs.ConsoleWatch(quiet=120, stall=60)
    fired = _feed_stall(w, [(0, BOOT + CRASH)])
    assert fired == 60 and w.wedged(fired) is None
    assert "earlier crash splat at console.log:" in cs.describe_stall(w, fired)


def test_stall_test_marker_split_across_reads():
    w = cs.ConsoleWatch(stall=150)
    w.update(BOOT + "Running te", 0)
    w.update(BOOT + "Running test split.sh\n", 2)
    assert w.test == "split.sh"


def test_stall_longest_silence():
    w = cs.ConsoleWatch(stall=150)
    text = BOOT
    for t, add in [(0, ""), (10, "Running test b.sh\n"), (100, "/tests/b.sh PASS\n"),
                   (110, "Running test c.sh\n"), (130, TAINT_END)]:
        text += add
        w.update(text, t)
    w.update(text + END, 900)               # shutdown silence does not count
    assert w.longest == (90, "b.sh")
