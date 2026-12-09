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
