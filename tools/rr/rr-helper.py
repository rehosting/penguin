#!/usr/bin/env python3
"""Root-side helper for KVM record/replay. Run with:
    sudo python3 tools/rr/rr-helper.py [--log <path>]   (default: tools/rr/build/helper.log)

1. Exit forwarding. Stock KVM handles host interrupts and many traps (stage-2
   faults, emulated system registers) without returning to userspace. A
   recorder or replayer never sees those exits, and one that lands inside an
   LDREX/STREX window silently makes the STREX fail. On every kvm_exit from an
   opted-in vCPU thread, this sends that thread a signal (thread-directed):
   SIGUSR2, or a real-time signal for exits where KVM emulated an instruction.
   KVM checks for pending signals before re-entering the guest, so KVM_RUN
   returns -EINTR and userspace can rewind the window. The signal number
   encodes the exit class (see exit_signal() below). kvm_exit fires with
   interrupts enabled, so the signal is set right away rather than deferred.

   Opt-in is by thread name: the experiment binaries (kvmcount, kvmbp), and
   QEMU vCPU threads named "rr CPU <n>/KVM", which the record/replay QEMU uses.
   Anything else would die of an unexpected SIGUSR2, so it is never signalled.

2. Exit census. For every other KVM thread, count exits by (pid, guest PC,
   exit type, ESR class) and append the table to the log every 30 s.
"""
import argparse
import ctypes
import os
import signal
import sys
import time

from bcc import BPF

PROG = r"""
struct key_t {
    u32 pid;
    int ret;
    u32 esr_ec;
    u64 pc;
};
BPF_HASH(census, struct key_t, u64, 65536);
BPF_ARRAY(forwarded, u64, 2);   // [0] = signals sent, [1] = send failures

static __always_inline int opted_in(const char *c)
{
    // "kvmcount", "kvmbp", "rr CPU <n>/KVM"
    if (c[0] == 'k' && c[1] == 'v' && c[2] == 'm' &&
        ((c[3] == 'c' && c[4] == 'o' && c[5] == 'u' && c[6] == 'n' && c[7] == 't' && c[8] == 0) ||
         (c[3] == 'b' && c[4] == 'p' && c[5] == 0)))
        return 1;
    if (c[0] == 'r' && c[1] == 'r' && c[2] == ' ' && c[3] == 'C' && c[4] == 'P' && c[5] == 'U')
        return 1;
    return 0;
}

// The signal says what kind of exit it was, so userspace can account for
// instructions KVM emulated in the kernel: those never retire in the guest,
// so the guest-only PMU count misses them, while TCG's icount includes them.
//   SIGUSR2  no instruction consumed: interrupt, SError, stage-2 abort
//   40       WFI/WFE trapped and skipped
//   41       CP15/CP14 (AArch32 system register) access trapped and emulated
//   42       AArch64 system register access trapped and emulated
//   43       HVC
//   44       SMC
//   45       any other trap
// (Kernel signal numbers: glibc's SIGRTMIN is 34, so 40-45 are SIGRTMIN+6..+11.)
static __always_inline u32 exit_signal(int ret, u32 ec)
{
    if (ret != 2)                       // ARM_EXCEPTION_TRAP
        return SIGUSR2;
    switch (ec) {
    case 0x20: case 0x24:               // instruction/data abort from a lower EL
        return SIGUSR2;
    case 0x01: return 40;
    case 0x03: case 0x04: case 0x05: case 0x06: case 0x0c: return 41;
    case 0x18: return 42;
    case 0x12: case 0x16: return 43;
    case 0x13: case 0x17: return 44;
    }
    return 45;
}

TRACEPOINT_PROBE(kvm, kvm_exit)
{
    char comm[16] = {};
    bpf_get_current_comm(&comm, sizeof(comm));
    if (opted_in(comm)) {
        int idx = bpf_send_signal_thread(exit_signal(args->ret, args->esr_ec)) ? 1 : 0;
        u64 *v = forwarded.lookup(&idx);
        if (v)
            __sync_fetch_and_add(v, 1);
        return 0;
    }
    struct key_t k = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .ret = args->ret,
        .esr_ec = args->esr_ec,
        .pc = args->vcpu_pc,
    };
    census.increment(k);
    return 0;
}
"""


def main():
    ap = argparse.ArgumentParser()
    # Next to this script, not ~: under sudo, ~ is /root.
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--log", default=os.path.join(here, "build", "helper.log"))
    ap.add_argument("--interval", type=int, default=30)
    a = ap.parse_args()

    b = BPF(text=PROG.replace("SIGUSR2", str(int(signal.SIGUSR2))))
    print(f"rr-helper: forwarding exits for kvmcount/kvmbp/'rr CPU n/KVM'; census -> {a.log}",
          flush=True)
    stop = False

    def on_term(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    with open(a.log, "a") as log:
        os.chmod(a.log, 0o644)
        if "SUDO_UID" in os.environ:    # leave the log owned by the invoking user
            os.chown(a.log, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        while not stop:
            for _ in range(a.interval):
                if stop:
                    break
                time.sleep(1)
            census = b["census"]
            fwd = b["forwarded"]
            sent, failed = fwd[ctypes.c_int(0)].value, fwd[ctypes.c_int(1)].value
            totals = {}
            lines = []
            for k, v in census.items():
                totals[k.pid] = totals.get(k.pid, 0) + v.value
                lines.append(f"@census[{k.pid}, {k.pc}, {k.ret}, {k.esr_ec}]: {v.value}")
            census.clear()
            log.write(time.strftime("=== %Y-%m-%d %H:%M:%S\n"))
            for pid, n in sorted(totals.items()):
                log.write(f"@census_total[{pid}]: {n}\n")
            log.write("\n".join(lines) + ("\n" if lines else ""))
            log.write(f"@forwarded: sent={sent} failed={failed}\n")
            log.flush()


if __name__ == "__main__":
    sys.exit(main())
