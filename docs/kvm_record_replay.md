# KVM Record/Replay: Problems and Fixes

As of 2026-11-12.

The ac88u firmware now records under penguin on KVM (Cortex-A57 host) and replays exactly on TCG. A 120 s recording of 27.6G instructions and 499k exits replayed with registers, system registers and RAM equal at the end. Below are the problems found along the way, in the order they came up, and what fixed each one. Numbers in parentheses are patches in the qemu_builder `rr_kvm` series.

## 1. Timing events on KVM

QEMU's record/replay times events by TCG's instruction count, and KVM has no equivalent. The recorder uses the A57's PMU (Performance Monitoring Unit) instead: hardware counters that count a chosen event, here instructions retired by the guest only.

- **Most PMU events are unusable on the A57.** 0x0C and 0x21 read 0, and 0x76 is speculative. Only INST_RETIRED (0x08) is exact.
- **KVM handles many exits without telling QEMU**: host interrupts, emulated system registers, stage-2 faults, WFI. A KVM patch would have meant rebuilding and rebooting the host kernel. Instead, `rr-helper.py` (a BPF program, run as root) watches the `kvm_exit` tracepoint and sends SIGUSR2 to the vCPU thread, so every exit comes back to QEMU. The signal must target that thread, or it can kill another QEMU thread.
- **Instructions KVM emulates don't count as retired**: trapped system-register accesses, MMIO, trapped WFE and SMC. The recorder adds them back by exit type, except when KVM answers by injecting an exception. A calibration suite compares the KVM count with TCG's, one instruction class at a time.

## 2. Making TCG behave like the A57

The calibration suite found seven differences between TCG and the hardware; each is fixed in TCG.

| Difference | Fix | Patch |
| --- | --- | --- |
| TCG counted instructions that take an UNDEF or breakpoint exception; the hardware doesn't | icount counts only instructions that execute | 0013 |
| SWP, SETEND and the CP15 barriers are UNDEFINED on the A57 (given this kernel's settings) and the guest kernel emulates them; TCG executed them, so the replay diverged at the first SWP | TCG UNDEFs them as the hardware does | 0014 |
| ID registers and the timer frequency differed | New `idregs-file=` CPU property loads the values the recorder dumps from the real vCPU | 0015 |
| TCG implemented the PMU registers with `pmu=off`; KVM rejects them | PMU registers UNDEFINED without the PMU feature | 0016 |
| TCG overcounted after a failed CP15 access: the exception was raised without unwinding, so the count depended on how TCG split code into blocks | Unwind before raising | 0017 |
| TCG cleared the condition flags on exception entry to AArch64; the A57 keeps them | Keep NZCV | 0023 |
| TCG zeroed the upper 32 bits of the 64-bit registers while 32-bit code ran; the A57 keeps them (the architecture allows either). Found on ac88u's armel userland | A replay keeps them | 0026 |

## 3. Store-exclusive failures

These were the hardest part. Any exit between a load-exclusive and its store-exclusive makes the store fail, and the guest retries.

- **The design changed.** The first design rewound every exit that landed in such a window. Experiments showed that on the A57 every exit fails the store, so the failure follows exactly from the exit's count. The recorder just logs exits, and the replay clears TCG's exclusive monitor at the same counts. No rewinding is needed.
- **Some store-exclusives fail with no exit at all.** In a synthetic loop this was about 1 in 7.5e8. Under the real kernel it was frequent: about 1,200 in 90 s, mostly right after guest page faults, and at the same counts in separate recordings, so not noise.
    - The recorder arms a PMU overflow on every failure (event STREX_FAIL_SPEC), so an exit follows a few instructions later.
    - The replay counts its own failures (0024). When an interval comes out short, it rolls back to a checkpoint and forces failures on candidate store-exclusives until the PC, the failure count and the registers all match. Any candidate of the right length gives the same state.
    - Checkpoints keep their RAM copy current through dirty-page tracking; copying all 2 GB each time was too slow.
- **The cause of the page-fault failures is still unknown.** It doesn't affect correctness, because each failure now produces an exit.

## 4. Recorder and replayer plumbing

- **Initial state.** The log starts with a snapshot: core registers, 184 system registers and all of RAM (written sparse). Taken before the first entry, it held placeholder values the hardware never keeps, so it is taken at the first exit. Loading it on TCG needed special cases: KVM's IDs for two timer registers are swapped, and three registers TCG doesn't define are written directly.
- **Stale host cache.** About 1 recording in 6 had a wrong RAM digest at the end. A guest with its MMU off writes around the caches, and the recorder's earlier read of RAM had left stale lines in the host cache. The recorder now flushes the cache over RAM before each read of it.
- **QEMU writing guest RAM** (DMA, virtio rings, penguin's mailbox).
    - A hook in physmem.c logs every such write (0021).
    - Buffers handed out as raw pointers are compared against a shadow copy before each KVM_RUN.
    - The main QEMU lock (BQL) decides when each write lands relative to the guest. Two races, visible only with the host CPUs loaded, logged writes at the wrong count. A thread waiting for the lock now kicks the vCPU out, and the recorder holds the lock until the exit is fully logged.
- **Register changes QEMU never sees.** KVM answers PSCI and SMCCC calls in the kernel and changes x0–x3, so the recorder logs the registers after each HVC or SMC. QEMU sometimes writes back unchanged registers mid-MMIO, so a write-back is logged only if something changed.
- **Exception entries don't retire an instruction**, so an event "after N instructions" can fall before or after one. When the PC doesn't match at an event, the replay steps through exception entries one at a time until it does.
- **Devices that can't be recorded are refused at start-up**: vhost devices write guest RAM from outside QEMU, and ioeventfd completes MMIO writes inside KVM without a count.

## 5. Guest timekeeping

The guest reads the timer counter directly, which Armv8.0 cannot trap, so each read would give a different value on replay. To avoid modifying the guest kernel, the recorder rewrites each timer-read instruction in guest RAM before the guest first runs. Each becomes a read of an ID register that does trap, and the recorder supplies and logs the real timer value. The kernel binary on disk is untouched.

- **The first marker register didn't trap.** The A57 reads that reserved encoding as zero without trapping, and the guest spun on a zero counter. The recorder now uses ID_AA64AFR0_EL1, which this kernel never reads.
- **The vDSO is skipped.** User-space reads of ID registers don't reach the hypervisor, and penguin's `clocksource=jiffies` keeps that path unused anyway.
- **OpenSSL reads the counter from user space.** The 32-bit libcrypto uses it to seed its RNG, and user code comes from disk, so it can't be rewritten. The recorder turns off user-space counter access while recording; OpenSSL detects this and works without it.

## 6. Problems only the real ac88u guest showed

Five problems appeared only with the full firmware, plus a build error from one of the fixes.

| Problem | Fix | Patch |
| --- | --- | --- |
| The kernel's flash probe writes a command and reads back in command mode; the replay keeps devices out, so its flash stayed in ROM mode | Writes to ROM devices reach the device in a replay | 0025 |
| Two exits in one KVM_RUN: the signal handler kept only the last signal, a trap hid behind an interrupt exit, and the guest read 0 from the counter | Signals are counted, and a trap takes priority | recorder |
| A page fault taken too early: TCG's next-block lookup raised an instruction-fetch fault after the instruction budget was spent, before the log's events at that count; the A57 took it after | The lookup stops at the end of the budget in a replay | 0027 |
| A false RAM mismatch from DMA buffers the recorder still had mapped | Their digests use the shadow copy | recorder |
| A link error in KVM-only builds: 0026 referenced a TCG-only symbol | `CONFIG_TCG` guard | 0026 |

To track these down, both sides gained debug switches: forced exits, register checks at every exit, page-level RAM digests, replay tracing from a given count, and dumps of differing pages.

## 7. Penguin integration

Recording is turned on with `core.rr_record: true` and the wrapper's `--rr` flag (penguin branch `rr_kvm`).

- **Docker blocks `perf_event_open`** without CAP_PERFMON, so `--rr` adds it.
- **The image build failed.** The vhost-net substitution in `flake.nix` didn't match where qemu_builder keeps its configure flags.
- **Recording needs a different setup**: QEMU's own GICv2, ioeventfd and vhost-net off, no VPN, one CPU. `core.rr_record` applies the settings and refuses the VPN and more than one CPU.
- **`docker load` overwrites `rehosting/penguin:latest`.** The RR image is tagged `rehosting/penguin:rr`, and `:latest` was pointed back at the previous image after each load.

## 8. 32-bit (armel) guest kernels (2026-11-12)

ac88u with the 32-bit 4.10 kernel (`-cpu host,aarch64=off`, penguin branch `rr_kvm32`) also records and replays exactly: a 150 s recording of 11.0G instructions and 537k exits, with page-sized RAM digests every 250M instructions, matched throughout and at the end.

- **The kernel must be in RAM uncompressed before it runs**, or the timer reads can't be rewritten. With `core.rr_record`, penguin boots `uImage.armel` (linux_builder `kvm_arm32`) in place of `zImage.armel`: the same kernel, in a U-Boot header that loads it at the RAM base + 0x8000. QEMU puts a raw Image at +0x10000, which the kernel's PHYS_OFFSET check rejects.
- **AArch32 timer reads.** Each MRC of a TVAL or CTL and MRRC of CNTPCT, CNTVCT or a CVAL becomes an MRC of ID_AFR0 (which also traps); for an MRRC the recorder sets both registers. 9 sites in this kernel, plus 2 in the vDSO, left alone.
- **Registers the A57 doesn't keep as TCG did**, all from v7 values a v8 core reserves, and none trapped once the caches are on:

| Difference | Patch |
| --- | --- |
| FPEXC bits [10:8] read as 0b111 (RES1 from v8); TCG kept only EN | 0028 |
| SCTLR bit 6 is RES0 from v8 (THEE); Linux's v7 SCTLR value sets it. The kernel reads SCTLR on every entry from user mode (CONFIG_ALIGNMENT_TRAP) | 0028 |
| The short-descriptor IFSR has no Domain field; TCG put the domain in bits [7:4] | 0030 |
| An LDM whose later load faults: TCG had already written the earlier registers, the A57 leaves them (the architecture allows either) | 0031 |
| TTBR0/1 bits [63:32], unused with short descriptors: the A57 zeroes them on a 32-bit write | not compared |

- **A failed store-exclusive at almost every return to user.** The kernel clears the exclusive monitor with a dummy `strex` (for Cortex-A15 erratum 830321), which fails, so the recorder exits after each. The replay's checkpoint per failure walked the whole 2 GB dirty bitmap page by page, 93% of its time; it now jumps to the next dirty page (0029). About 300k failures in 150 s replay in about 2 minutes.
- **A watch lost through a shared pointer.** Mappings of the same RAM share its host pointer. The hypercall plugin holds the mailbox's shared page mapped, and the portal flag write maps the same page for a moment; its unmap removed the held mapping's watch, so the guest's hypercall filter, published later through it, was never logged. The guest then made hypercalls in the recording that the replay skipped. An unmap now drops the newest watch on its pointer. This affected 64-bit guests too.

## Still open

- Why the A57 fails so many store-exclusives after page faults.
- Where the rare double exits per KVM_RUN come from (they are handled correctly).
- Not supported yet: 9p, multiple CPUs, guest reset and resuming after a stop. Timer reads in modules loaded later, and Thumb-2 32-bit kernels, aren't covered either.
- Writes through a held mapping from a thread other than the vCPU's, while the guest runs, are logged only at the next KVM_RUN; none were seen on ac88u.
