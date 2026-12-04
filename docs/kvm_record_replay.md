# KVM Record/Replay

As of 2026-12-02.

Penguin can record a guest running under KVM and replay the recording, instruction for instruction, under QEMU's TCG emulator. The recording costs little enough that the guest stays usable (a web UI answers in about 75 ms instead of about 37 ms). The replay can then be run as often as needed, and it is exact: at the end, and at every check along the way, its registers, system registers and RAM equal the recorded guest's.

It works on a Cortex-A57 host (AMD Seattle) for the ac88u firmware, with either guest kernel penguin offers it: the arm64 4.10 kernel and the 32-bit armel 4.10 kernel, both with an armel userland and one vCPU. A run can also be recorded from a snapshot, so that only the part after a long unrecorded run is recorded.

Contents:

1. [User guide](#1-user-guide)
2. [How it works](#2-how-it-works)
3. [The changes that made it work](#3-the-changes-that-made-it-work)
4. [Limits and open questions](#4-limits-and-open-questions)

## 1. User guide

### 1.1 What you need

- **A Cortex-A57 host with KVM.** Other CPUs will need the calibration suite rerun (section 4).
- **An image with the record/replay QEMU**, such as the one built in section 1.8 (locally tagged `rehosting/penguin:rr32-snap`). It has the recorder, `core.rr_record`/`core.rr_prepare`, the snapshot work, and the armel kernel with its `uImage.armel`.
- **The exit forwarder, running as root on the host** while recording: `sudo python3 tools/rr/rr-helper.py`. It needs bcc. It and the scripts mentioned below are in `tools/rr/` in this repository; the commands below run from the repository's top directory.
- **For replay**, a `qemu-system-aarch64` built from the same QEMU fork (qemu_builder branch `rr_kvm`). The image has the replayer only inside its TCG library, and penguin has no replay command.
- **A config with `execution_mode: kvm`.** For ac88u that's `config.yaml` (arm64 kernel) or `config_kvm32.yaml` (armel kernel).

### 1.2 Record a run

1. Start the forwarder in a terminal on the host and leave it running:

       sudo python3 tools/rr/rr-helper.py

2. Add `core.rr_record: true` to the config, for instance with a settings file listed in the config's `patches`. Don't name it `patch_*.yaml`: penguin applies those to every run of the project.

       # rr_record.yaml
       core:
         rr_record: true

3. Run with the wrapper's `--rr` flag, which gives the container CAP_PERFMON for the PMU, and a `--timeout`:

       ./penguin --image rehosting/penguin:rr32-snap --rr \
           run --config projects/ac88u/config_rr.yaml --timeout 150 projects/ac88u

   The recording ends when the VM stops. `--timeout` stops it cleanly, which writes the END record.

4. The recording is `results/<n>/rr.log` (plus `.ram` and `.idregs`). QEMU's stderr ends with a summary: `rr-record: .../rr.log: 5025683217 instructions, 329724 exits, ...`.

`tools/rr/penguin-record.sh` does steps 2 and 3. It writes `CONFIG_rr.yaml` from your config plus `rr_record.yaml`, reserves the results directory, and runs penguin with `--rr` and tap networking on 192.168.64.0/24:

    tools/rr/penguin-record.sh -i rehosting/penguin:rr32-snap -n -t 150 projects/ac88u                       # arm64 kernel
    tools/rr/penguin-record.sh -i rehosting/penguin:rr32-snap -n -c config_kvm32.yaml -t 150 projects/ac88u  # armel kernel

`-n` runs the image as built. Without it the script uses `--dev`, which runs your live penguin source, with the kernel directories given by `-s` (default `~/kvm-kernels` and `~/kvm-kernels-mailbox`; `-s none` for the image's). `RR_KVM_LIB=<libqemu-kvm-aarch64.so>` mounts a QEMU library built outside the image in place of the image's.

### 1.3 Replay a recording

On the host:

    qemu-system-aarch64 -accel tcg,rr-replay=results/<n>/rr.log -icount shift=0 \
        -cpu cortex-a57,pmu=off,idregs-file=results/<n>/rr.log.idregs,cntfrq=<F>[,aarch64=off] \
        -M virt,gic-version=2 -m 2G -nographic -nic none -monitor none -serial none

- `-m` is the recording's `core.mem`.
- `cntfrq` is the `# cntfrq=` line of `rr.log.idregs`.
- `aarch64=off` is needed for a recording of the armel kernel.

`tools/rr/penguin-replay.sh results/<n>` fills these in from the results directory's `core_config.yaml`. It runs `$QEMU` if set, else `~/qemu-dev-rr/build/qemu-system-aarch64` if it exists, else `qemu-system-aarch64` from `PATH`.

A replay prints its progress every 30 s (`RR_REPLAY_PROGRESS=<seconds>` to change it, 0 for never), and ends with either:

- `rr-replay: OK: <n> instructions, <n> exits, ... registers, system registers and RAM match`, or
- `rr-replay: DIVERGED at count <n>, pc <pc>, log event <n>: <what differed>`.

Replays run at 55–85M instructions/s for the arm64 kernel and about 33M/s for armel. That's about 3–4 times the recording's duration for arm64, and more for armel. A recording of 27G instructions (2 minutes of ac88u booting) replays in 5–8 minutes on arm64.

### 1.4 Record only what follows a long run

1. **Run unrecorded on the recording machine, and save a snapshot when ready.** The config needs `core.rr_prepare: true`, plus a `core.snapshot` section with `save_at: manual` (save on request) or `save_at: readiness`. With manual saving, turn on the RemoteCtrl plugin and ask through its socket:

       # rr_prepare_run.yaml, in the config's patches
       core:
         rr_prepare: true
         snapshot:
           tag: boot
           save_at: manual
           stop_after_save: true     # false: keep running after the save
       plugins:
         remotectrl:
           enabled: true

       # from another terminal, when you want the snapshot:
       python3 - results/<n>/remotectrl.sock <<'EOF'
       import json, socket, sys
       c = socket.socket(socket.AF_UNIX); c.connect(sys.argv[1])
       c.sendall(json.dumps({"type": "snapshot", "action": "save", "tag": "boot", "when": "now"}).encode())
       c.shutdown(socket.SHUT_WR); print(c.recv(4096).decode())
       EOF

   `rr_prepare` needs neither `--rr` nor the forwarder. The guest pauses for about 1.5 s while it saves.

2. **Record from the snapshot**: the same config with `core.rr_record: true` and `core.snapshot.boot_from: boot`, or:

       tools/rr/penguin-record.sh -i rehosting/penguin:rr32-snap -n -b boot [-c config_kvm32.yaml] -t 150 projects/ac88u

   The recording run must use the same kernel files as the run that saved the snapshot. Otherwise the snapshot's fingerprint no longer matches, and penguin refuses to load it. For the `--dev` form of `penguin-record.sh`, `-s none` uses the image's kernels.

3. **Replay as in section 1.3.** `rr.log.ram` then holds the restored RAM.

A snapshot loads in about 1 s. The whole recording run reaches the web UI about 13 s after launch, most of it penguin's own startup.

Two 150 s recordings from snapshots saved a minute after the web UI came up:

| Kernel | Instructions | Log | Replay |
|---|---|---|---|
| armel | 5.01G | 32 MB | OK |
| arm64 | 5.52G | 44 MB | OK in 3m13s |

### 1.5 Debug switches

These are environment variables. `penguin-record.sh` passes `RR_RECORD_*` into the container.

| Variable | Effect |
|---|---|
| `RR_RECORD_EXIT_EVERY=N` | Force an exit every N instructions (PMU overflow) |
| `RR_RECORD_CHECK_ALL=1` | A full-register CHECK at every exit |
| `RR_RECORD_DIGEST_EVERY=N` | RAM digests in a CHECK every N instructions. Large logs if N is small. |
| `RR_RECORD_CHUNK_SHIFT=12` | Page-sized RAM digests, instead of 2 MB |
| `RR_REPLAY_PROGRESS=S` | Progress line every S seconds |
| `RR_REPLAY_LOG_FROM=N` | Turn on `-d in_asm,exec,cpu,int,nochain` from count N |
| `RR_REPLAY_TRACE_STXR=1` | Trace the store-exclusive failure search |

On a divergence, the replay writes the differing RAM pages to `rr.log.diff/`.

### 1.6 Measuring snapshot load times

`tools/rr/snapshot-timing.sh` saves ac88u through RemoteCtrl a minute after its web UI comes up. It then boots from the snapshot N times and times each boot to the first web reply. With a QEMU library built with `tools/rr/snapshot-timing.patch` (passed as `RR_KVM_LIB`), it also prints how long the savevm and the loadvm themselves took.

### 1.7 Things to watch for

- **Without the forwarder running**, `penguin-record.sh` refuses to start. Using penguin directly, the recording would miss exits and fail to replay.
- **Only the first VM stop is recorded.** A guest reboot or a pause ends the recording.
- **`docker load` re-tags `rehosting/penguin:latest`.** After loading an image built from this branch, point `:latest` back at the image you had.

### 1.8 Building the image

This builds penguin branch `kvm` with the record/replay QEMU and the armel kernel:

    nix build .#dockerImage \
      --override-input linux-builder 'git+file:///path/to/linux_builder?ref=kvm' \
      --override-input igloo-driver <igloo_driver branch kvm kernels, built against that linux_builder> \
      --override-input penguin-qemu 'git+file:///path/to/qemu_builder?ref=rr_kvm' \
      --no-write-lock-file --accept-flake-config -o result-image
    docker load < result-image

- The kernels are x86_64 builds, so on the aarch64 host they need a remote x86_64 builder: see [nix_remote_builder.md](nix_remote_builder.md).
- When linux_builder changes, every kernel rebuilds. That takes about 2 hours with the remote x86_64 builder.
- A QEMU or penguin change alone takes about 45 minutes.
- For quicker QEMU iterations, build only `libqemu-kvm-aarch64.so` inside `nix develop 'git+file:///path/to/qemu_builder?ref=rr_kvm#penguin-qemu'` and mount it with `RR_KVM_LIB`, which takes about a minute.

## 2. How it works

### 2.1 Record on KVM, replay on TCG

A run under KVM is not reproducible: device input, interrupts and timer values arrive whenever they arrive. Everything else the guest does follows from its state. So the recorder logs only the inputs, each stamped with the number of guest instructions executed before it, and the replay feeds the same inputs at the same counts.

QEMU's own record/replay works only under TCG, because it counts instructions with TCG's icount, which KVM doesn't have. Here the two halves run on different accelerators:

- **Recording**, under KVM at near-native speed: `-accel kvm,kernel-irqchip=off,rr-record=LOG -cpu host,pmu=off`.
- **Replay**, under TCG, where icount can stop the vCPU at any exact count: `-accel tcg,rr-replay=LOG -icount shift=0 -cpu cortex-a57,pmu=off,idregs-file=LOG.idregs`.

Both use the same machine (`-M virt,gic-version=2`) and RAM size. The replay needs no kernel, disk or devices: it starts from the RAM and registers in the log, and every device access comes from the log.

This only works if TCG executes guest code exactly as the A57 does, instruction for instruction and count for count. Making that true was most of the work (section 3.2).

### 2.2 Counting guest instructions under KVM

The recorder counts with the A57's PMU (Performance Monitoring Unit), whose event INST_RETIRED (0x08), filtered to the guest only, counts the instructions the guest retires exactly. The other candidate events are unusable on the A57. Two corrections make it equal TCG's count:

- **Every exit has to reach QEMU.** KVM handles many exits itself, without returning to QEMU: host interrupts, emulated system registers, stage-2 faults. An exit can change what the guest does next (section 2.4), so the recorder must see it. Rather than patch the host kernel, a BPF program (`rr-helper.py`, run as root on the host) watches the `kvm:kvm_exit` tracepoint. For every exit of a recording vCPU thread (named `rr CPU n/KVM`), it sends that thread a signal, which makes KVM_RUN return to QEMU. The signal number tells the recorder what kind of exit it was.
- **Instructions KVM emulates don't count as retired**: trapped system-register accesses, MMIO, trapped WFI/WFE and SMC. The recorder adds them back by exit type, except where KVM answered by injecting an exception. A calibration suite of 40 small guests checks the KVM count against TCG's, one instruction class at a time.

### 2.3 What the recorder logs

The recorder is `target/arm/kvm-rr.c` in the QEMU fork. A recording is three files in the run's results directory:

| File | Contents |
|---|---|
| `rr.log` | The event log (format version 7) |
| `rr.log.ram` | All of guest RAM at the start of the recording, written sparse (a 2 GB file on paper, much less on disk) |
| `rr.log.idregs` | The host vCPU's ID registers and timer frequency, which the replay's CPU takes on (`idregs-file=`) |

The recording starts at the vCPU's first exit, not before its first entry: before then, KVM's copies of the system registers hold placeholder values the hardware never keeps. At that exit it saves the core and SIMD registers, 184 system registers and RAM. The host cache is flushed over RAM before every read of it, since a guest with its MMU off writes around the cache.

Then, after each KVM_RUN, it logs events at the current count:

- **EXIT**, with the PC: every exit, of any kind.
- **MMIO** loads and stores, with their data.
- **IRQ/FIQ line changes.** With QEMU's own GICv2 (`kernel-irqchip=off`), the vCPU's interrupt lines change only between KVM_RUNs, so each change is logged at the count where it takes effect.
- **Emulated register reads**: the value of a trapped system-register read that KVM emulated, such as a timer read (section 2.5).
- **RAM writes by QEMU**: DMA, virtio rings, penguin's hypercall mailbox. A hook in QEMU's physical-memory layer logs every write. Buffers QEMU holds mapped as raw pointers are compared with a shadow copy, in 64-byte blocks, before each KVM_RUN.
- **Register writes**: x0–x3 after a hypercall KVM answered itself (PSCI, SMCCC), and every register QEMU writes back, such as penguin's hypercall results.
- **Store-exclusive failures** (section 2.4).
- **CHECKs**: snapshots of registers, and optionally RAM digests, that the replay compares against.
- **END**, at the first time the VM stops: the final registers and RAM digests.

The recorder holds QEMU's main lock (the BQL) while the guest runs, and a thread that wants the lock kicks the vCPU out first. So QEMU's device threads change guest RAM only between KVM_RUNs, where the change can be logged at an exact count.

### 2.4 How the replay reproduces the run

The replayer is `target/arm/tcg/rr-replay.c`. icount stops the vCPU at each event's count, and the replay applies the event:

- **EXIT**: checks the PC, and clears the CPU's exclusive monitor (see below).
- **MMIO**: loads return the logged data, and stores are checked against the log. The devices themselves are never touched, except that stores to ROM devices (the flash) still reach them, so the device's mode stays right.
- **IRQ**: drives the CPU's lines directly; the GIC's outputs are ignored. WFI and WFE never wait.
- **Register reads and writes** set the registers; **RAM writes** write RAM.
- **CHECK** and **END** compare the state. Any difference is a divergence, reported with the count and PC where it was found.

Two cases make "at count N" ambiguous:

- **Exception entries retire no instruction.** An event "after N instructions" can fall before or after an exception entry at that count. The A57 sometimes exits after the entry, while TCG always stops before it. When the PC doesn't match at an event, the replay steps through exception entries one at a time until it does.
- **Store-exclusives.** On the A57, any exit between a load-exclusive and its store-exclusive makes the store fail and the guest retry. The replay reproduces this by clearing the exclusive monitor at every logged exit. Some store-exclusives also fail with no exit at all, mostly right after guest page faults; the cause is unknown. For those:
  - The recorder counts failures with the PMU event STREX_FAIL_SPEC and arms an overflow on every one, so an exit and a CHECK follow a few instructions later.
  - When the replay comes out short of the recorded failure count, it rolls back to a checkpoint and forces failures on candidate store-exclusives until the registers match the CHECK.
  - The A57 sometimes counts a conditional store-exclusive whose condition failed, so it never executed. If the CHECK matches with no failure, the replay takes the count as such a **phantom**.

### 2.5 Guest timekeeping

The guest reads the timer counter directly, an instruction Armv8.0 cannot trap, so each read would give a different value on replay. The guest kernel isn't modified for this. Instead, before the guest first runs, the recorder rewrites each timer read in the guest kernel's code in RAM into a read of an ID register that does trap. It then supplies the real timer value at the trap and logs it.

- arm64 kernel: each `MRS` of a timer register becomes `MRS ID_AA64AFR0_EL1`.
- armel kernel: each `MRC`/`MRRC` becomes `MRC ID_AFR0`.

The kernel on disk is untouched. User space can't be rewritten (its code comes from disk), so the recorder turns off user-space access to the counters (CNTKCTL_EL1). The vDSO isn't used, because penguin boots with `clocksource=jiffies`. OpenSSL's 32-bit libcrypto probes the counter for its RNG; it gets SIGILL and does without.

### 2.6 The recording machine

Only a machine whose inputs can all be logged can be recorded. With `core.rr_record`, penguin configures it:

- QEMU's own GICv2 (`kernel-irqchip=off`, `gic-version=2`);
- `-cpu host,pmu=off`;
- `ioeventfd=off` on virtio, because ioeventfd completes MMIO writes inside KVM without a count;
- the tap NIC without vhost-net, because vhost writes guest RAM from outside QEMU.

It refuses the VPN plugin (vhost-user-vsock), and more than one vCPU. On the armel kernel it boots `uImage.armel` instead of `zImage.armel`. The kernel then sits uncompressed in RAM from the start, so its timer reads can be found and rewritten.

### 2.7 Recording from a snapshot

A recorded boot runs about 27G instructions in its first 2 minutes. To study what happens after a long run, the run can instead go unrecorded, be snapshotted (penguin's `core.snapshot`), and be recorded only from the snapshot on:

- **The unrecorded run** uses `core.rr_prepare: true`: the recording machine of section 2.6, without the recorder. One thing a recording does inside the guest is done here too, from the start: user space is kept away from the counters. Otherwise OpenSSL could start using the counter during the long run and crash once a recording began.
- **The recording** boots from the snapshot (`core.snapshot.boot_from`). The recorder starts at the first exit after the snapshot loads, saves the restored RAM as the starting state, and rewrites the timer reads it finds there. A run restoring a snapshot uses the config the snapshot was saved with; `rr_record` is carried over onto it. Restoring a snapshot not saved with `rr_prepare` is refused, because the recording machine couldn't load it.

## 3. The changes that made it work

### 3.1 Where the code is

- **QEMU** (qemu_builder branch `rr_kvm`):
  - patches `0013`–`0031` on QEMU 11.1;
  - the recorder `src/target/arm/kvm-rr.c`, the replayer `src/target/arm/tcg/rr-replay.c`, and the log format `src/target/arm/rr.h`.
- **penguin** (branch `kvm`, which combines the KVM work of `kvm_aarch64` and `kvm_arm32` with the record/replay branches `rr_kvm` and `rr_kvm32`):

  | Commit | Change |
  |---|---|
  | `fa02d608` | `core.rr_record` and the wrapper's `--rr` |
  | `76df8096` | `uImage.armel` for recordings of the armel kernel |
  | `cf58761f`, `c3386d54`, `ba899fed` | Snapshot restore under KVM |
  | `b4ca9c49` | `core.rr_prepare` |
  | `66fa4ab7`, `d37ae143`, `b6672c70`, `5f611652` | Faster snapshot loads |

- **Guest kernel** (linux_builder branch `kvm`, which contains `kvm_aarch64` and `kvm_arm32`):
  - the armel 4.10 kernel for AArch32 KVM;
  - `uImage.armel`;
  - `4065d6a`: `clrex` instead of a dummy `strex` on exception return.
- **Tools**: `tools/rr/` in this repository: `rr-helper.py`, `penguin-record.sh`, `penguin-replay.sh`, `snapshot-timing.sh` with `snapshot-timing.patch`, and the calibration suite `calib/`.
- **Experiments and the detailed lab notes**: the separate `kvm-rr` repository (`NOTES.md`).

### 3.2 Making TCG behave like the A57

The calibration suite found these differences between TCG and the hardware; each is fixed in TCG.

| Difference | Fix | Patch |
| --- | --- | --- |
| TCG counted instructions that take an UNDEF or breakpoint exception; the hardware doesn't | icount counts only instructions that execute | 0013 |
| SWP, SETEND and the CP15 barriers are UNDEFINED on the A57 under this kernel's settings, and the kernel emulates them; TCG executed them | UNDEF them as the hardware does | 0014 |
| ID registers and the timer frequency differed | The `idregs-file=` CPU property loads the values the recorder dumps from the real vCPU | 0015 |
| TCG implemented the PMU registers with `pmu=off`; KVM rejects them | PMU registers UNDEFINED without the PMU feature | 0016 |
| After a failed CP15 access TCG raised the exception without unwinding, so its count depended on how it split code into blocks | Unwind before raising | 0017 |
| TCG cleared the condition flags on exception entry to AArch64; the A57 keeps them | Keep NZCV | 0023 |
| TCG zeroed the upper halves of the 64-bit registers while 32-bit code ran; the A57 keeps them (the architecture allows either) | A replay keeps them | 0026 |
| FPEXC bits [10:8] read as 0b111 (RES1 from v8); TCG kept only EN | As the A57 | 0028 |
| SCTLR bit 6 is RES0 from v8; Linux's v7 SCTLR value sets it | As the A57 | 0028 |
| The short-descriptor IFSR has no Domain field; TCG filled it in | As the A57 | 0030 |
| An LDM whose later load faults: TCG had already written the earlier registers, the A57 leaves them | As the A57 | 0031 |

### 3.3 The recorder and the replayer

- **The design.** The first design rewound every exit that landed between a load-exclusive and its store-exclusive. Measurements showed that on the A57 every such exit fails the store, so the failure follows from the exit's count, and the replay only has to clear its monitor at the same counts (patches 0018, 0019).
- **Initial state** (0020).
  - The snapshot is taken at the first exit (section 2.3).
  - Loading it on TCG needed special cases: KVM's IDs for two timer registers are swapped, and three registers TCG doesn't define are written directly.
- **Stale host cache.** About 1 recording in 6 had a wrong RAM digest at the end, from cache lines left stale by a guest running with its MMU off. The recorder now flushes the cache over RAM before each read.
- **QEMU writing guest RAM** (0021, 0022).
  - Writes are logged by a hook in the physical-memory layer, and mapped buffers are compared with shadow copies.
  - Two lock races, visible only on a loaded host, logged writes at the wrong count. A thread waiting for the lock now kicks the vCPU out, and the recorder holds the lock until the exit is logged.
- **Hypercall register changes.** KVM answers PSCI/SMCCC itself and changes x0–x3, so those are logged after each HVC/SMC. QEMU's own register writes are logged through a `set_one_reg` hook.
- **Store-exclusive failures with no exit** (0024): counted, forced in the replay, and taken as phantoms where the CHECK shows no failure (section 2.4). Each failure's checkpoint used to scan the whole 2 GB dirty bitmap; it now jumps to the next dirty page (0029).
- **Devices.**
  - The flash probe writes a command and reads in command mode, so a replay's stores to ROM devices now reach the device (0025).
  - vhost and ioeventfd are refused at start-up.
- **Two exits in one KVM_RUN** (rare): the signal handler kept only the last signal, and a trap hid behind an interrupt exit. Signals are now counted, and a trap's class wins.
- **A fetch fault ahead of the log.** TCG's next-block lookup raised an instruction-fetch fault after the instruction budget was spent, before the log's events at that count. In a replay it now stops at the end of the budget (0027).
- **Cheaper exits** (log version 6):
  - The forwarded signals stay blocked except inside KVM_RUN and are read from a signalfd.
  - Fewer register reads per exit.
  - Hypercall answers are logged without re-reading the registers.
  - Together these took the recorded login page from 200 ms to 82 ms (37 ms unrecorded).
- **A watch lost through a shared pointer.** Two mappings of the same RAM share a host pointer. Unmapping the portal flag's short-lived mapping removed the watch on penguin's mailbox page, so the guest's hypercall filter was never logged. An unmap now drops only the newest watch on its pointer.
- **The start-of-recording race** (2026-11-20). The recorder let the lock go between copying RAM and starting to log. Copying a restored guest's RAM takes long enough for network packets to queue, and they landed in that gap, logged nowhere. The recorder now holds the lock from the RAM copy until logging starts.

### 3.4 Guest timekeeping

- **The first marker register didn't trap.** The A57 reads that reserved encoding as zero without trapping, and the guest spun on a zero counter. The recorder uses ID_AA64AFR0_EL1 (arm64) and ID_AFR0 (armel), which these kernels never read.
- **User-space counter reads** can't be rewritten, so the recorder keeps them disabled (section 2.5), and `core.rr_prepare` does the same for a run that will be recorded from a snapshot.

### 3.5 penguin

- **`core.rr_record`** sets up the recording machine (section 2.6), and refuses the VPN and more than one CPU.
- **`--rr`**: Docker's seccomp profile blocks `perf_event_open` without CAP_PERFMON, so the wrapper flag adds it.
- **The image build.** The vhost-net substitution in `flake.nix` didn't match where qemu_builder keeps its configure flags; it does now.
- **The armel kernel** must be uncompressed in RAM before it runs, so `core.rr_record` boots `uImage.armel`: the same kernel, in a U-Boot header that loads it at the RAM base + 0x8000. QEMU would load a raw Image at +0x10000, which the kernel's PHYS_OFFSET check rejects.
- **Recording speed on the armel kernel.** The 4.10 kernel cleared the exclusive monitor on every exception return with a dummy `strex` (for Cortex-A15 erratum 830321). That `strex` always failed, and each failure cost the recorder an exit and a CHECK, which made recording 35 times slower than on arm64. linux_builder `4065d6a` uses `clrex` instead. Log version 7 also cuts the CHECK after a failure down to the core registers.

### 3.6 Snapshots under KVM

Recording from a snapshot needed snapshot restore to work under KVM, which it didn't. penguin plugins keep host-side state about the guest, and a restore brought back the guest without it:

- **The hypercall mailbox**: which guest page each vCPU uses (`cf58761f`).
- **Objects the guest registered at boot**, which are now kept across a restore (`ba899fed`). A restored run takes them over instead of registering them again, and unregisters any that nothing claims. That covers:
  - syscall, uprobe, kprobe and signal hooks;
  - KFFI trampolines;
  - devfs/procfs/sysfs/sysctl files, MTD devices and network devices.
- **State the guest reports only once**: the portal's interrupt flag, the IGLOO driver's module address, and LiveImage's generated files (`ba899fed`).
- **send_hypercall on the arm64 kernel**: the 32-bit tool passes 4-byte pointers, which the plugin read as 8 (`c3386d54`).
- **`core.rr_prepare`** (`b4ca9c49`, and QEMU's `rr-prepare=on`).

Saving a snapshot of a running ac88u pauses it for about 1.5 s; loading one takes about 1 s. The rest of a restored run's startup was penguin's own, which four changes cut from 24 s to 12.6 s (launch to first web reply, arm64):

| Commit | Change | Launch → web |
|---|---|---|
| | before | 24.0 s |
| `66fa4ab7` | Configs parsed with libyaml (`ConfigLoader`), same YAML 1.2 rules, 8.8× faster | 22.4 s |
| `d37ae143` | A snapshot boot reads only the three keys it needs from the provided config, instead of loading it in full in both of penguin's processes | 16.9 s |
| `b6672c70` | `utils` no longer imports `analyses`, which pulled in networkx, pyvis and IPython: 1.6 s per process | 13.2 s |
| `5f611652` | KFFI keeps a decompressed copy of the kernel's type info in `qcows/cache`, and pauses the garbage collector while loading it | 12.6 s |

What remains: container start (~2.8 s), the two processes' imports (~1.4 s each), plugin loading (~3–4 s, including 1.5 s of kernel type info), and QEMU plus the first reply (~2 s).

## 4. Limits and open questions

- **One vCPU only.** The recording ends at the first VM stop; guest reset and resuming after a pause aren't handled.
- **Not supported:** 9p, and timer reads in kernel modules loaded after the recording starts.
- **Untested:** Thumb-2 32-bit kernels.
- **Other hosts:** the counting rules, phantom failures and exception-entry behaviour were measured on the A57. Another CPU needs the calibration suite (`tools/rr/calib`) rerun.
- **Open questions:**
  - Why the A57 fails store-exclusives right after guest page faults. It doesn't affect correctness, because each failure now produces an exit.
  - Where the rare double exits per KVM_RUN come from. They are handled correctly.
- **Writes from other threads.** A write through a held mapping by a thread other than the vCPU's, while the guest runs, is logged only at the next KVM_RUN. None were seen on ac88u.
- **Snapshots:**
  - Host-side state isn't restored for qemu_mem mmap regions or anonfs files.
  - Restoring a snapshot into a running instance (`request_restore`) isn't covered.
  - Host-side plugin state is captured when the save is scheduled, not at the instant of the savevm.
