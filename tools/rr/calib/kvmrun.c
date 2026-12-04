/* Calibration, KVM side: run a flat test image on a KVM vCPU and report the
 * guest-only INST_RETIRED count up to the test's `done` label, so it can be
 * compared with TCG's icount for the same image (calib/tcgrun.py).
 *
 * usage: kvmrun <a32|a64> <image.bin> <done offset> [idregs-out]
 *
 * The image is loaded at BASE (0x40000000, as on QEMU's virt machine) and
 * entered there with the reset state KVM gives a vCPU: EL1 (SVC mode for
 * a32), MMU off, interrupts masked. It ends by storing to EXIT_ADDR from the
 * instruction at `done`; that store is the MMIO exit that stops the run, and
 * like a breakpoint on `done` in TCG it is not counted.
 *
 * MMIO elsewhere emulates the PL011 at 0x09000000 that virt has, enough for
 * the ID registers to read the same: writes are dropped, reads of
 * 0xfe0..0xffc return its peripheral/PrimeCell IDs, other reads return 0.
 *
 * With tools/rr/rr-helper.py running, every exit is forwarded and its signal
 * says whether KVM emulated an instruction in the kernel (see guest.h's
 * FWD_*). Those are counted by class: TCG counts the emulated instructions,
 * the guest PMU does not. STREX_FAIL_SPEC (0x6E) is counted as well, so runs
 * disturbed by a spurious STREX failure can be spotted.
 *
 * With idregs-out, it also writes the vCPU's ID registers there in the format
 * of QEMU's -cpu ...,idregs-file= (target/arm/idregs-file.c), with the
 * host's CNTFRQ as a "# cntfrq=" comment, for tcgrun.py to give TCG the
 * same CPU.
 *
 * With KVMRUN_PCS set, it writes each forwarded exit's signal and PC to stderr.
 *
 * Prints one JSON object: count, strex_fail, exits by class, MMIO exits, the
 * general registers, and a hex dump of the RESULTS page (BASE + 1 MiB). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BASE        0x41000000ULL
#define MEM_SIZE    (16 << 20)
#define RESULTS     (BASE + (1 << 20))
#define RESULTS_LEN 256
#define EXIT_ADDR   0x3f000000ULL
#define PL011       0x09000000ULL

#define CORE(r) (KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE | KVM_REG_ARM_CORE_REG(r))
#define DIE(m) do { perror(m); exit(1); } while (0)
#define FAIL(...) do { fprintf(stderr, __VA_ARGS__); exit(2); } while (0)

/* Signals from tools/rr/rr-helper.py (kernel numbering). */
enum { FWD_WFX = 40, FWD_CP15, FWD_SYSREG, FWD_HVC, FWD_SMC, FWD_TRAP };
static const char *fwd_name[] = { "wfx", "cp15", "sysreg", "hvc", "smc", "trap" };
static volatile sig_atomic_t last_sig;
static void on_forward(int s) { last_sig = s; }

static int vcpu;

static uint64_t getreg(uint64_t id)
{
    uint64_t v;
    struct kvm_one_reg r = { .id = id, .addr = (uint64_t)&v };
    if (ioctl(vcpu, KVM_GET_ONE_REG, &r) < 0) DIE("GET_ONE_REG");
    return v;
}

/*
 * Did KVM answer the trap that just exited by injecting an exception (an
 * UNDEF for a register it does not emulate, say) rather than emulating the
 * instruction? Then the instruction did not execute and must not be counted.
 * KVM commits the injection before KVM_RUN returns, so the vCPU is at a
 * synchronous exception vector with no instruction of the handler run. A
 * trapped instruction emulated in the last word before a vector entry would
 * look the same; vector tables do not run off the end of a slot.
 */
static int injected(void)
{
    uint64_t pc = getreg(CORE(regs.pc)), pstate = getreg(CORE(regs.pstate));
    uint64_t vbar = getreg(ARM64_SYS_REG(3, 0, 12, 0, 0));
    if (pstate & PSR_MODE32_BIT) {          /* AArch32 EL1: undef, prefetch or data abort */
        uint32_t mode = pstate & 0x1f;
        if (getreg(ARM64_SYS_REG(3, 0, 1, 0, 0)) & (1 << 13))   /* SCTLR.V: high vectors */
            vbar = 0xffff0000;
        uint64_t off = pc - (uint32_t)vbar;
        return (mode == 0x1b && off == 0x4) || (mode == 0x17 && (off == 0xc || off == 0x10));
    }
    uint64_t off = pc - vbar;
    return (pstate & 0xc) == 4 && (off == 0 || off == 0x200 || off == 0x400 || off == 0x600);
}

static void setreg(uint64_t id, uint64_t v)
{
    struct kvm_one_reg r = { .id = id, .addr = (uint64_t)&v };
    if (ioctl(vcpu, KVM_SET_ONE_REG, &r) < 0) DIE("SET_ONE_REG");
}

/* The encodings of target/arm/cpu-sysregs.h.inc, plus MIDR_EL1 and REVIDR_EL1. */
static const uint8_t idreg_enc[][5] = {
    {3,0,0,4,0}, {3,0,0,4,1}, {3,0,0,4,2}, {3,0,0,4,5}, {3,0,0,4,7}, {3,0,0,5,0},
    {3,0,0,5,1}, {3,0,0,5,4}, {3,0,0,5,5}, {3,0,0,6,0}, {3,0,0,6,1}, {3,0,0,6,2},
    {3,0,0,6,3}, {3,0,0,7,0}, {3,0,0,7,1}, {3,0,0,7,2}, {3,0,0,7,3}, {3,0,0,7,4},
    {3,0,0,1,0}, {3,0,0,1,1}, {3,0,0,1,2}, {3,0,0,1,3}, {3,0,0,1,4}, {3,0,0,1,5},
    {3,0,0,1,6}, {3,0,0,1,7}, {3,0,0,2,0}, {3,0,0,2,1}, {3,0,0,2,2}, {3,0,0,2,3},
    {3,0,0,2,4}, {3,0,0,2,5}, {3,0,0,2,6}, {3,0,0,2,7}, {3,0,0,3,0}, {3,0,0,3,1},
    {3,0,0,3,2}, {3,0,0,3,4}, {3,0,0,3,5}, {3,0,0,3,6}, {3,1,0,0,1}, {3,0,0,4,4},
    {3,3,0,0,1}, {3,3,0,0,7}, {3,0,0,0,0}, {3,0,0,0,6},
};

static void dump_idregs(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) DIE(path);
    fprintf(f, "# ID registers of a KVM vCPU (calib/kvmrun)\n");
    for (size_t i = 0; i < sizeof(idreg_enc) / sizeof(idreg_enc[0]); i++) {
        const uint8_t *e = idreg_enc[i];
        uint64_t v;
        struct kvm_one_reg r = { .id = ARM64_SYS_REG(e[0], e[1], e[2], e[3], e[4]),
                                 .addr = (uint64_t)&v };
        if (ioctl(vcpu, KVM_GET_ONE_REG, &r) < 0) {
            if (e[1] == 3 && e[4] == 7) {        /* DCZID_EL0: not trapped, read it here */
                __asm__("mrs %0, dczid_el0" : "=r"(v));
            } else {
                fprintf(f, "# sysreg %d %d %d %d %d: not readable (%s)\n", e[0], e[1], e[2],
                        e[3], e[4], strerror(errno));
                continue;
            }
        }
        fprintf(f, "sysreg %d %d %d %d %d %#llx\n", e[0], e[1], e[2], e[3], e[4],
                (unsigned long long)v);
    }
    for (int csselr = 0; csselr < 14; csselr++) {
        uint32_t v;
        struct kvm_one_reg r = {
            .id = KVM_REG_ARM64 | KVM_REG_SIZE_U32 | KVM_REG_ARM_DEMUX |
                  KVM_REG_ARM_DEMUX_ID_CCSIDR | csselr,
            .addr = (uint64_t)&v };
        if (ioctl(vcpu, KVM_GET_ONE_REG, &r) == 0)
            fprintf(f, "ccsidr %d %#x\n", csselr, v);
    }
    uint64_t frq;
    __asm__("mrs %0, cntfrq_el0" : "=r"(frq));
    fprintf(f, "# cntfrq=%llu\n", (unsigned long long)frq);
    fclose(f);
}

static int open_ev(uint64_t cfg, int group)
{
    struct perf_event_attr pa = {
        .type = PERF_TYPE_RAW, .size = sizeof(pa), .config = cfg,
        .exclude_host = 1, .exclude_hv = 1, .disabled = group < 0,
        .read_format = PERF_FORMAT_GROUP,
    };
    int fd = syscall(SYS_perf_event_open, &pa, 0, -1, group, 0);
    if (fd < 0) DIE("perf_event_open");
    return fd;
}

static uint32_t pl011_read(uint64_t off)
{
    static const uint8_t id[8] = { 0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1 };
    return off >= 0xfe0 && off < 0x1000 ? id[(off - 0xfe0) / 4] : 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) FAIL("usage: kvmrun <a32|a64> <image.bin> <done offset>\n");
    int a32 = !strcmp(argv[1], "a32");
    uint64_t done = BASE + strtoull(argv[3], 0, 0);

    int kvm = open("/dev/kvm", O_RDWR);
    if (kvm < 0) DIE("/dev/kvm");
    int vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0) DIE("KVM_CREATE_VM");
    uint8_t *mem = mmap(0, MEM_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int img = open(argv[2], O_RDONLY);
    if (img < 0) DIE(argv[2]);
    if (read(img, mem, MEM_SIZE) <= 0) DIE("read image");
    /* Dirty every page first. A page the host has never written is its shared
     * zero page, which KVM maps read-only at stage 2; a guest STREX to it then
     * takes a stage-2 write fault inside the LDREX/STREX window and fails. */
    for (size_t i = 0; i < MEM_SIZE; i += 4096)
        ((volatile uint8_t *)mem)[i] = mem[i];
    struct kvm_userspace_memory_region region = {
        .slot = 0, .guest_phys_addr = BASE, .memory_size = MEM_SIZE, .userspace_addr = (uint64_t)mem,
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) DIE("SET_USER_MEMORY_REGION");

    vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) DIE("KVM_CREATE_VCPU");
    struct kvm_vcpu_init init;
    if (ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init) < 0) DIE("PREFERRED_TARGET");
    if (a32)
        init.features[0] |= 1 << KVM_ARM_VCPU_EL1_32BIT;
    init.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
    if (ioctl(vcpu, KVM_ARM_VCPU_INIT, &init) < 0) DIE("VCPU_INIT");
    struct kvm_run *run = mmap(0, ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0), PROT_READ | PROT_WRITE,
                               MAP_SHARED, vcpu, 0);
    setreg(CORE(regs.pc), BASE);
    if (argc > 4)
        dump_idregs(argv[4]);

    struct sigaction sa = { .sa_handler = on_forward };   /* no SA_RESTART */
    sigaction(SIGUSR2, &sa, 0);
    for (int s = FWD_WFX; s <= FWD_TRAP; s++)
        sigaction(s, &sa, 0);
    prctl(PR_SET_NAME, "rr CPU 0/KVM");                    /* opt in to forwarding */

    alarm(10);      /* a test that loses control of the guest just spins */
    int lead = open_ev(0x08, -1);
    open_ev(0x6E, lead);
    /* KVMRUN_EVENTS=0x81,0x83,...: up to 4 more raw guest-only events to report */
    uint64_t extra[4];
    int nextra = 0;
    for (char *e = getenv("KVMRUN_EVENTS"), *t; e && nextra < 4 && (t = strtok(e, ",")); e = 0)
        do open_ev(extra[nextra++] = strtoull(t, 0, 0), lead);
        while (nextra < 4 && (t = strtok(0, ",")));
    long fwd[FWD_TRAP - FWD_WFX + 1] = {0}, async = 0, mmio = 0, inject = 0;
    ioctl(lead, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
    for (;;) {
        last_sig = 0;
        int r = ioctl(vcpu, KVM_RUN, 0);
        if (last_sig >= FWD_WFX && last_sig <= FWD_TRAP) {
            fwd[last_sig - FWD_WFX]++;
            if (last_sig != FWD_HVC && last_sig != FWD_SMC)
                inject += injected();
        } else if (last_sig)
            async++;
        if (getenv("KVMRUN_PCS") && last_sig)     /* exit PCs, for monitor/ */
            fprintf(stderr, "exit %d pc %#llx\n", last_sig,
                    (unsigned long long)getreg(CORE(regs.pc)));
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) DIE("KVM_RUN");
        if (run->exit_reason != KVM_EXIT_MMIO)
            FAIL("unexpected exit %d at pc %#llx\n", run->exit_reason,
                 (unsigned long long)getreg(CORE(regs.pc)));
        uint64_t pa = run->mmio.phys_addr;
        if (pa == EXIT_ADDR)
            break;
        mmio++;
        if (!run->mmio.is_write) {
            uint32_t v = pa >= PL011 && pa < PL011 + 0x1000 ? pl011_read(pa - PL011) : 0;
            memcpy(run->mmio.data, &v, run->mmio.len < 4 ? run->mmio.len : 4);
        }
    }
    ioctl(lead, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
    struct { uint64_t nr, inst, fail, extra[4]; } v;
    if (read(lead, &v, sizeof(v)) < (ssize_t)(8 * (3 + nextra))) DIE("read counters");

    uint64_t pc = getreg(CORE(regs.pc));
    if (pc != done)
        FAIL("stopped at %#llx, expected done at %#llx\n", (unsigned long long)pc,
             (unsigned long long)done);
    printf("{\"count\": %llu, \"strex_fail\": %llu, \"async\": %ld, \"mmio\": %ld, \"inject\": %ld",
           (unsigned long long)v.inst, (unsigned long long)v.fail, async, mmio, inject);
    for (int i = 0; i <= FWD_TRAP - FWD_WFX; i++)
        printf(", \"%s\": %ld", fwd_name[i], fwd[i]);
    printf(", \"events\": {");
    for (int i = 0; i < nextra; i++)
        printf("%s\"%#llx\": %llu", i ? ", " : "", (unsigned long long)extra[i],
               (unsigned long long)v.extra[i]);
    printf("}");
    /* a32: r0-r12 (the same in every mode); a64: x0-x30 */
    printf(", \"regs\": [");
    for (int i = 0; i < (a32 ? 13 : 31); i++)
        printf("%s%llu", i ? ", " : "", (unsigned long long)getreg(CORE(regs.regs[i])));
    printf("], \"pc\": %llu, \"pstate\": %llu, \"results\": \"", (unsigned long long)pc,
           (unsigned long long)getreg(CORE(regs.pstate)));
    for (int i = 0; i < RESULTS_LEN; i++)
        printf("%02x", mem[RESULTS - BASE + i]);
    printf("\"}\n");
    return 0;
}
