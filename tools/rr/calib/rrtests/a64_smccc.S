// HVC and SMC for record/replay: SMCCC calls that KVM answers in the
// kernel, each of which sets x0-x3 (PSCI_VERSION, PSCI_FEATURES,
// SMCCC_VERSION through SMC, SMCCC_ARCH_FEATURES, and the penguin function
// ID, which this QEMU does not forward: NOT_SUPPORTED). The replay retires
// each call and takes the registers from the log.
//
// RESULTS: [0] rounds, [1] hash of x0-x3 after every call
        .include "a64.inc"
        SETVBAR
        ldr x10, =RESULTS
        mov x20, #0
        mov x21, #0
1:      ldr x0, =0x84000000             // PSCI_VERSION
        hvc #0
        bl mix
        ldr x0, =0x8400000a             // PSCI_FEATURES(PSCI_VERSION)
        ldr x1, =0x84000000
        hvc #0
        bl mix
        ldr x0, =0x80000000             // SMCCC_VERSION, through SMC
        mov x1, x21
        smc #0
        bl mix
        ldr x0, =0x80000001             // SMCCC_ARCH_FEATURES(WORKAROUND_1)
        ldr x1, =0x80008000
        hvc #0
        bl mix
        ldr x0, =0xc3001337             // not forwarded here
        mov x1, x21
        mov x2, #2
        mov x3, #3
        hvc #0
        bl mix
        add x21, x21, #1
        cmp x21, #200
        b.lo 1b
        str x21, [x10]
        str x20, [x10, #8]
        DONE

mix:    eor x20, x20, x0
        ror x20, x20, #7
        add x20, x20, x1
        eor x20, x20, x2
        ror x20, x20, #11
        add x20, x20, x3
        ret
        .ltorg
        VECTORS
