// ac88u's shape: an A64 kernel at EL1 with SCTLR_EL1 as Linux sets it (SED=1,
// CP15BEN=0) drops to AArch32 user mode, which loops 100 times over SWP,
// SETEND BE/LE and a CP15 DMB. All four are UNDEFINED on v8 and trap to EL1,
// whose handler steps past them; an SVC from EL0 ends the test.
        .include "a64.inc"
        adr x0, el0_vectors
        msr vbar_el1, x0
        mrs x1, sctlr_el1
        orr x1, x1, #(1 << 8)           // SED
        bic x1, x1, #(1 << 5)           // CP15BEN
        msr sctlr_el1, x1
        isb
        adr x0, user
        msr elr_el1, x0
        mov x0, #0x1d0                  // AArch32 USR, A/I/F masked
        msr spsr_el1, x0
        ldr x2, =RESULTS
        mov x3, #5
        mov x5, #100
        eret

        .balign 4
user:   .word 0xe1021093                // 1: swp r1, r3, [r2]
        .word 0xf1010200                //    setend be
        .word 0xf1010000                //    setend le
        .word 0xee070fba                //    mcr p15, 0, r0, c7, c10, 5
        .word 0xe2555001                //    subs r5, r5, #1
        .word 0x1afffff9                //    bne 1b
        .word 0xef000000                //    svc #0

el0_svc:
        mov x0, #0
        DONE

        .balign 2048
el0_vectors:
        .org el0_vectors + 0x600        // lower EL using AArch32, synchronous
        mrs x28, esr_el1
        lsr x28, x28, #26
        cmp x28, #0x11                  // SVC from AArch32
        b.eq el0_svc
        mrs x28, elr_el1
        add x28, x28, #4
        msr elr_el1, x28
        eret
        .org el0_vectors + 0x800
