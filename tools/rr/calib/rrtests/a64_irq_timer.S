// Interrupts for record/replay: the virtual timer fires every 250000 ticks
// (1 ms at 250 MHz) through the GICv2. The handler acknowledges it,
// re-arms the timer, and folds ELR_EL1 into a hash, so the place each IRQ
// was taken ends up in RESULTS. The main loop does LDXR/STXR increments
// and masks/unmasks IRQs, so some arrive while masked and are taken at the
// unmask.
//
// RESULTS: [0] increments, [1] IRQs taken, [2] ELR hash, [3] spurious IAR
        .include "a64.inc"
        .equ GICD, 0x08000000
        .equ GICC, 0x08010000
        .equ VTIMER_INTID, 27
        .equ PERIOD, 250000

        adr x0, irq_vectors
        msr vbar_el1, x0
        isb
        ldr x1, =GICD
        mov w0, #1
        str w0, [x1]                    // GICD_CTLR: enable
        mov w0, #(1 << VTIMER_INTID)
        str w0, [x1, #0x100]            // GICD_ISENABLER0
        ldr x1, =GICC
        mov w0, #0xff
        str w0, [x1, #0x4]              // GICC_PMR
        mov w0, #1
        str w0, [x1]                    // GICC_CTLR: enable
        ldr x0, =PERIOD
        msr cntv_tval_el0, x0
        mov x0, #1
        msr cntv_ctl_el0, x0            // enable, unmasked
        isb
        ldr x10, =RESULTS
        mov x21, #0                     // IRQs taken (handler only)
        mov x22, #0                     // ELR hash (handler only)
        mov x23, #0                     // spurious (handler only)
        msr daifclr, #2

        ldr x0, =400000
1:      ldxr x2, [x10]
        add x2, x2, #1
        stxr w3, x2, [x10]
        cbnz w3, 1b
        tst x0, #7
        b.ne 2f
        msr daifset, #2                 // every 8th iteration: a masked stretch
        add x4, x4, x0
        eor x5, x5, x4
        add x4, x4, x5, lsl #3
        msr daifclr, #2
2:      subs x0, x0, #1
        b.ne 1b

        msr daifset, #2
        msr cntv_ctl_el0, xzr
        str x21, [x10, #8]
        str x22, [x10, #16]
        str x23, [x10, #24]
        DONE

        .balign 2048
irq_vectors:
        .org irq_vectors + 0x200
        b .                             // synchronous: not expected
        .org irq_vectors + 0x280
        ldr x20, =GICC
        ldr w24, [x20, #0xc]            // GICC_IAR
        and w25, w24, #0x3ff
        cmp w25, #VTIMER_INTID
        b.ne 3f
        ldr x26, =PERIOD
        msr cntv_tval_el0, x26
        add x21, x21, #1
        mrs x26, elr_el1
        mov x27, #31
        madd x22, x22, x27, x26
        str w24, [x20, #0x10]           // GICC_EOIR
        eret
3:      add x23, x23, #1                // spurious (1023) or other
        cmp w25, #1023
        b.eq 4f
        str w24, [x20, #0x10]
4:      eret
        .ltorg
