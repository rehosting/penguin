// MMU on (4K granule, 39-bit VA, 1 GiB blocks: 0-1G Device, 1-2G Normal,
// 2G+ unmapped). 100 loads and 100 stores to an unmapped address take
// translation faults (the handler steps past them), and 100 BLRs to an
// unmapped address take instruction aborts (the handler returns to LR).
// Neither side should count a faulting instruction.
        .include "a64.inc"
        adr x0, abort_vectors
        msr vbar_el1, x0
        ldr x0, =RESULTS + 0x1000       // L1 table, 4K aligned
        mov x1, #0x401                  // block, AF, AttrIndx 0 (Device)
        str x1, [x0]
        ldr x1, =0x40000705             // 1 GiB at 0x40000000: AttrIndx 1, AF, ISH
        str x1, [x0, #8]
        msr ttbr0_el1, x0
        ldr x1, =0xff00                 // MAIR: attr0 Device-nGnRnE, attr1 Normal WB
        msr mair_el1, x1
        ldr x1, =0x80803519             // TCR: T0SZ=25, IRGN/ORGN WB, ISH, 4K, EPD1
        msr tcr_el1, x1
        isb
        mrs x1, sctlr_el1
        orr x1, x1, #1                  // M
        orr x1, x1, #(1 << 2)           // C
        orr x1, x1, #(1 << 12)          // I
        msr sctlr_el1, x1
        isb
        ldr x4, =0x80000000             // unmapped
        mov x5, #100
1:      ldr x6, [x4]
        str x6, [x4]
        blr x4
        subs x5, x5, #1
        b.ne 1b
        mov x0, #0
        DONE

        .balign 2048
abort_vectors:
        .org abort_vectors + 0x200      // current EL, SPx, synchronous
        mrs x28, esr_el1
        lsr x28, x28, #26
        cmp x28, #0x21                  // instruction abort, same EL
        b.eq 2f
        mrs x28, elr_el1
        add x28, x28, #4
        msr elr_el1, x28
        eret
2:      msr elr_el1, x30
        eret
        .org abort_vectors + 0x800
