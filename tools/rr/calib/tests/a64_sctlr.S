// 100 SCTLR_EL1 writes of its current value, MMU off (KVM traps while TVM is set).
        .include "a64.inc"
        mrs x1, sctlr_el1
        mov x0, #100
1:      msr sctlr_el1, x1
        subs x0, x0, #1
        b.ne 1b
        DONE
