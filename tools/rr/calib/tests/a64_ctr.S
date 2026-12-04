// 100 CTR_EL0 reads (KVM traps cache ID registers to present its own).
        .include "a64.inc"
        mov x0, #100
1:      mrs x1, ctr_el0
        subs x0, x0, #1
        b.ne 1b
        DONE
