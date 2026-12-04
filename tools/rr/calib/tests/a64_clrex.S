// 100 STXRs doomed by a CLREX: each fails (x5 = 100), with no retry.
        .include "a64.inc"
        ldr x1, =RESULTS
        mov x0, #100
1:      ldxr w2, [x1]
        clrex
        stxr w3, w2, [x1]
        add x5, x5, x3
        subs x0, x0, #1
        b.ne 1b
        DONE
