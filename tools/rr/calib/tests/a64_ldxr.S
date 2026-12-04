// 1000 LDXR/STXR increments. RESULTS = 1000.
        .include "a64.inc"
        ldr x1, =RESULTS
        mov x0, #1000
1:      ldxr w2, [x1]
        add w2, w2, #1
        stxr w3, w2, [x1]
        cbnz w3, 1b
        subs x0, x0, #1
        b.ne 1b
        DONE
