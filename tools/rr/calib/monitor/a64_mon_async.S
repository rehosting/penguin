// Host interrupts landing inside long LDXR/STXR windows: 20000 increments,
// each window 400 NOPs long. x9 counts failed STXRs, to compare with the
// number of async exits kvmrun reports.
        .include "a64.inc"
        ldr x1, =RESULTS
        ldr x0, =20000
        mov x9, #0
1:      ldxr w2, [x1]
        .rept 400
        nop
        .endr
        add w2, w2, #1
        stxr w3, w2, [x1]
        add x9, x9, x3
        cbnz w3, 1b
        subs x0, x0, #1
        b.ne 1b
        DONE
