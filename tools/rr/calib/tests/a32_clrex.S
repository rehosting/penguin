@ 100 STREXs doomed by a CLREX: each fails (r5 = 100), with no retry.
        .include "a32.inc"
        ldr r1, =RESULTS
        mov r0, #100
1:      ldrex r2, [r1]
        clrex
        strex r3, r2, [r1]
        add r5, r5, r3
        subs r0, r0, #1
        bne 1b
        DONE
