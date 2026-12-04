@ 1000 LDREX/STREX increments, as in experiments/guest.h. RESULTS = 1000.
        .include "a32.inc"
        ldr r1, =RESULTS
        mov r0, #1000
1:      ldrex r2, [r1]
        add r2, r2, #1
        strex r3, r2, [r1]
        cmp r3, #0
        bne 1b
        subs r0, r0, #1
        bne 1b
        DONE
