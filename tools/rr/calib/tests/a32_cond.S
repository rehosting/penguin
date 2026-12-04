@ Instructions that fail their condition check (architecturally executed).
        .include "a32.inc"
        mov r0, #100
1:      cmp r0, r0
        addne r1, r1, #1
        movne r2, #7
        ldrne r3, [r0]
        subs r0, r0, #1
        bne 1b
        DONE
