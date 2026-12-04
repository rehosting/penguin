@ Plain ALU loop: the baseline, both counts should agree.
        .include "a32.inc"
        mov r0, #1000
1:      add r1, r1, r0
        eor r2, r2, r1
        subs r0, r0, #1
        bne 1b
        DONE
