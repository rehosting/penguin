@ 100 BKPTs (prefetch abort to the guest; the handler returns past each).
        .include "a32.inc"
        SETVBAR
        mov r0, #100
1:      bkpt #0
        subs r0, r0, #1
        bne 1b
        DONE
        VECTORS
