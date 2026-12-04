@ 100 SVCs; the handler is a single `movs pc, lr`.
        .include "a32.inc"
        SETVBAR
        mov r0, #100
1:      svc #0
        subs r0, r0, #1
        bne 1b
        DONE
        VECTORS
