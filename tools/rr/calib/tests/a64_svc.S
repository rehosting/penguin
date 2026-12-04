// 100 SVCs; the handler decodes ESR and ERETs (11 instructions).
        .include "a64.inc"
        SETVBAR
        mov x0, #100
1:      svc #0
        subs x0, x0, #1
        b.ne 1b
        DONE
        VECTORS
