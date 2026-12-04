// 100 permanently undefined instructions; the handler steps past each.
        .include "a64.inc"
        SETVBAR
        mov x0, #100
1:      udf #0
        subs x0, x0, #1
        b.ne 1b
        DONE
        VECTORS
