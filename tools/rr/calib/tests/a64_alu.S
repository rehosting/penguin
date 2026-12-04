// Plain ALU loop: the baseline, both counts should agree.
        .include "a64.inc"
        mov x0, #1000
1:      add x1, x1, x0
        eor x2, x2, x1
        subs x0, x0, #1
        b.ne 1b
        DONE
