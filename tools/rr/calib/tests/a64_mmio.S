// 100 reads of the PL011 peripheral ID 0 (0x11): x3 = 1700.
        .include "a64.inc"
        ldr x1, =PL011
        mov x0, #100
1:      ldr w2, [x1, #0xfe0]
        add x3, x3, x2
        subs x0, x0, #1
        b.ne 1b
        DONE
