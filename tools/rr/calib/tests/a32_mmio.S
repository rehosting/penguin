@ 100 reads of the PL011 peripheral ID 0 (0x11): r3 = 1700.
        .include "a32.inc"
        ldr r1, =PL011
        mov r0, #100
1:      ldr r2, [r1, #0xfe0]
        add r3, r3, r2
        subs r0, r0, #1
        bne 1b
        DONE
