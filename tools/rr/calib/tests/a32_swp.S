@ 100 SWPs. ARMv8 removed SWP from AArch32, so the A57 takes an undef
@ (the handler skips it); r1 then stays 0 and RESULTS stays 0.
        .include "a32.inc"
        SETVBAR
        ldr r3, =RESULTS
        mov r2, #5
        mov r0, #100
1:      swp r1, r2, [r3]
        subs r0, r0, #1
        bne 1b
        DONE
        VECTORS
