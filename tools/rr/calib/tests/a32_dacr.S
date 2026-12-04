@ 100 DACR writes with the MMU off (KVM traps these while HCR_EL2.TVM is set).
        .include "a32.inc"
        mov r0, #100
        mov r1, #0x55
1:      mcr p15, 0, r1, c3, c0, 0
        subs r0, r0, #1
        bne 1b
        DONE
