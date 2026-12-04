@ 100 CP15 DMB/DSB/ISB triples with SCTLR.CP15BEN clear, as Linux on arm64
@ leaves it: UNDEFINED on v8 (the handler skips each).
        .include "a32.inc"
        SETVBAR
        mrc p15, 0, r1, c1, c0, 0
        bic r1, r1, #(1 << 5)           @ CP15BEN
        mcr p15, 0, r1, c1, c0, 0
        isb
        mov r0, #100
1:      mcr p15, 0, r0, c7, c10, 5      @ CP15DMB
        mcr p15, 0, r0, c7, c10, 4      @ CP15DSB
        mcr p15, 0, r0, c7, c5, 4       @ CP15ISB
        subs r0, r0, #1
        bne 1b
        DONE
        VECTORS
