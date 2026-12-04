@ Store the ID registers a guest kernel looks at in RESULTS, so the two
@ CPU models can be compared word by word. A read that is undefined leaves
@ the sentinel 0xdeadbeef (the undef handler returns past it).
        .include "a32.inc"
        SETVBAR
        ldr r1, =RESULTS
        ldr r3, =0xdeadbeef
        mov r0, r3
        mrc p15, 0, r0, c0, c0, 0       @ MIDR
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c0, 5       @ MPIDR
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c0, 1       @ CTR
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 1, r0, c0, c0, 1       @ CLIDR
        str r0, [r1], #4
        mov r2, #0                      @ CCSIDR for L1D, L1I, L2
        mcr p15, 2, r2, c0, c0, 0
        isb
        mov r0, r3
        mrc p15, 1, r0, c0, c0, 0
        str r0, [r1], #4
        mov r2, #1
        mcr p15, 2, r2, c0, c0, 0
        isb
        mov r0, r3
        mrc p15, 1, r0, c0, c0, 0
        str r0, [r1], #4
        mov r2, #2
        mcr p15, 2, r2, c0, c0, 0
        isb
        mov r0, r3
        mrc p15, 1, r0, c0, c0, 0
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 0       @ ID_PFR0
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 1       @ ID_PFR1
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 2       @ ID_DFR0
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 4       @ ID_MMFR0
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 5       @ ID_MMFR1
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 6       @ ID_MMFR2
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c1, 7       @ ID_MMFR3
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 0       @ ID_ISAR0
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 1       @ ID_ISAR1
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 2       @ ID_ISAR2
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 3       @ ID_ISAR3
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 4       @ ID_ISAR4
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c0, c2, 5       @ ID_ISAR5
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c9, c12, 0      @ PMCR
        str r0, [r1], #4
        mov r0, r3
        mrc p14, 0, r0, c0, c0, 0       @ DBGDIDR
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c1, c0, 0       @ SCTLR (reset value)
        str r0, [r1], #4
        mov r0, r3
        mrc p15, 0, r0, c1, c0, 2       @ CPACR
        str r0, [r1], #4
        mov r0, #0
        DONE
        VECTORS
