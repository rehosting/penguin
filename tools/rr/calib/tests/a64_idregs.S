// Store the ID registers an arm64 kernel looks at in RESULTS (8 bytes each),
// so the two CPU models can be compared word by word. A read that is
// undefined leaves the sentinel 0xdeadbeef (the handler steps past it).
        .include "a64.inc"
        SETVBAR
        ldr x1, =RESULTS
        ldr x3, =0xdeadbeef
        .macro ID reg
        mov x0, x3
        mrs x0, \reg
        str x0, [x1], #8
        .endm
        ID midr_el1
        ID mpidr_el1
        ID revidr_el1
        ID ctr_el0
        ID dczid_el0
        ID clidr_el1
        msr csselr_el1, xzr
        isb
        ID ccsidr_el1
        mov x0, #1
        msr csselr_el1, x0
        isb
        ID ccsidr_el1
        mov x0, #2
        msr csselr_el1, x0
        isb
        ID ccsidr_el1
        ID id_aa64pfr0_el1
        ID id_aa64pfr1_el1
        ID id_aa64dfr0_el1
        ID id_aa64isar0_el1
        ID id_aa64isar1_el1
        ID id_aa64mmfr0_el1
        ID id_aa64mmfr1_el1
        ID id_aa64mmfr2_el1
        ID id_pfr0_el1
        ID id_dfr0_el1
        ID id_isar5_el1
        ID mvfr0_el1
        ID mvfr1_el1
        ID pmcr_el0
        ID sctlr_el1
        ID cpacr_el1
        ID cntfrq_el0
        ID aidr_el1
        mov x0, #0
        DONE
        VECTORS
