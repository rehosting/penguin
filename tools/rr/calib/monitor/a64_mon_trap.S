// Does an exit inside an LDXR/STXR window always make the STXR fail?
// 1000 increments; the first attempt of each takes a trapped CTR_EL0 read
// (TID2) between the LDXR and the STXR. x9 counts failed STXRs.
        .include "a64.inc"
        ldr x1, =RESULTS
        mov x0, #1000
        mov x9, #0
loop:   mov x7, #1
1:      ldxr w2, [x1]
        cbz x7, 2f
        mrs x8, ctr_el0
2:      mov x7, #0
        add w2, w2, #1
        stxr w3, w2, [x1]
        add x9, x9, x3
        cbnz w3, 1b
        subs x0, x0, #1
        b.ne loop
        DONE
