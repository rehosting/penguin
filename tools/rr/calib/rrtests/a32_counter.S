@ Counter reads for record/replay, from AArch32 (a 32-bit guest kernel's
@ MRRC/MRC of the generic timer; see a64_counter.S). The recorder rewrites
@ each of them into an MRC of ID_AFR0, which KVM traps, and gives the guest
@ the timer register, both halves for an MRRC. Each round spins until
@ CNTVCT has moved on by 100000 ticks, so only replaying the recorded
@ values gives the same loop counts. Some reads go to lr and r11-r12, to
@ cover the banked and high registers. The ID_AFR0 read at the end is a
@ real one: it must not be taken for a rewritten counter read.
@
@ RESULTS: [0] reads, [1] hash of every value read, [2]/[3] last CNTVCT
@ low/high, [4]/[5] last CNTPCT low/high, [6] ID_AFR0
        .include "a32.inc"
        SETVBAR
        ldr r10, =RESULTS
        mov r9, #0                      @ hash
        mov r8, #0                      @ reads
        mov r7, #0                      @ rounds
        ldr r6, =100000
1:      mrrc p15, 1, r4, r5, c14        @ CNTVCT at the start of the round
2:      mrrc p15, 1, r2, lr, c14        @ CNTVCT, high half to lr
        add r8, r8, #1
        eor r9, r9, r2
        eor r9, r9, lr
        ror r9, r9, #7
        subs r0, r2, r4
        sbc r1, lr, r5
        cmp r1, #0
        bne 3f
        cmp r0, r6
        blo 2b
3:      mrrc p15, 0, r0, r1, c14        @ CNTPCT
        add r9, r9, r0
        eor r9, r9, r1
        mrc p15, 0, r12, c14, c3, 1     @ CNTV_CTL
        mrc p15, 0, r11, c14, c3, 0     @ CNTV_TVAL
        add r8, r8, #3
        eor r9, r9, r12
        add r9, r9, r11
        mrrc p15, 1, r3, r12, c14       @ CNTVCT never goes back
        add r8, r8, #1
        cmp r12, lr
        blo 9f
        bhi 4f
        cmp r3, r2
        blo 9f
4:      add r7, r7, #1
        cmp r7, #200
        blo 1b
        b 8f
9:      ldr r8, =0xbad
8:      str r8, [r10]
        str r9, [r10, #4]
        str r3, [r10, #8]
        str r12, [r10, #12]
        str r0, [r10, #16]
        str r1, [r10, #20]
        mrc p15, 0, r0, c0, c1, 3       @ ID_AFR0
        str r0, [r10, #24]
        DONE
        VECTORS
