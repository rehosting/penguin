// Counter reads for record/replay. CNTVCT_EL0 and CNTPCT_EL0 reads don't
// trap on the A57, so the recorder rewrites each MRS of them into an MRS
// of a reserved ID register, which KVM traps, and gives the guest the
// counter. Here the guest's control flow depends on the values: each round
// spins until the counter has moved on by 100000 ticks (0.4 ms at 250 MHz;
// a forwarded read takes about 0.1 ms), so the number of reads differs
// from run to run, and only replaying the recorded values gives the same
// loop counts.
//
// RESULTS: [0] reads, [1] hash of every value read, [2] last CNTVCT,
// [3] last CNTPCT
        .include "a64.inc"
        SETVBAR
        ldr x10, =RESULTS
        mov x20, #0                     // hash
        mov x21, #0                     // reads
        mov x22, #0                     // rounds
        ldr x5, =100000
1:      mrs x3, cntvct_el0
2:      mrs x17, cntvct_el0
        add x21, x21, #1
        eor x20, x20, x17
        ror x20, x20, #7
        sub x4, x17, x3
        cmp x4, x5
        b.lo 2b
        mrs x0, cntpct_el0
        add x21, x21, #1
        add x20, x20, x0
        mrs x30, cntvct_el0
        add x21, x21, #1
        cmp x30, x17                    // never goes back
        b.lo 9f
        add x22, x22, #1
        cmp x22, #200
        b.lo 1b
        b 8f
9:      mov x21, #0xbad
8:      str x21, [x10]
        str x20, [x10, #8]
        str x30, [x10, #16]
        str x0, [x10, #24]
        DONE
        VECTORS
