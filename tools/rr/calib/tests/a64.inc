// Shared prologue/epilogue for A64 calibration tests (see calib/README.md).
// The image is loaded and entered at BASE at EL1h, MMU off, DAIF masked.
        .equ BASE, 0x41000000
        .equ RESULTS, 0x41100000
        .equ EXIT, 0x3f000000
        .equ PL011, 0x09000000

        .macro ABS reg, sym
        ldr \reg, =(BASE + (\sym - _start))
        .endm

// Vector table: every synchronous exception from the current EL (SPx)
// returns past the instruction that raised it, except SVC/HVC/SMC, whose
// ELR already points past it.
        .macro VECTORS
        .balign 2048
vectors:
        .balign 0x80
        b .                     // current EL, SP0
        .org vectors + 0x200
        mrs x28, esr_el1        // current EL, SPx, synchronous
        lsr x28, x28, #26
        cmp x28, #0x15          // SVC64
        b.eq 1f
        cmp x28, #0x16          // HVC64
        b.eq 1f
        mrs x28, elr_el1
        add x28, x28, #4
        msr elr_el1, x28
1:      eret
        .org vectors + 0x280
        b .                     // IRQ
        .org vectors + 0x800
        .endm

        .macro SETVBAR
        adr x0, vectors         // tests run where they are loaded
        msr vbar_el1, x0
        isb
        .endm

// Identity-map with the MMU and caches on, as a real kernel runs: the
// first GiB (devices) as Device-nGnRnE, the second (RAM) as Normal
// write-back, so that the guest sees QEMU's (cacheable) writes to RAM.
// Uses x0 and x1, and the level 1 table at PT.
        .equ PT, 0x41200000
        .macro MMU_ON
        ldr x1, =PT
        mov x0, #0x401                  // [0]: block at 0, AF, AttrIndx 0
        str x0, [x1]
        ldr x0, =0x40000705             // [1]: block at 1 GiB, AF, SH inner,
        str x0, [x1, #8]                //      AttrIndx 1
        dsb sy
        dc civac, x1                    // the walk is cacheable: no stale line
        dsb sy
        ldr x0, =0xff00                 // MAIR: 0 Device-nGnRnE, 1 Normal WB
        msr mair_el1, x0
        ldr x0, =0x100803519            // TCR: T0SZ 25, WBWA inner shareable,
        msr tcr_el1, x0                 //      4K, EPD1, IPS 36 bits
        msr ttbr0_el1, x1
        isb
        tlbi vmalle1
        dsb sy
        isb
        mrs x0, sctlr_el1
        orr x0, x0, #(1 << 0)           // M
        orr x0, x0, #(1 << 2)           // C
        orr x0, x0, #(1 << 12)          // I
        msr sctlr_el1, x0
        isb
        .endm

        .macro DONE
        ldr x12, =EXIT
done:   str w0, [x12]
        b .
        .ltorg
        .endm

        .text
        .global _start
_start:
