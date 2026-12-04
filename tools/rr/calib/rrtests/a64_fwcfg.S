// fw_cfg DMA for record/replay: QEMU writes guest RAM on the vCPU thread,
// while it emulates the MMIO store that starts the transfer. 200 reads of
// the signature, the ID and the file directory, of varying lengths, into
// one buffer; each is hashed. MMU on, so the guest sees QEMU's writes.
//
// RESULTS: [0] transfers, [1] hash of the data, [2] failed transfers
        .include "a64.inc"
        .equ FWCFG, 0x09020000
        .equ DMA, RESULTS + 0x1000      // FWCfgDmaAccess
        .equ BUF, RESULTS + 0x2000
        SETVBAR
        MMU_ON
        ldr x10, =RESULTS
        ldr x11, =FWCFG
        ldr x12, =DMA
        ldr x13, =BUF
        mov x20, #0                     // hash
        mov x21, #0                     // transfers
        mov x22, #0                     // failures
1:      and x0, x21, #3                 // key: 0 signature, 1 ID, 0x19 dir
        cmp x0, #2
        mov x1, #0x19
        csel x0, x1, x0, hs
        lsl w0, w0, #16
        mov w2, #0x0a                   // SELECT | READ
        orr w0, w0, w2
        rev w0, w0
        str w0, [x12]                   // control
        and x1, x21, #0xff
        add w1, w1, #4                  // length 4..259
        rev w2, w1
        str w2, [x12, #4]
        rev x2, x13
        str x2, [x12, #8]               // address
        rev x0, x12
        dsb sy
        str x0, [x11, #16]              // the DMA register: QEMU copies now
        ldr w0, [x12]                   // control: 0 when done
        cbz w0, 2f
        add x22, x22, #1
2:      mov x2, #0                      // hash the bytes read
3:      ldrb w3, [x13, x2]
        eor x20, x20, x3
        ror x20, x20, #5
        add x2, x2, #1
        cmp x2, x1
        b.lo 3b
        add x21, x21, #1
        cmp x21, #200
        b.lo 1b
        str x21, [x10]
        str x20, [x10, #8]
        str x22, [x10, #16]
        DONE
        VECTORS
