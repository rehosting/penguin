// virtio-blk for record/replay: QEMU's main loop and a worker thread write
// guest RAM while the guest polls. A minimal legacy virtio-mmio driver
// reads 64 runs of 8 sectors from a 1 MiB disk and busy-waits on the used
// ring's index, with no interrupts. The polls each wait takes are summed,
// so the replay must see each completion at the very instruction the
// recording did. MMU on.
//
// rrtest-disk: 1048576
// rrtest-args: -global virtio-mmio.ioeventfd=off
// rrtest-args: -drive file={disk},if=none,id=hd0,format=raw
// rrtest-args: -device virtio-blk-device,drive=hd0
//
// RESULTS: [0] requests, [1] data hash, [2] polls, [3] bad status,
//          [4] transport base
        .include "a64.inc"
        .equ MMIO0, 0x0a000000
        .equ Q, RESULTS + 0x10000       // desc, avail; used at +0x1000
        .equ REQ, RESULTS + 0x20000     // header, status at +0x10
        .equ BUF, RESULTS + 0x21000     // 4 KiB of data
        .equ NREQ, 64
        SETVBAR
        MMU_ON
        ldr x10, =RESULTS
        ldr x11, =MMIO0                 // find the block device
        mov x0, #32
1:      ldr w1, [x11, #0x8]             // DeviceID
        cmp w1, #2
        b.eq 2f
        add x11, x11, #0x200
        subs x0, x0, #1
        b.ne 1b
        b fail
2:      str x11, [x10, #32]
        mov w0, #0
        str w0, [x11, #0x70]            // Status: reset
        mov w0, #3
        str w0, [x11, #0x70]            // ACKNOWLEDGE | DRIVER
        mov w0, #0
        str w0, [x11, #0x24]            // GuestFeaturesSel
        str w0, [x11, #0x20]            // GuestFeatures: none
        mov w0, #4096
        str w0, [x11, #0x28]            // GuestPageSize
        mov w0, #0
        str w0, [x11, #0x30]            // QueueSel 0
        mov w0, #4
        str w0, [x11, #0x38]            // QueueNum
        mov w0, #4096
        str w0, [x11, #0x3c]            // QueueAlign
        ldr x12, =Q
        lsr x0, x12, #12
        str w0, [x11, #0x40]            // QueuePFN
        mov w0, #7
        str w0, [x11, #0x70]            // | DRIVER_OK

        ldr x13, =REQ
        ldr x14, =BUF
        str x13, [x12]                  // desc[0]: header, NEXT
        mov w0, #16
        str w0, [x12, #8]
        mov w0, #1
        strh w0, [x12, #12]
        strh w0, [x12, #14]             //   next 1
        str x14, [x12, #16]             // desc[1]: data, NEXT | WRITE
        mov w0, #4096
        str w0, [x12, #24]
        mov w0, #3
        strh w0, [x12, #28]
        mov w0, #2
        strh w0, [x12, #30]             //   next 2
        add x0, x13, #0x10
        str x0, [x12, #32]              // desc[2]: status, WRITE
        mov w0, #1
        str w0, [x12, #40]
        mov w0, #2
        strh w0, [x12, #44]
        strh wzr, [x12, #46]
        str wzr, [x13]                  // header: type IN, reserved

        mov x20, #0                     // data hash
        mov x21, #0                     // requests
        mov x22, #0                     // polls
        mov x23, #0                     // bad status
3:      mov x0, #37                     // sector (i * 37) % 2040
        mul x0, x21, x0
        mov x1, #2040
        udiv x2, x0, x1
        msub x0, x2, x1, x0
        str x0, [x13, #8]
        mov w0, #0xff
        strb w0, [x13, #0x10]           // status, until the device writes it
        and x0, x21, #3                 // avail.ring[i % 4] = 0
        add x1, x12, #68
        strh wzr, [x1, x0, lsl #1]
        add w0, w21, #1
        dmb ish
        strh w0, [x12, #66]             // avail.idx = i + 1
        dmb ish
        str wzr, [x11, #0x50]           // QueueNotify 0
        add x1, x12, #0x1000
4:      add x22, x22, #1                // poll used.idx
        ldrh w2, [x1, #2]
        cmp w2, w0, uxth
        b.ne 4b
        dmb ish
        ldrb w2, [x13, #0x10]
        cbz w2, 5f
        add x23, x23, #1
5:      mov x2, #0                      // hash the data
6:      ldr x3, [x14, x2]
        eor x20, x20, x3
        ror x20, x20, #13
        add x2, x2, #8
        cmp x2, #4096
        b.lo 6b
        add x21, x21, #1
        cmp x21, #NREQ
        b.lo 3b
        str x21, [x10]
        str x20, [x10, #8]
        str x22, [x10, #16]
        str x23, [x10, #24]
        ldr w0, [x11, #0x60]            // InterruptStatus
        str w0, [x11, #0x64]            // ack
fail:   DONE
        VECTORS
