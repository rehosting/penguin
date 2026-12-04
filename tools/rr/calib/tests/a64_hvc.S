// 100 HVC PSCI_VERSION calls (KVM: in-kernel PSCI; TCG: QEMU's PSCI).
        .include "a64.inc"
        SETVBAR
        mov x4, #100
1:      mov x0, #0x84000000
        hvc #0
        add x5, x5, x0
        subs x4, x4, #1
        b.ne 1b
        DONE
        VECTORS
