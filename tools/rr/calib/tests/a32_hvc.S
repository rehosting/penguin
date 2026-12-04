@ 100 HVC PSCI_VERSION calls (KVM: in-kernel PSCI; TCG: QEMU's PSCI).
        .include "a32.inc"
        mov r4, #100
1:      ldr r0, =0x84000000
        hvc #0
        add r5, r5, r0
        subs r4, r4, #1
        bne 1b
        DONE
