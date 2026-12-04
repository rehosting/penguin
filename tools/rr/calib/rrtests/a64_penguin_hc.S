// Penguin hypercalls for record/replay. The guest kernel issues penguin's
// calls as the SMCCC call 0xC3001337 (x8 = number, x6 = argument 0,
// x1-x4 = arguments 1-4). With penguin's QEMU patches (nix/patches) KVM
// forwards it to QEMU, which, with no penguin handler, syncs the vCPU,
// sets x0 = x6 and writes the registers back: a whole SETREGS. Without
// them KVM answers NOT_SUPPORTED. Also penguin's TCG hypercall
// instruction, which UNDEFs on the A57 (the vector steps past it) and
// must UNDEF in the replay too.
//
// RESULTS: [0] rounds, [1] hash of x0 after every call
        .include "a64.inc"
        SETVBAR
        ldr x10, =RESULTS
        mov x20, #0
        mov x21, #0
1:      ldr x0, =0xc3001337
        mov x8, #0x40
        add x6, x21, #0x100             // argument 0, returned in x0
        mov x1, x21
        mov x2, #2
        hvc #0
        eor x20, x20, x0
        ror x20, x20, #9
        mov x0, x21
        .inst 0xd500501f                // msr S0_0_c5_c0_0, xzr: UNDEF
        add x20, x20, x0
        add x21, x21, #1
        cmp x21, #300
        b.lo 1b
        str x21, [x10]
        str x20, [x10, #8]
        DONE
        VECTORS
