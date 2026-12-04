@ Shared prologue/epilogue for A32 calibration tests (see calib/README.md).
@ The image is loaded and entered at BASE in SVC mode, MMU off, IRQ/FIQ masked.
        .syntax unified
        .arm
        .equ BASE, 0x41000000
        .equ RESULTS, 0x41100000
        .equ EXIT, 0x3f000000
        .equ PL011, 0x09000000

@ ABS reg, sym: load the absolute address of a label (images are not linked)
        .macro ABS reg, sym
        ldr \reg, =(BASE + (\sym - _start))
        .endm

@ Vector table whose handlers return to the instruction after the one that
@ raised the exception (undef, svc, prefetch abort/BKPT), or skip the faulting
@ access (data abort). Install with SETVBAR.
        .macro VECTORS
        .balign 32
vectors:
        b .                     @ reset
        movs pc, lr             @ undef: lr = next instruction
        movs pc, lr             @ svc:   lr = next instruction
        movs pc, lr             @ pabt/bkpt: lr = bkpt + 4
        subs pc, lr, #4         @ dabt:  lr = faulting + 8
        b .
        b .                     @ irq
        b .                     @ fiq
        .endm

        .macro SETVBAR
        ABS r0, vectors
        mcr p15, 0, r0, c12, c0, 0
        isb
        .endm

@ DONE: stop. The store at `done` exits on KVM and is the TCG breakpoint.
        .macro DONE
        ldr r12, =EXIT
done:   str r0, [r12]
        b .
        .ltorg
        .endm

        .text
        .global _start
_start:
