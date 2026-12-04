@ 100 SETEND BE/LE pairs with SCTLR.SED set, as Linux on arm64 sets it:
@ UNDEFINED on v8 (the handler skips each), so the endianness never changes.
        .include "a32.inc"
        SETVBAR
        mrc p15, 0, r1, c1, c0, 0
        orr r1, r1, #(1 << 8)           @ SED
        mcr p15, 0, r1, c1, c0, 0
        isb
        mov r0, #100
1:      setend be
        setend le
        subs r0, r0, #1
        bne 1b
        DONE
        VECTORS
