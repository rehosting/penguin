@ 100 WFEs (KVM may trap them: TWE depends on host scheduling).
        .include "a32.inc"
        mov r0, #100
1:      sev
        wfe
        subs r0, r0, #1
        bne 1b
        DONE
