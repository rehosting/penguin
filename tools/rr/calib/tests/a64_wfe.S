// 100 WFEs (KVM may trap them: TWE depends on host scheduling).
        .include "a64.inc"
        mov x0, #100
1:      sev
        wfe
        subs x0, x0, #1
        b.ne 1b
        DONE
