
#define DECLARE_REGISTER(x,y,z) register unsigned long reg##x asm(#y) = z;
#define COMMA ,

#if defined(CONFIG_X86_64) || defined(__x86_64__) || defined(CONFIG_I386) || (defined(__i386__) && !defined(__x86_64__))
#include <sys/syscall.h>
#include <unistd.h>

static inline void igloo_enable_iopl(void) {
    static int enabled;
    if (!enabled) {
        syscall(SYS_iopl, 3);
        enabled = 1;
    }
}
#define PREPARE_HYPERCALL() igloo_enable_iopl()
#else
#define PREPARE_HYPERCALL() do {} while (0)
#endif

#if defined(CONFIG_ARM64) || defined(__aarch64__)
    #define REGISTER1 DECLARE_REGISTER(0,x8,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,x0,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,x1,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,x2,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,x3,arg4)

    #define ASM(x)  asm volatile(\
       "msr S0_0_c5_c0_0, xzr"\
        : "+r"(reg1)\
        : "r"(reg0) x \
        : "memory" \
    );
    #define RETURN  return reg1;
#elif defined(CONFIG_ARM) || defined(__arm__)
    #define REGISTER1 DECLARE_REGISTER(0,r7,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,r0,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,r1,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,r2,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,r3,arg4)

    #define ASM(x)  asm volatile(\
       "mcr p7, 0, r0, c0, c0, 0"\
        : "+r"(reg1)\
        : "r"(reg0) x \
        : "memory" \
    );
    #define RETURN return reg1;

#elif defined(CONFIG_MIPS) || defined(mips) || defined(__mips__) || defined(__mips) || defined(__mips64)
    #define REGISTER1 DECLARE_REGISTER(0,v0,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,a0,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,a1,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,a2,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,a3,arg4)
    #define ASM(x)  asm volatile(\
       "movz $0, $0, $0"\
        : "+r"(reg0) \
        : "r"(reg1) x \
        : "memory" \
    );
    #define RETURN  return reg0;
#elif defined(CONFIG_X86_64) || defined(__x86_64__)
    #define REGISTER1 DECLARE_REGISTER(0,rax,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,rdi,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,rsi,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,rdx,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,r10,arg4)

    #define ASM(x) do { \
        asm volatile(\
            "outl %%eax, $0x88"\
            : "+a"(reg0) \
            : "r"(reg1) x  \
            : "memory" ); \
    } while (0);
    #define RETURN return reg0;
#elif defined(CONFIG_I386) || (defined(__i386__) && !defined(__x86_64__))
    #define REGISTER1 DECLARE_REGISTER(0,eax,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,ebx,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,ecx,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,edx,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,esi,arg4)

    #define ASM(x) do { \
        asm volatile(\
            "outl %%eax, $0x88"\
            : "+a"(reg0) \
            : "r"(reg1) x  \
            : "memory" \
        ); \
    } while (0);
    #define RETURN return reg0;
#elif defined(CONFIG_LOONGARCH64) || defined(__loongarch64)
    #define REGISTER1 DECLARE_REGISTER(0,a7,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,a0,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,a1,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,a2,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,a3,arg4)

    #define ASM(x)  asm volatile( \
       "cpucfg $r0, $r0" \
        : "+r" (reg1) \
        : "r" (reg0) x \
        : "memory" \
    );
    #define RETURN return reg1;
#elif defined(CONFIG_PPC64) || defined(CONFIG_PPC) || defined(__powerpc__) || defined(__powerpc64__)
    #define REGISTER1 DECLARE_REGISTER(0,r0,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,r3,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,r4,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,r5,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,r6,arg4)

    #define ASM(x) asm volatile(\
        "xori 10, 10, 0"\
        : "+r"(reg1) \
        : "r"(reg0) x  \
        : "memory" \
    );
    #define RETURN return reg1;
#elif defined(CONFIG_RISCV) || defined(__riscv)
    #define REGISTER1 DECLARE_REGISTER(0,a7,num)
    #define REGISTER2 REGISTER1 DECLARE_REGISTER(1,a0,arg1)
    #define REGISTER3 REGISTER2 DECLARE_REGISTER(2,a1,arg2)
    #define REGISTER4 REGISTER3 DECLARE_REGISTER(3,a2,arg3)
    #define REGISTER5 REGISTER4 DECLARE_REGISTER(4,a3,arg4)

    #define ASM(x) asm volatile(\
        "xori x0, x0, 0"\
        : "+r"(reg1) \
        : "r"(reg0) x  \
        : "memory" \
    );
    #define RETURN return reg1;
#else
#error "not supported"
#endif
static inline unsigned long igloo_hypercall(unsigned long num, unsigned long arg1){
    PREPARE_HYPERCALL();
    REGISTER2
    ASM()
    RETURN
}
static inline unsigned long igloo_hypercall2(unsigned long num, unsigned long arg1, unsigned long arg2){
    PREPARE_HYPERCALL();
    REGISTER3
    ASM(COMMA"r"(reg2))
    RETURN
}

static inline unsigned long igloo_hypercall3(unsigned long num, unsigned long arg1, unsigned long arg2, unsigned long arg3){
    PREPARE_HYPERCALL();
    REGISTER4
    ASM(COMMA "r"(reg2)COMMA "r"(reg3))
    RETURN
}
static inline unsigned long igloo_hypercall4(unsigned long num, unsigned long arg1, unsigned long arg2, unsigned long arg3, unsigned long arg4){
    PREPARE_HYPERCALL();
    REGISTER5
    ASM(COMMA "r"(reg2)COMMA "r"(reg3)COMMA "r"(reg4))
    RETURN
}

#ifdef MAGIC_VALUE
#include <string.h>

/* The host could not read our memory: touch it and call again. */
#define RETRY 0xDEADBEEF
/* Size of the output buffer, the last pointer of an hc() call. */
#define HC_OUTPUT_SIZE 0x1000
#define HC_PAGE 0x1000

/*
 * Touch every page the host will use: the pointer array s, the strings
 * s[0..len-2] and the output buffer s[len-1]. The host reads them through the
 * CPU's address translation, which on MIPS is only the TLB, so a page can be
 * mapped and still be out of its reach until we use it again.
 */
static inline void hc_touch(void **s, int len) {
    volatile char *out = s[len - 1];
    for (int i = 0; i < len - 1; i++) {
        const volatile char *p = s[i];
        size_t n = strlen(s[i]) + 1;
        for (size_t off = 0; off < n; off += HC_PAGE)
            (void)p[off];
        (void)p[n - 1];
    }
    for (int off = 0; off < HC_OUTPUT_SIZE; off += HC_PAGE)
        out[off] = out[off];
    out[HC_OUTPUT_SIZE - 1] = out[HC_OUTPUT_SIZE - 1];
    /* The array last: it is the first thing the host reads. */
    for (int i = 0; i < len; i++)
        (void)*(void *volatile *)&s[i];
}

/* The host bounds the number of retries. */
static inline int hc(int hc_type, void **s,int len) {
    uint64_t ret;
    do {
        hc_touch(s, len);
        ret = igloo_hypercall3(MAGIC_VALUE,(unsigned long)hc_type,(unsigned long)s,(unsigned long)len);
    } while (ret == RETRY);

    return ret;
}
#endif
