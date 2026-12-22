#!/usr/bin/env python3
from penguin import Plugin, plugins
from os.path import join

kffi = plugins.kffi
mem = plugins.mem
syscalls = plugins.syscalls

CALLBACK_ARGS = [
    1,
    0xffffffff,
    0xf0f0f0f0f0f0f0f0,
    2,
    3,
    4,
    9,
    0x1337c0de,
]


# igloo_test_call_cb's callback arguments (struct igloo_cb_vals): int, u64,
# int, int, u64, int, u64, int, int, int, int, u64. On a 32-bit kernel that is
# 18 argument words (pads in front of b and g), so the trampoline's host reads
# stack words past the sixteenth.
CB12_VALS = {
    "a": -7, "b": 0x0123456789abcdef, "c": 0x7fffffff, "d": -0x80000000,
    "e": 0xfedcba9876543210, "f": 12345, "g": 0x8000000000000001, "h": -1,
    "i": 9, "j": 10, "k": 11, "l": 0x1122334455667788,
}
CB12_RET = 0xa5a5a5a55a5a5a5a

# igloo_test_mixed16(int, u64, int, int, u64, int, u64, int, u64): 16 words on
# arm and mips o32 (pads at words 1, 9 and 13).
MIXED16_ARGS = [-3, 0x1111111122222222, 0x7ffffff0, -0x12345678, 0x5555555566666666,
                6, 0x7777777788888888, -8, 0x99999999aaaaaaaa]

# The port the guest's IPv6 listener holds while the host calls inet6_lookup.
INET6_PORT = 8431
M64 = 0xFFFFFFFFFFFFFFFF


def _s32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


class KFFITest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        if self.panda.bits == 32:
            self.mask = 0xffffffff
        else:
            self.mask = 0xffffffffffffffff

        self.cb_args = [
            i & self.mask for i in CALLBACK_ARGS
        ]

    def callback(self, pt_regs, a, b, c, d, e, f, g, h):
        for i, val in enumerate([a, b, c, d, e, f, g, h]):
            if self.cb_args[i] != val:
                raise ValueError(f"Expected {CALLBACK_ARGS[i]} for arg {i}, got {val}")

        with open(join(self.outdir, "kffi_test.txt"), "a") as f:
            f.write("Callback called with expected values!\n")
        return 42

    def callback16(self, pt_regs, a0, a1, a2, a3, a4, a5, a6, a7,
                   a8, a9, a10, a11, a12, a13, a14, a15):
        # (named parameters: kffi reads as many arguments as the callback takes)
        args = [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15]
        want = [0x100 + i for i in range(16)]
        got = [a & 0xFFFFFFFF if a is not None else None for a in args]
        if got != want:
            raise ValueError(f"callback16: expected {want}, got {got}")
        self.write_result("16-word trampoline call passed")
        return 42

    def callback12(self, pt_regs, a, b, c, d, e, f, g, h, i, j, k, last):
        got = dict(a=a, b=b, c=c, d=d, e=e, f=f, g=g, h=h, i=i, j=j, k=k, l=last)
        for name, want in CB12_VALS.items():
            mask = M64 if name in ("b", "e", "g", "l") else 0xFFFFFFFF
            if got[name] is None or (got[name] & mask) != (want & mask):
                raise ValueError(f"callback12: {name} expected {want:#x}, got {got[name]!r}")
        self.write_result("12-argument typed callback passed")
        return CB12_RET

    def write_result(self, line):
        with open(join(self.outdir, "kffi_test.txt"), "a") as f:
            f.write(line + "\n")

    def wide_tests(self):
        """More than eight argument words, both directions. A driver in word
        mode (PORTAL_FFI_MAX_WORDS) takes up to 16 words on kffi.call, and one
        with PORTAL_TRAMP_STACK_ARGS any number on a callback; with an older
        driver, check that kffi refuses what it cannot pass."""
        word_mode = kffi._ffi_max_words() is not None
        stack_args = kffi._tramp_stack_args()

        # A real variadic kernel function: 11 ints and a u64 after buf, size
        # and fmt are 16 words on a 32-bit kernel, the u64 pair at words 14-15.
        buf = yield from kffi.kmalloc(128)
        ints = [0x10 + i for i in range(11)]
        big = 0x123456789a
        fmt = " ".join(["%x"] * 11) + " %llx"
        if word_mode:
            n = yield from kffi.call("snprintf", buf, 128, fmt, *ints, big)
            text = yield from mem.read_str(buf)
            want = " ".join(f"{x:x}" for x in ints) + f" {big:x}"
            assert text == want, f"snprintf wrote {text!r}, expected {want!r}"
            assert n == len(want), f"snprintf returned {n}, expected {len(want)}"
        else:
            try:
                yield from kffi.call("snprintf", buf, 128, fmt, *ints, big)
                assert False, "an 8-argument driver accepted a 15-argument call"
            except ValueError:
                pass
        yield from kffi.kfree(buf)

        if word_mode:
            # Driver functions whose arguments the compiler decodes.
            args16 = [1, -2, 3, 0x10000, -0x7fffffff, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x7fff0000]
            val = yield from kffi.call("igloo_test_function16", *args16)
            assert val == _s32(sum(args16)), f"igloo_test_function16: {val} != {_s32(sum(args16))}"

            val = yield from kffi.call("igloo_test_mixed16", *MIXED16_ARGS)
            want = sum((k + 1) * v for k, v in enumerate(MIXED16_ARGS)) & M64
            assert val == want, f"igloo_test_mixed16: {val:#x} != {want:#x}"

        if stack_args:
            # The kernel side of a wide callback: the driver calls a trampoline
            # with 12 typed arguments.
            fn = kffi.ffi.get_function("igloo_test_call_cb")
            assert fn is not None, "no signature for igloo_test_call_cb in igloo.ko's ISF"
            cb_type = fn.parameters[0].type_info
            tramp = yield from kffi.callback(self.callback12, func_type=cb_type)
            vals = kffi.new("struct igloo_cb_vals", {k: v & (M64 if k in "begl" else 0xFFFFFFFF)
                                                     for k, v in CB12_VALS.items()})
            ret = yield from kffi.call("igloo_test_call_cb", tramp, vals)
            assert ret == CB12_RET, f"igloo_test_call_cb returned {ret!r}, expected {CB12_RET:#x}"

        if stack_args and word_mode:
            # Both ends ours: kffi.call a trampoline with 16 words.
            tramp = yield from kffi.callback(self.callback16)
            ret = yield from kffi.call(tramp, *[0x100 + i for i in range(16)])
            assert ret == 42, f"16-word trampoline call returned {ret}"
        elif not stack_args:
            try:
                yield from kffi.callback(self.callback16)
                assert False, "an 8-word driver accepted a 16-word callback"
            except ValueError:
                pass

        mode = "word mode" if word_mode and stack_args else "8-word driver fallback"
        self.write_result(f"Wide kffi tests passed ({mode})")

    def cdef_size_test(self):
        """size_t, long and pointers in a cdef struct are the arch's word size.
        size_t is a typedef from the arch's musl headers. The chars in between
        make every wrong size move the fields after it."""
        kffi.cdef("""
            #include <stddef.h>
            struct penguin_cdef_sizes {
                char pad0;
                size_t size;
                char pad1;
                long slong;
                char pad2;
                void *ptr;
            };
        """)
        word = self.panda.bits // 8
        name = "struct penguin_cdef_sizes"
        got = {f: kffi.ffi.offsetof(name, f) for f in ("size", "slong", "ptr")}
        got["end"] = kffi.ffi.sizeof(name)
        want = {"size": word, "slong": 3 * word, "ptr": 5 * word, "end": 6 * word}
        # An exception here would end the run; the verifier reports the missing line.
        if got == want:
            self.write_result("cdef type sizes match the arch")
        else:
            self.write_result(f"cdef struct layout: expected {want}, got {got}")

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x17])
    def test_inet6_lookup(self, regs, proto, syscall, fd, op, arg):
        """A real named function of nine parameters (the last four on the stack
        on x86_64 and 32-bit arm/mips): find the guest's listener on
        [::1]:INET6_PORT. A wrong daddr or dport -- stack words -- finds none."""
        if kffi._ffi_max_words() is None:
            try:
                yield from kffi.call("inet6_lookup", 0, 0, 0, 0, 0, 0, 0, 0, 0)
                assert False, "an 8-argument driver accepted a 9-argument call"
            except ValueError:
                pass
            self.write_result("inet6_lookup: ok (refused by the 8-argument driver)")
            return
        init_net = kffi.get_function_address("init_net")
        hashinfo = kffi.get_function_address("tcp_hashinfo")
        assert init_net and hashinfo, f"init_net {init_net}, tcp_hashinfo {hashinfo}"
        be = getattr(self.panda, "endianness", "little") == "big"
        dport = INET6_PORT if be else ((INET6_PORT & 0xff) << 8) | (INET6_PORT >> 8)
        any_addr = b"\x00" * 16
        loopback = b"\x00" * 15 + b"\x01"
        sk = yield from kffi.call("inet6_lookup", init_net, hashinfo, 0, 0,
                                  any_addr, 0, loopback, dport, 0)
        sk = getattr(sk, "address", sk)
        assert sk, "inet6_lookup found no listener on [::1]:%d" % INET6_PORT
        yield from kffi.call("sock_gen_put", sk)
        self.write_result("inet6_lookup: ok (found the listener)")

    @syscalls.syscall("on_sys_ioctl_return", arg_filters=[0x14, 0x15, 0x16])
    def test_kffi(self, regs, proto, syscall, fd, op, arg):
        self.logger.info("Starting KFFI & DWARFFI Integration Tests...")

        # Standard test
        args = [3, 8, 9, 0x1338c0de, 12, 13, 14, 15]
        val = yield from kffi.call("igloo_test_function", *args)
        assert val == sum(args), f"Expected {sum(args)}, got {val}, r/w failed"

        # ---------------------------------------------------------
        # NEW: 64-BIT & MIXED ARCHITECTURE TESTS
        # ---------------------------------------------------------
        self.logger.info("Testing 64-bit and mixed argument marshalling...")

        # Test 1: All 64-bit arguments
        args_64 = [0x1111111111111111, 0x2222222222222222, 3, 4, 5, 6, 7, 0x8888888888888888]
        val_64 = yield from kffi.call("igloo_test_64b_function", *args_64)

        # Calculate expected value and force signed 32-bit overflow
        expected_64 = sum(args_64) & 0xFFFFFFFF
        if expected_64 >= 0x80000000:
            expected_64 -= 0x100000000

        assert val_64 == expected_64, f"Expected {expected_64}, got {val_64} in 64-bit test"

        # Test 2: Interleaved 32-bit and 64-bit arguments
        args_mixed = [1, 0x100000002, 3, 0x300000004, 5, 0x500000006, 7, 0x700000008]
        val_mixed = yield from kffi.call("igloo_test_mixed_function", *args_mixed)
        # In C logic: a+c+e+g = 1+3+5+7 = 16
        # b+d+f+h = 0x100000002 + 0x300000004 + 0x500000006 + 0x700000008 = 0x1000000014
        # (int)(0x1000000014) = 0x14 = 20
        # Return value = 16 + 20 = 36
        assert val_mixed == 36, f"Expected 36, got {val_mixed} in mixed arg test"
        level = b"\x01\x03"
        yield from kffi.call("igloo_printk", level + b"test printk %d %d %d %d\x00", 1, 2, 3, 4)

        # ---------------------------------------------------------
        # NEW: DWARFFI ENHANCEMENTS & MARSHALLING TESTS
        # ---------------------------------------------------------
        self.logger.info("Testing DWARFFI nested struct & array initialization...")

        # 1. Deep initialization & Arrays
        # (Using list_head as it is universally available in the Linux kernel ISF)
        nodes = kffi.new("struct list_head[2]", [
            {"next": 0x1111, "prev": 0x2222},
            {"next": 0x3333, "prev": 0x4444}
        ])
        assert nodes[0].next == 0x1111, "Deep initialization failed"
        assert nodes[1].prev == 0x4444, "Deep initialization failed"

        # 2. Struct-to-struct assignment (Zero-copy memory slice test)
        nodes[1] = nodes[0]
        assert nodes[1].next == 0x1111, "Struct assignment failed"
        assert nodes[1].prev == 0x2222, "Struct assignment failed"

        # 3. Extracting raw bytes natively
        raw_bytes = bytes(nodes)
        expected_size = kffi.ffi.sizeof("struct list_head") * 2
        assert len(raw_bytes) == expected_size, f"Expected {expected_size} bytes, got {len(raw_bytes)}"

        # 4. KFFI Auto-Marshalling: Pass BoundTypeInstance to a kernel function
        # The KFFI _prepare_ffi_call marshaller should automatically kmalloc,
        # write the bytes, and pass the pointer!
        try:
            yield from kffi.call("igloo_test_function", 1, 2, 3, 4, 5, 6, 7, nodes[0])
        except Exception as e:
            assert False, f"Failed to marshal BoundTypeInstance: {e}"

        # 5. Enum Extraction & Wrapping
        enum_dict = kffi.get_enum_dict("pid_type")
        # The KFFI Wrapper class allows dot-attribute access for constants
        assert getattr(enum_dict, "PIDTYPE_PID", None) is not None, "Failed to parse enum pid_type"

        # 6. Dynamic cdef Compilation & Validation
        self.logger.info("Testing dynamic cdef compilation...")
        kffi.cdef("""
            struct penguin_cdef_test {
                int magic;
                char buf[12];
                unsigned long target;
            };
        """)

        cdef_inst = kffi.new("struct penguin_cdef_test")
        cdef_inst.magic = 0x1337
        cdef_inst.target = 0xdeadbeef

        assert cdef_inst.magic == 0x1337, "cdef struct member 'magic' mismatch"
        assert cdef_inst.target == 0xdeadbeef, "cdef struct member 'target' mismatch"
        assert kffi.ffi.sizeof("struct penguin_cdef_test") > 0, "cdef struct size is invalid"

        self.cdef_size_test()

        self.logger.info("DWARFFI enhancements successfully tested!")
        # ---------------------------------------------------------

        tramp_addr = yield from kffi.callback(self.callback)
        ret = yield from kffi.call(tramp_addr, *self.cb_args)

        assert ret == 42, f"Expected 42 from callback, got {ret}"

        tramp_addr2 = yield from kffi.callback(self.callback)
        assert tramp_addr == tramp_addr2, "Expected same trampoline address for same callback"

        id = kffi.get_callback_id(self.callback)

        fn_name = f"portal_tramp_fn_{id:x}"
        rv = yield from kffi.kallsyms_lookup(fn_name)
        assert rv == tramp_addr, f"Expected {tramp_addr:x} from kallsyms_lookup, got {rv:x}"

        # Get full path of executable that issued this system call
        current = yield from plugins.osi.get_proc()
        task = yield from plugins.kffi.read_type(current.taskd, "task_struct")
        exe_file_ptr = yield from plugins.kffi.call_kernel_function("get_task_exe_file", task)
        exe_file = yield from plugins.kffi.read_type(exe_file_ptr, "file")
        buf = yield from plugins.kffi.kmalloc(64)
        f_path_ptr = plugins.kffi.ffi.addressof(exe_file, "f_path").address

        # ---------------------------------------------------------
        # NEW: DEREF AND CASTING TESTS
        # ---------------------------------------------------------
        # We explicitly cast the f_inode integer to a Ptr object, then yield from deref
        inode_ptr = kffi.ffi.cast("struct inode *", exe_file.f_inode.address)
        inode_deref = yield from kffi.deref(inode_ptr)
        assert inode_deref is not None, "kffi.deref failed to read memory"

        # Testing types with a known result
        inode = yield from plugins.kffi.read_type(exe_file.f_inode, "inode")
        assert inode.i_ino == inode_deref.i_ino, "Deref value mismatch! (Memory consistency error)"

        i_opflags = plugins.kffi.get_field_casted(inode, "i_opflags")
        assert 'short unsigned int' == plugins.kffi.ffi.typeof(i_opflags).name
        #  char *d_path(const struct path *path, char *buf, int buflen)
        path = yield from plugins.kffi.call_kernel_function("d_path", f_path_ptr, buf, 64)
        exe_path = yield from plugins.mem.read_str(path)
        exe_path_from_osi = yield from plugins.osi.get_proc_exe(current.pid)
        assert exe_path == exe_path_from_osi, f"Expected exe path from osi {exe_path_from_osi}, got {exe_path}"
        yield from plugins.kffi.call_kernel_function("fput", exe_file_ptr)
        yield from plugins.kffi.kfree(buf)

        with open(join(self.outdir, "kffi_test.txt"), "a") as f:
            f.write(f"Calling program is {exe_path}\n")

        yield from self.wide_tests()

        self.logger.info("All KFFI & DWARFFI tests passed successfully!")
        # we've commented this out for now since it needs to be updated for 4.10
        # # open our file
        # file_ptr = yield from kffi.call("filp_open", "/igloo/init", 0, 0)

        # # allocate kernel buffer to read file content
        # buf = yield from kffi.kmalloc(64)

        # # read file content
        # val = yield from kffi.call("kernel_read", file_ptr, buf, 64, 0)

        # # read buffer
        # buf_bytes = yield from mem.read_bytes(buf, 64)

        # # check buffer values
        # assert buf_bytes.startswith(b"#!/igloo/utils/sh\n"), \
        #     f"Expected file content to start with '#!/igloo/utils/sh\\n', got {buf_bytes[:30]!r}"

        # # clean up
        # yield from kffi.kfree(buf)
        # yield from kffi.call("filp_close", file_ptr, 0)
