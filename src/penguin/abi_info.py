import functools
import hashlib
from pathlib import Path

# Information about each ABI
#   - `target_triple`: The target triple for the architecture
#   - `libnvram_arch_name`: The architecture name used in libnvram
#   - `default_abi`: The ABI used for the binaries in /igloo/utils
#   - `musl_arch_name`: The architecture name used in musl
#   - `m_flags`: The `-m` flags passed to the compiler to compile for this ABI.
#                (e.g. -mfloat-abi=hard)
ARCH_ABI_INFO = dict(
    armel=dict(
        target_triple="armv5-linux-musleabi",
        libnvram_arch_name="arm",
        default_abi="soft_float",
        abis=dict(
            soft_float=dict(
                musl_arch_name="arm",
                m_flags=dict(),
            ),
            hard_float=dict(
                target_triple="armv7-linux-musleabi",
                musl_arch_name="arm",
                m_flags=dict(float_abi="hard")
            ),
        ),
    ),
    aarch64=dict(
        target_triple="aarch64-linux-musl",
        libnvram_arch_name="aarch64",
        default_abi="default",
        abis=dict(
            default=dict(
                musl_arch_name="aarch64",
                m_flags=dict(),
            ),
            soft_float=dict(
                libnvram_arch_name="arm",
                target_triple="armv5-linux-musleabi",
                musl_arch_name="arm",
                m_flags=dict(),
            ),
            hard_float=dict(
                libnvram_arch_name="arm",
                target_triple="armv7-linux-musleabi",
                musl_arch_name="arm",
                m_flags=dict(float_abi="hard")
            ),
        ),
    ),
    powerpc=dict(
        target_triple="powerpc-linux-musl",
        libnvram_arch_name="ppc",
        default_abi="default",
        abis=dict(
            default=dict(
                musl_arch_name="powerpc",
                m_flags=dict(),
            ),
        ),
    ),
    # TODO: ELFv1 support?
    powerpc64=dict(
        target_triple="powerpc64-linux-musl",
        libnvram_arch_name="ppc64",
        default_abi="ppc64",
        abis=dict(
            ppc=dict(
                target_triple="powerpc-linux-musl",
                libnvram_arch_name="ppc",
                musl_arch_name="powerpc",
                m_flags=dict(),
            ),
            ppc64=dict(
                musl_arch_name="powerpc64",
                m_flags=dict(),
            ),
        ),
    ),
    powerpc64le=dict(
        target_triple="powerpc64le-linux-musl",
        libnvram_arch_name="ppc64le",
        default_abi="ppc64le",
        abis=dict(
            ppcle=dict(
                target_triple="powerpcle-linux-musl",
                musl_arch_name="powerpc",
                m_flags=dict(),
            ),
            ppc64le=dict(
                # musl has no separate little-endian ppc64 header set: its
                # arch/powerpc64 headers serve both endiannesses, and the image
                # ships musl-headers/powerpc64 (not powerpc64le). Pointing this
                # at powerpc64le makes -isystem reference a nonexistent dir, so
                # lib_inject fails to build ("fcntl.h/dirent.h/stdbool.h not
                # found") and the run aborts before boot.
                musl_arch_name="powerpc64",
                m_flags=dict(),
            ),
        ),
    ),
    riscv64=dict(
        target_triple="riscv64-linux-musl",
        libnvram_arch_name="riscv64",
        default_abi="default",
        abis=dict(
            default=dict(
                musl_arch_name="riscv64",
                m_flags=dict(),
            ),
        ),
    ),
    mipsel=dict(
        target_triple="mipsel-linux-musl",
        libnvram_arch_name="mips",
        default_abi="o32",
        abis=dict(
            o32=dict(
                musl_arch_name="mips",
                m_flags=dict(abi="32"),
            )
        ),
    ),
    mipseb=dict(
        target_triple="mips-linux-musl",
        libnvram_arch_name="mips",
        default_abi="o32",
        abis=dict(
            o32=dict(
                musl_arch_name="mips",
                m_flags=dict(abi="32"),
            )
        ),
    ),
    mips64el=dict(
        target_triple="mips64el-linux-musl",
        libnvram_arch_name="mips",
        default_abi="n64",
        abis=dict(
            o32=dict(
                musl_arch_name="mips",
                m_flags=dict(abi="32"),
            ),
            n32=dict(
                musl_arch_name="mipsn32",
                m_flags=dict(abi="n32"),
            ),
            n64=dict(
                musl_arch_name="mips64",
                m_flags=dict(abi="64"),
            ),
        ),
    ),
    mips64eb=dict(
        target_triple="mips64-linux-musl",
        libnvram_arch_name="mips",
        default_abi="n64",
        abis=dict(
            o32=dict(
                musl_arch_name="mips",
                m_flags=dict(abi="32"),
            ),
            n32=dict(
                musl_arch_name="mipsn32",
                m_flags=dict(abi="n32"),
            ),
            n64=dict(
                musl_arch_name="mips64",
                m_flags=dict(abi="64"),
            ),
        ),
    ),
    x86_64=dict(
        target_triple="x86_64-unknown-linux-musl",
        libnvram_arch_name="x86_64",
        default_abi="default",
        abis=dict(
            default=dict(
                musl_arch_name="x86_64",
                m_flags=dict()
            ),
            i386=dict(
                target_triple="i386-unknown-linux-musl",
                libnvram_arch_name="i386",
                musl_arch_name="i386",
                m_flags=dict(),
                extra_flags=["-fPIC"]
            )
        )
    ),
    loongarch64=dict(
        target_triple="loongarch64-unknown-linux-musl",
        libnvram_arch_name="loongarch64",
        default_abi="default",
        abis=dict(
            default=dict(
                musl_arch_name="loongarch64",
                m_flags=dict(),
            ),
        ),
    )
)


def arch_abi_info(arch: str) -> dict:
    """
    Look up ABI info for a config arch name or any accepted alias.

    Normalizes via the arch registry so callers may pass e.g. ``intel64`` or
    ``x86_64`` (both resolve to the canonical ``x86_64`` entry).
    """
    from penguin.arch_registry import spec
    return ARCH_ABI_INFO[spec(arch).abi_key]


@functools.lru_cache(maxsize=None)
def headers_digest(headers_dir: str) -> str:
    """
    Digest of every file under ``headers_dir``, for the cache keys of code
    compiled against it: an image with different headers must not reuse a
    project's cached build.
    """
    digest = hashlib.sha256()
    for path in sorted(p for p in Path(headers_dir).rglob("*") if p.is_file()):
        digest.update(f"{path.relative_to(headers_dir)}\0".encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()
