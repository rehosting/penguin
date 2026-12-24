# The kernel that came with the firmware

A project can hold the kernel and the device trees of the firmware next to its root
filesystem. They are there for analyses to read: what the board is, which drivers were
built in, where the flash partitions are. Penguin never boots this kernel. It boots its
own, which `core.kernel` names. No analysis reads the vendor kernel by default, and a
project without one works as before.

## Adding it

`penguin init your_fw.bin` looks for the kernel while it extracts the root filesystem, if
the fw2tar in Penguin's image has `--kernel`. With a separate extraction:

```sh
fw2tar --kernel your_fw.bin
penguin init your_fw.rootfs.tar.gz
```

`fw2tar --kernel` writes `your_fw.kernel.tar.gz` next to the root filesystem, and
`penguin init` picks it up. It does so only if both files say that they are from the same
firmware (`input_hash`), because names get reused; otherwise it warns and goes on without.

To name one yourself:

```sh
penguin init your_fw.rootfs.tar.gz --vendor-kernel other.kernel.tar.gz
penguin init your_fw.rootfs.tar.gz --vendor-kernel uImage
```

A file that is not such an archive, such as a kernel image or a whole firmware file, is
searched with fw2tar, which needs a version that has `--kernel`. A named file that cannot
be used is an error. `--no-vendor-kernel` leaves out the one next to the root filesystem.

## Where it is

`base/kernel/` has the content of the archive, unpacked:

| File | Content |
|---|---|
| `kernel.json` | What was found, with the evidence |
| `source.json` | Name and SHA-256 of the file it came from |
| `kernel-N/kernel.bin` | An unpacked kernel, a raw image or an ELF file |
| `kernel-N/original.bin` | The same with the headers it had |
| `kernel-N/config` | Its build configuration, if it carries one |
| `dtb/N.dtb` | A device tree |
| `env/N.bin` | Boot loader settings |

fw2tar's `docs/kernel.md` describes every field of `kernel.json`. Read it with:

```python
from penguin.vendor_kernel import load_vendor_kernel

index = load_vendor_kernel(proj_dir)   # None if the project has none
```

`chosen` is the `id` of the kernel that goes with the root filesystem, or `None` if that is
not clear; then `kernels` lists the candidates. A field that is `None` or missing is not
known. All of it comes from the firmware, so treat it as untrusted input.

## Versions

`kernel.json` has a format version, now 1. Penguin reads its own version and older ones,
and ignores fields it does not know. It refuses a newer version: with a warning if it found
the archive by itself, with an error if you named it. An fw2tar without `--kernel` makes no
such archive, and `penguin init` then works as it always has.
