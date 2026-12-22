# The emulator, staged under /usr/local where penguin looks for it.
#
# THIS IS THE qemu SEAM. `engine` is panda-ng's `engine-embed` package: the
# parts of its engine an embedding host uses, without the qemu-system-<arch>
# programs, headers or unused UEFI images. Penguin uses three parts of it,
# linked here rather than copied (the links' targets keep its store path, and
# so its runtime closure, in the image anyway):
#   lib/libqemu-system-<target>.so, lib/libqemu-kvm-x86_64.so
#       the engine as a library, dlopened by pyplugins/compat/qemu_compat.py.
#       Named by QEMU target (arm, mips, ppc64, ...), not penguin's arch name.
#   bin/qemu-img
#   share/qemu   the firmware (-L /usr/local/share/qemu)
{ pkgs, engine }:

pkgs.runCommand "penguin-qemu" { } ''
  mkdir -p "$out/usr/local/lib" "$out/usr/local/bin" "$out/usr/local/share"
  for f in ${engine}/lib/libqemu-system-*.so ${engine}/lib/libqemu-kvm-*.so; do
    ln -s "$f" "$out/usr/local/lib/''${f##*/}"
  done
  ln -s ${engine}/bin/qemu-img "$out/usr/local/bin/qemu-img"
  ln -s ${engine}/share/qemu "$out/usr/local/share/qemu"
''
