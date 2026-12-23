# Host-side vhost-user vsock device backend (rust-vmm/vhost-device), the single
# `vhost-device-vsock` binary penguin launches next to qemu. Mirrors the Docker
# rust_builder: build just that bin, statically linked.
{
  lib,
  rustPlatform,
  src,
}:

rustPlatform.buildRustPackage {
  pname = "vhost-device-vsock";
  version = "0.2.0";
  inherit src;

  cargoLock = {
    lockFile = "${src}/Cargo.lock";
  };

  patches = [
    # Upstream e0863e0 (rust-vmm/vhost-device#838), first released in 0.3.0:
    # guest data was corrupted when it wrapped around a connection's buffer.
    ./patches/vhost-device-vsock-txbuf-wrap.patch
    # From rust-vmm/vhost-device#1007 (not merged): the helper panicked when the
    # host side closed before the guest answered the connect.
    ./patches/vhost-device-vsock-early-close.patch
  ];

  # Workspace repo -- build only the vsock backend binary.
  buildAndTestSubdir = "vhost-device-vsock";

  # The Dockerfile builds this with crt-static for a portable binary on the
  # rust:1.86 (glibc) image, but fully-static glibc linking fails under nixpkgs
  # (collect2/ld). In the Nix image the binary's dynamic deps are in the closure,
  # so a normal dynamic build is correct here.

  # Only this crate's own tests run (buildAndTestSubdir).
  doCheck = true;

  meta = {
    description = "vhost-user vsock device backend";
    homepage = "https://github.com/rust-vmm/vhost-device";
    license = lib.licenses.asl20;
    mainProgram = "vhost-device-vsock";
  };
}
