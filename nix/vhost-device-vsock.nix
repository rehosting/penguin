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
  version = "0.4.0";
  inherit src;

  cargoLock = {
    lockFile = "${src}/Cargo.lock";
  };

  patches = [
    # Both cover host clients that leave early, and are parts of
    # rust-vmm/vhost-device#1007 (not merged). Drop them with a release that
    # has it.
    ./patches/vhost-device-vsock-early-close.patch
    ./patches/vhost-device-vsock-handshake-cleanup.patch
  ];

  # Workspace repo -- build only the vsock backend binary.
  buildAndTestSubdir = "vhost-device-vsock";

  # The Dockerfile builds this with crt-static for a portable binary on the
  # rust:1.86 (glibc) image, but fully-static glibc linking fails under nixpkgs
  # (collect2/ld). In the Nix image the binary's dynamic deps are in the closure,
  # so a normal dynamic build is correct here.

  # Only this crate's own tests run (buildAndTestSubdir).
  doCheck = true;
  # These two connect to VMADDR_CID_LOCAL, which needs the vsock_loopback module
  # in the build host's kernel. CI runners do not load it. They cover forwarding
  # to a host vsock (--forward-cid), which penguin does not use.
  checkFlags = [
    "--skip=thread_backend::tests::test_vsock_thread_backend_vsock"
    "--skip=vhu_vsock_thread::tests::test_vsock_thread_vsock_backend"
  ];

  meta = {
    description = "vhost-user vsock device backend";
    homepage = "https://github.com/rust-vmm/vhost-device";
    license = lib.licenses.asl20;
    mainProgram = "vhost-device-vsock";
  };
}
