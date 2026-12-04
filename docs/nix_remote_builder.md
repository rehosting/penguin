# Building on an aarch64 host with a remote x86_64 builder

On an aarch64 Linux host, such as the Cortex-A57 machine used for KVM record/replay ([kvm_record_replay.md](kvm_record_replay.md)), `nix build .#dockerImage` can't build the whole image by itself. Part of the image only builds on x86_64. This document sets up an x86_64 machine as a Nix **remote builder**: the local Nix daemon sends it the x86_64 parts over SSH and copies the results back, and the rest builds locally.

## Why a remote builder

Some of the image is made of `x86_64-linux` derivations, whatever the host:

- **The guest kernels** (linux_builder) use x86-hosted cross-toolchains.
- **The guest native helpers** (`mkMuslCrossPkgs` in `flake.nix`): their musl cross toolchains are only cached for x86_64, so the flake builds them on x86_64 rather than compile a dozen cross-gccs from source.

When the Cachix cache (`rehosting-tools.cachix.org`) has these outputs, they are downloaded and no builder is needed. Anything not in the cache has to be built: a modified kernel (a linux_builder override), a new helper, or an input the cache is missing.

Building them on the aarch64 host itself, by emulating x86_64 with qemu-user, doesn't work. Ubuntu 24.04's `qemu-user-static` 8.2.2 crashes during kernel builds ("QEMU internal SIGSEGV"). One crashed `grep` makes the kernel's tools Makefile take gcc for clang, and the build then fails on `--target=`/`--gcc-toolchain`. So Nix must not offer x86_64 builds locally (no `extra-platforms = x86_64-linux`), and has to send them to a real x86_64 machine.

The aarch64 parts, such as QEMU and penguin's Python environment, still build locally.

## What you need

- **An x86_64 Linux machine with Nix** (multi-user install, with the `nix-daemon` service), reachable over SSH from the aarch64 host. More cores make kernel builds faster; each kernel build is large, so allow tens of GB of disk.
- **An account on it** for the builds. Below it is `<user>@<builder>`.

For reference, this was set up with a builder running Ubuntu 24.04 and Nix 2.35, with 96 cores and 251 GB of RAM. Its `nix.conf` has nothing beyond step 1 and the installer's defaults.
- **sudo on the aarch64 host.** The builds are started by the local Nix daemon, which runs as root, so the SSH key and known-hosts entry are root's.

## Setup

### 1. On the builder: trust the build user

The local daemon hands the builder derivations that it has not signed. The builder only accepts those from a trusted user. In the builder's `/etc/nix/nix.conf`:

    trusted-users = root <user>

then restart its daemon:

    sudo systemctl restart nix-daemon

### 2. On the aarch64 host: an SSH key for root

    sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/nix-builder -C nix-builder
    sudo cat /root/.ssh/nix-builder.pub

Add the public key to `~<user>/.ssh/authorized_keys` on the builder, as a plain line with no options in front of it. Then connect once as root, to accept the builder's host key into root's `known_hosts` and check that the key works:

    sudo ssh -i /root/.ssh/nix-builder <user>@<builder> /nix/var/nix/profiles/default/bin/nix --version

The full path matters. A non-interactive SSH session doesn't read the shell profile that puts Nix on `PATH`, so `nix` and `nix-daemon` aren't found by name.

Root needs no SSH config file: the key is named in the `builders` line below, and the host key is checked against root's `known_hosts`.

### 3. On the aarch64 host: point Nix at the builder

In `/etc/nix/nix.conf`:

    builders = ssh-ng://<user>@<builder>?remote-program=/nix/var/nix/profiles/default/bin/nix-daemon x86_64-linux /root/.ssh/nix-builder 8 1 big-parallel,benchmark -
    builders-use-substitutes = true
    trusted-users = root <your local user>
    #extra-platforms = x86_64-linux

The `builders` fields, in order:

| Field | Value | Meaning |
|---|---|---|
| URI | `ssh-ng://<user>@<builder>?remote-program=...` | `remote-program` names the builder's `nix-daemon` by full path, for the reason in step 2. |
| Systems | `x86_64-linux` | Only x86_64 builds go to it. |
| SSH key | `/root/.ssh/nix-builder` | Root's key from step 2. |
| Max jobs | `8` | Builds it runs at once. Set it to suit the builder. |
| Speed factor | `1` | Only matters with several builders. |
| Supported features | `big-parallel,benchmark` | Some nixpkgs derivations, such as compilers (the cross-gccs), require `big-parallel`. Without it, Nix won't send them to this builder. |
| Mandatory features | `-` | None. |

The host's public key isn't given (it would be an eighth field), so Nix checks it against root's `known_hosts`.

- `builders-use-substitutes = true` lets the builder fetch inputs from the binary caches itself, instead of the host uploading them over SSH.
- `trusted-users` lets your own user pass `--accept-flake-config` and the flake's Cachix settings to the daemon.
- `extra-platforms = x86_64-linux` must stay off. With it, Nix would build x86_64 derivations locally under qemu-user and crash, as described above.

Then restart the local daemon:

    sudo systemctl restart nix-daemon

## Check that it works

Build a tiny derivation that can only build on x86_64. The nonce makes it new each time, so it has to be built rather than found in the store:

    nix build --impure --no-link --print-out-paths -L --expr \
      "builtins.derivation { name = \"builder-check\"; system = \"x86_64-linux\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo ok $(date +%s%N) > \$out\" ]; }"

It should print `copying path '/nix/store/...-builder-check' from 'ssh-ng://<user>@<builder>'` and then the output path. To test only the connection, as root:

    sudo /nix/var/nix/profiles/default/bin/nix store info \
      --store 'ssh-ng://<user>@<builder>?remote-program=/nix/var/nix/profiles/default/bin/nix-daemon&ssh-key=/root/.ssh/nix-builder'

`sudo nix` needs the full path because sudo's `secure_path` doesn't include the Nix profile.

## Building the image

Nothing changes in the build command; the daemon decides what goes to the builder. For instance, the record/replay image of [kvm_record_replay.md](kvm_record_replay.md) section 1.8:

    nix build .#dockerImage \
      --override-input linux-builder 'git+file:///path/to/linux_builder?ref=kvm' \
      ... \
      --no-write-lock-file --accept-flake-config -o result-image -L

`-L` prints each build's log, prefixed with the derivation name, so you can see which parts are building.

- **The x86_64 parts.** A linux_builder change rebuilds every kernel on the builder: about 2 hours.
- **The aarch64 parts**, such as QEMU and penguin, build on the host: about 45 minutes after a QEMU or penguin change on a 4-core host.
- **Memory on the host.** QEMU's compile runs one compiler per core, and on a host with 8 GB of RAM it can run out of memory, especially with a guest running alongside. `--cores 3` (compile jobs per build) or `--max-jobs 1` (builds at once) lowers the peak.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `QEMU internal SIGSEGV`, or a kernel build failing on `--target=`/`--gcc-toolchain` | An x86_64 build ran locally under qemu-user. Remove `extra-platforms = x86_64-linux`, and check that the builder is configured and reachable. |
| `a 'x86_64-linux' with features {...} is required to build ...` | No builder for it: `builders` is missing, the local daemon wasn't restarted, or a feature it names (such as `big-parallel`) is missing from the supported features. |
| `Permission denied (publickey)` | Root's key isn't in the builder user's `authorized_keys`. Your own key doesn't count: the daemon connects as root with `/root/.ssh/nix-builder`. |
| `Host key verification failed` | The builder's host key isn't in root's `known_hosts`. Run the `sudo ssh` of step 2 once. |
| `nix-daemon: command not found` | `remote-program` is missing from the URI. |
| `cannot add path ... because it lacks a signature by a trusted key`, or `you are not privileged to build input-addressed derivations` | The builder doesn't trust its user. Add it to `trusted-users` on the builder (step 1). |
| A `nix` command isn't found in a script or a non-login shell | Nix's profile isn't on `PATH` there. Prepend `/nix/var/nix/profiles/default/bin`. |
