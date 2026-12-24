{
  description = "Penguin: configuration-based firmware rehosting framework";

  nixConfig = {
    extra-substituters = [ "https://rehosting-tools.cachix.org" ];
    extra-trusted-public-keys = [
      "rehosting-tools.cachix.org-1:iNKSaFwG7MfGn6Fk7oTmIcLHqfffQ+cQIE5gWc6MlY0="
    ];
  };

  # The one input pinned by hand rather than left to flake.lock, deliberately:
  # it must be the SAME commit penguin-tools pins, or the two flakes stop sharing
  # a store closure (and Cachix hits). Tracking a channel branch would let them
  # drift apart on any update, so this is pinned until penguin-tools moves too.
  # Everything else records its revision in flake.lock and is bumped with
  # `nix flake update <input>` (see ./nix-dev.sh).
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/b6067cc0127d4db9c26c79e4de0513e58d0c40c9";

  # --- Prebuilt release artifacts, pinned by flake.lock ----------------------
  # Each is a release tarball consumed as an opaque source tree (no flake of its
  # own); flake.lock records the narHash. These replace the Dockerfile
  # `get_release.sh` downloads (asset URLs: .../releases/download/v<ver>/<asset>).

  # The PANDA-QEMU fork. THIS IS THE qemu SEAM: it's now the qemu repo's own
  # flake (built from source), pinned by release tag. We consume the flake's
  # `penguin-qemu` package output (not a fetchurl of the tarball): the Nix-built
  # libqemu-system-*.so / qemu-img carry rpaths into /nix/store, so the package
  # output drags its closure (glibc/pixman/libfdt/glib/slirp) into the image --
  # a plain tarball would leave those dangling. It pins the same nixpkgs as us
  # (follows), so the closure is shared, and ships CFFI env modules built
  # against this flake's CPython (3.13) so they match penguin's interpreter.
  # NOTE: bumping this is behaviour-changing (emulator). flake.lock holds the
  # revision; move it deliberately, never as part of a bulk update.
  inputs.penguin-qemu = {
    url = "github:rehosting/qemu";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  # The IGLOO kernels. THIS IS THE kernel SEAM, and unlike the other prebuilt
  # artifacts above it is a FLAKE, not a release tarball -- linux_builder now
  # builds from a pristine upstream tarball plus an explicit patch series, with
  # its cross toolchains resolved by kernelsmith and recorded in its flake.lock
  # (rehosting/linux_builder#59). We take `packages.<system>.kernels`, the
  # assembled `<version>/...` tree, rather than `kernels-latest` (the same
  # payload as a .tar.gz) so we do not pack ~335 MB of archive only to unpack it.
  #
  # Why a flake here when `penguin-tools` and `igloo-driver` stay tarballs: the
  # reason is NOT penguin-qemu's (no /nix/store rpaths to keep alive -- kernel
  # images are raw and `perf.<target>` is statically linked). It is that the
  # tarball pin cannot express *which compiler built these kernels*. The Docker
  # builder fetched its toolchains with unversioned `wget musl.cc/*-cross.tgz`,
  # so every kernel penguin has ever shipped has no recorded compiler identity.
  # Consuming the flake puts that identity in our flake.lock.
  #
  # Deliberately NO `inputs.nixpkgs.follows`: linux_builder's nixpkgs comes from
  # kernelsmith, which is what pins the cross toolchains. Forcing it onto ours
  # would silently rebuild every kernel against a different compiler than the one
  # its lockfile was tested with, and lose the Cachix hits. These artifacts link
  # against nothing of ours, so a shared closure buys us nothing here -- the
  # opposite of the penguin-qemu case.
  # A REAL release tag, not a prerelease: v4.0.1 is the first linux_builder
  # release cut by its nix path, and the first whose kernels are every one of
  # them boot-tested. An immutable ref either way, so CI tests a fixed tree.
  # Being a push event, its build populated rehosting-tools with all 19 cells,
  # so CI here SUBSTITUTES the kernels instead of cross-building them.
  #
  # The version line jumped 3.6.x -> 4.0.x for this: the kernels are now built
  # from pristine upstream tarballs plus an explicit patch series, cross-
  # compiled by kernelsmith with a recorded compiler identity.
  #
  # Why that matters here specifically: nixdev_0.1.0's 4.10/x86_64 kernel built,
  # linked and packaged, had the right ELF shape, and did not boot -- binutils
  # >= 2.31 emits R_X86_64_PLT32, which Linux only learned in 4.16. That was
  # `run_tests (x86_64, 4.10)` failing in this repo, found three repos and one
  # release downstream of the cause. linux_builder now boot-tests every kernel
  # before it can be released.
  #
  # v4.0.4 adds, over v4.0.1: squashfs xz/lzo/lz4 (+zstd on 6.13) and xattrs,
  # UBI/UBIFS, jffs2 xattrs, erofs and MAC80211_HWSIM on 6.13, and the IGLOO
  # settings query with random.mode (linux_builder#63; the kernel uses `off`
  # until the host answers the query). Its kernels are in rehosting-tools too.
  #
  # v4.0.5 drops CONFIG_CPU_SW_DOMAIN_PAN on 4.10 armel (linux_builder#65), so
  # host-side reads of user memory taken while the guest is in the kernel
  # succeed there. No other cell's config changes.
  inputs.linux-builder = {
    url = "github:rehosting/linux_builder/v4.0.5";
  };
  # The nix-built driver, and it MUST move in lockstep with linux-builder above.
  #
  # v0.0.96 was Docker-built against DIFFERENT kernels: 129 of 221 modversion
  # CRCs disagreed with these kernels' Module.symvers, which the guest reported
  # as "igloo: disagrees about version of symbol module_layout" -- and is why
  # every 6.13 target failed here.
  #
  # v0.0.97 was the first release built by igloo_driver's nix path, compiled
  # against the kernel DERIVATIONS this flake stages rather than an unpacked
  # kernel-devel tarball, so a mismatched pair is not expressible.
  #
  # Checked by content, not by version number: the release's
  # `kernels/BUILT_AGAINST.txt` must record the kernel store paths this flake
  # resolves from the linux-builder pin above. nix/check-built-against.nix
  # enforces that at evaluation time, so a mismatched pair fails `nix build` /
  # `nix flake check` instead of shipping an image whose insmod fails. v0.0.104
  # is the first release built against linux_builder v4.0.4 (46f2f2c); every
  # earlier one records v4.0.1. v0.0.127 is the first built against v4.0.5
  # (3747810). The two pins move together.
  #
  # v0.0.128 (also against v4.0.5) adds guest-built syscall log rows
  # (igloo_driver#132): syscall_event's tgid, time_ns, comm and compat, and
  # syscall_hook.log_row, which syscalls_logger's guest_rows uses.
  #
  # v0.0.131 (also against v4.0.5) reports only binds that succeeded, with the
  # process id (igloo_driver#145), lets the host read the procfs files penguin
  # models on 5.17+ (#147), and makes igloonet look like an Ethernet port (#148).
  inputs.igloo-driver = {
    url = "https://github.com/rehosting/igloo_driver/releases/download/v0.0.131/igloo_driver.tar.gz";
    flake = false;
  };
  # v0.0.25 is the slimmed penguin-tools: it no longer ships the forked guest
  # tools (console/busybox/guesthopper/vpnguin) or libnvram -- penguin stages
  # those from their own flakes (see below). It provides just the debug-tool
  # closures + drop-in musl sysroots.
  inputs.penguin-tools = {
    url = "https://github.com/rehosting/penguin-tools/releases/download/v0.0.25/penguin-tools.tar.gz";
    flake = false;
  };

  # Forked guest utilities that build themselves (their own flakes cross-build
  # every guest arch). penguin consumes each directly and stages its
  # /igloo_static fragment, so a tool change no longer needs a penguin-tools
  # re-release -- just relock here. `follows nixpkgs` keeps the cross toolchains
  # + rust closures shared through Cachix (no duplicate closures).
  #
  # No ref in the URL: flake.lock already records the exact revision, so writing
  # the tag here too was a second, hand-maintained pin of the same thing. Bump
  # with `nix flake update <input>` (or ./nix-dev.sh bump <input>), which is also
  # what lets dependabot-style automation work. `./nix-dev.sh pins` still reports
  # each locked revision against the newest upstream *release*, so you can see
  # when a lock sits behind a tag or on an untagged commit.
  inputs.console = {
    url = "github:rehosting/console";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  # This needed a `git+https…&submodules=1` workaround until busybox v0.0.22:
  # the repo carried
  # a vestigial `include/libhc` submodule gitlink (unused -- the flake gets libhc
  # from its own input), and a codeload tarball packed that gitlink in a way our
  # CI registry proxy repacked differently from a plain fetch, so the narHash was
  # environment-dependent. busybox#14 removed the gitlink, so the tarball is
  # deterministic again and the workaround is retired.
  inputs.busybox = {
    url = "github:rehosting/busybox";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  inputs.guesthopper = {
    url = "github:rehosting/guesthopper";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  # vpnguin v1.0.29 carries the owned-interface datapaths matching penguin's
  # vpn.py (WAN bridge / --own-iface). This pin is what fixes the old skew where
  # penguin-tools deliberately held vpnguin at v1.0.26 (4-field) behind penguin.
  inputs.vpnguin = {
    url = "github:rehosting/vpnguin";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  # libnvram: source only -- penguin compiles nvram.c into lib_inject per
  # project (clang-20), so we just need the .c/.h tree, not a build. Consumed
  # directly here rather than routed through penguin-tools.
  inputs.libnvram = {
    url = "github:rehosting/libnvram";
    flake = false;
  };

  # musl source (headers only -- install-headers, no compiler). Dockerfile builds
  # per-arch headers into /igloo_static/musl-headers/<arch>.
  inputs.musl-src = {
    url = "https://musl.libc.org/releases/musl-1.2.5.tar.gz";
    flake = false;
  };
  # ltrace prototype .conf files (the etc/ tree); fetched from Fedora's pkg store
  # because ltrace.org drops old versions. Path embeds the upstream md5.
  inputs.ltrace-src = {
    url = "https://src.fedoraproject.org/repo/pkgs/ltrace/ltrace-0.7.91.tar.bz2/9db3bdee7cf3e11c87d8cc7673d4d25b/ltrace-0.7.91.tar.bz2";
    flake = false;
  };
  # vhost-device: the host-side vsock device backend penguin runs alongside qemu
  # (Dockerfile rust_builder builds --bin vhost-device-vsock, static).
  inputs.vhost-device = {
    url = "github:rust-vmm/vhost-device/vhost-device-vsock-v0.2.0";
    flake = false;
  };
  # fw2tar (already nixified): penguin co-locates the firmware-extraction stack
  # in its image and sources it from fw2tar's extractionBundle rather than
  # re-deriving fw2tar/unblob/binwalk/extractor backends. We make fw2tar (and,
  # via fw2tar, unblob) follow our nixpkgs so the extraction stack shares the
  # same CPython/glibc as penguin instead of shipping duplicate interpreters.
  # fw2tar's own lock is what selects the extractor set, so relocking this input
  # also moves unblob: the currently locked revision (v2.0.24) is where the
  # cpio/jffs2/arpy, ext-permission and cramfs-on-opposite-endian fixes came in.
  # Extraction behaviour changes here -- validate against the corpus when
  # bumping, don't assume it's inert.
  inputs.fw2tar = {
    url = "github:rehosting/fw2tar";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      penguin-qemu,
      linux-builder,
      igloo-driver,
      penguin-tools,
      console,
      busybox,
      guesthopper,
      vpnguin,
      libnvram,
      musl-src,
      ltrace-src,
      vhost-device,
      fw2tar,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };

      # The (kernel, module) lockstep invariant, checked at evaluation time:
      # igloo-driver unchanged when its BUILT_AGAINST.txt names the kernel store
      # paths linux-builder stages here, an evaluation error otherwise. Everything
      # below consumes the driver through this value (the image's igloo_static
      # and the unit tests' ISF), so a mismatched pair cannot build. See
      # nix/check-built-against.nix. linux_builder only evaluates its cells for
      # x86_64-linux, so that package set is the one compared on every system.
      iglooDriverChecked = import ./nix/check-built-against.nix {
        inherit (nixpkgs) lib;
        inherit igloo-driver;
        linuxBuilderPackages = linux-builder.packages.x86_64-linux;
      };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          lib = pkgs.lib;

          # linux_builder only evaluates its cells for x86_64-linux (the cross
          # builds are all hosted there); take that set regardless of `system`,
          # matching how the other prebuilt inputs are consumed below.
          kernels = linux-builder.packages.x86_64-linux.kernels;

          # Package version (penguin reads penguin/version.txt at runtime for
          # `penguin --version`). The version is tag-derived (setuptools_scm
          # style, e.g. 3.0.47.dev21+g<rev>), but a pure Nix flake cannot see
          # git *tags* -- only self.rev -- so the value is computed where the
          # tags live and injected via PENGUIN_OVERRIDE_VERSION (read here with
          # builtins.getEnv, which needs --impure; "" in pure eval):
          #   * release: the publish workflow passes the bumped semver;
          #   * ./penguin --build and CI: pass `git describe`-derived version.
          # The fallback below is only hit by a bare `nix build` with no
          # injected version -- it mirrors the old Dockerfile's
          # setuptools_scm-produced-nothing case (0.0.0.dev0), tagged with the
          # commit for traceability.
          overrideVersion = builtins.getEnv "PENGUIN_OVERRIDE_VERSION";
          gitRev = self.shortRev or self.dirtyShortRev or "unknown";
          penguinVersion = if overrideVersion != "" then overrideVersion else "0.0.0.dev0+g${gitRev}";

          # Creation timestamp stamped into the image config. dockerTools
          # defaults it to the epoch, which is reproducible but reports every
          # release as 56 years old in `docker images` / registry UIs.
          #
          # self.lastModifiedDate is the HEAD commit's date, so this stays a
          # pure function of the source (same commit -> same image) while
          # meaning something to a user. It is also the commit date for a *dirty*
          # tree, so local rebuilds don't churn the image derivation between
          # commits.
          imageCreated =
            let
              d = self.lastModifiedDate; # "YYYYMMDDHHMMSS", UTC
              at = start: len: builtins.substring start len d;
            in
            "${at 0 4}-${at 4 2}-${at 6 2}T${at 8 2}:${at 10 2}:${at 12 2}Z";

          # Standard OCI annotations. The Dockerfile set no LABELs at all, so
          # `docker inspect rehosting/penguin` reported `Labels: null` and a
          # pulled image carried nothing tying it back to the commit that built
          # it -- `revision` is the one that makes a user-reported image
          # reproducible on our side. These live in the config blob, so they add
          # a few hundred bytes and leave every layer digest untouched.
          imageLabels = {
            "org.opencontainers.image.title" = "penguin";
            "org.opencontainers.image.description" =
              "Configuration-based firmware rehosting framework";
            "org.opencontainers.image.source" = "https://github.com/rehosting/penguin";
            "org.opencontainers.image.url" = "https://github.com/rehosting/penguin";
            "org.opencontainers.image.documentation" = "https://docs.rehosti.ng/";
            "org.opencontainers.image.licenses" = "GPL-2.0-or-later";
            "org.opencontainers.image.vendor" = "MIT Lincoln Laboratory";
            "org.opencontainers.image.created" = imageCreated;
            "org.opencontainers.image.version" = penguinVersion;
            # Full rev, not the short one used for the version string: this is
            # what someone pastes back to us from `docker inspect`.
            "org.opencontainers.image.revision" = self.rev or self.dirtyRev or "unknown";
          };

          # ---- Penguin core Python environment ----------------------------
          # The post-prune dependency set (angr/symex and the 13 unused
          # packages are gone). Firmware-extraction Python backends (binwalk
          # fork, unblob, jefferson, ubi_reader, yaffshiv, vmlinux-to-elf,
          # python-magic) are intentionally NOT here -- they belong to the
          # extraction stack, which is sourced from fw2tar's closure (deferred).
          #
          # python3 (nixpkgs default) rather than the Dockerfile's 3.10; bump
          # down only if a dep refuses to build.
          py = pkgs.python3;

          # The two core deps not packaged in nixpkgs. (junit-xml IS in nixpkgs,
          # at the same 1.9 we need, so it comes from py.pkgs below rather than
          # a local derivation.)
          pydantic-partial = py.pkgs.callPackage ./nix/pydantic-partial.nix { };
          dwarffi = py.pkgs.callPackage ./nix/dwarffi.nix { };

          # Penguin's own packages (Dockerfile: pip install -e /pengutils, /pkg).
          pengutils = py.pkgs.callPackage ./nix/pengutils.nix {
            src = lib.fileset.toSource {
              root = ./pengutils;
              fileset = ./pengutils;
            };
          };

          # Penguin's full runtime dependency set, the single source of truth
          # shared by both the penguin package (so its subprocess'd console
          # scripts' wrappers carry these) and pythonEnv (the interpreter the
          # image runs). Over-declaring here is harmless; under-declaring breaks
          # gen_config/gen_image when penguin shells out to them.
          penguinRuntimeDeps = (
            with py.pkgs;
            [
              coloredlogs
              ipython
              levenshtein
              jinja2
              lxml
              lz4
              pydantic
              pyelftools
              pyyaml
              jsonschema
              click
              art
              setuptools
              sqlalchemy
              jc
              ujson
              cxxfilt
              pdoc
              ratarmountcore
              yamlcore
              rich
              cffi
              # pyplugins/testing/vpn_test.py imports requests directly. The old
              # Docker image only had it transitively (via poetry, now pruned),
              # so declare it explicitly.
              requests
              # keystone is imported unconditionally by the essential core plugin
              # pyplugins/core/live_image.py; capstone backs apis/unwind.py
              # (guarded). Both are core to the rehosting assembler/disassembler.
              keystone-engine
              capstone
              # asyncssh backs the host-side SSH front door
              # (/igloo_static/guesthopper/ssh_gateway.py), launched by
              # penguin_run for the vsock console. Pulls in cryptography.
              asyncssh
            ]
          )
          # ratarmountcore[full]: penguin reads the firmware rootfs tarball at
          # runtime via ratarmountcore (portal iterator / hypercall handler).
          # The bare package ships no compression backends, so opening the gzip
          # fs.tar.gz fails ("unrecognized format" -> StaticFS never loads ->
          # the run produces no .ran). The Docker image installed
          # ratarmountcore[full]; mirror that with its optional-dependency set.
          ++ py.pkgs.ratarmountcore.optional-dependencies.full
          ++ [
            pydantic-partial
            py.pkgs.junit-xml
            dwarffi
            pengutils
          ];

          penguin = py.pkgs.callPackage ./nix/penguin.nix {
            src = lib.fileset.toSource {
              root = ./src;
              fileset = ./src;
            };
            dependencies = penguinRuntimeDeps;
            version = penguinVersion;
          };

          # ---- The qemu seam + /igloo_static --------------------------------
          # The qemu flake's `penguin-qemu` output is the unpacked tree
          # (bin/include/lib/share) -- same layout the prebuilt tarball had, so
          # mk-penguin-qemu.nix stages it identically; its store-path rpaths pull
          # the qemu runtime closure into the image.
          penguinQemu = import ./nix/mk-penguin-qemu.nix {
            inherit pkgs;
            src = penguin-qemu.packages.${system}.penguin-qemu;
          };

          muslHeaders = import ./nix/mk-musl-headers.nix {
            inherit pkgs;
            src = musl-src;
          };

          vhostDeviceVsock = pkgs.callPackage ./nix/vhost-device-vsock.nix {
            src = vhost-device;
          };

          # ---- Guest native helpers (send_hypercall etc.), cross-built -------
          nativeArchs = import ./nix/native-archs.nix;
          nativeSrc = lib.fileset.toSource {
            root = ./guest-utils/native;
            fileset = ./guest-utils/native;
          };
          mkMuslCrossPkgs =
            archSpec:
            import nixpkgs {
              inherit system;
              config.allowUnsupportedSystem = true;
              crossSystem = archSpec.muslCrossSystem;
            };
          mkNativeHelpers =
            archName: archSpec:
            import ./nix/mk-native-helpers.nix {
              crossPkgs = mkMuslCrossPkgs archSpec;
              src = nativeSrc;
              inherit archName;
              extraCFlags = archSpec.extraCFlags or [ ];
            };
          nativeHelpers = lib.mapAttrs mkNativeHelpers nativeArchs;
          # Assemble into out/<arch>/<bin>, the layout the Docker cross_builder
          # COPYs into /igloo_static/.
          nativeHelpersTree = pkgs.runCommand "penguin-native-helpers-tree" { } (
            lib.concatStringsSep "\n" (
              lib.mapAttrsToList (archName: drv: ''
                mkdir -p "$out/${archName}"
                cp -a ${drv}/. "$out/${archName}/"
              '') nativeHelpers
            )
          );

          # Forked guest tools that build themselves. Their dists are the
          # /igloo_static fragment each tool owns; mk-igloo-static.nix `cp -a`s
          # them in AFTER penguin-tools. penguin-tools no longer ships these
          # tools (dropped as of v0.0.25), so the ordering is a defensive
          # belt-and-suspenders rather than a live override. Always sourced from
          # the x86_64-linux cross-build (guest binaries are host-independent;
          # the real build host + CI is x86_64-linux, matching penguin-tools'
          # own x86_64-only flake).
          toolDists = [
            console.packages.x86_64-linux.dist
            busybox.packages.x86_64-linux.dist
            guesthopper.packages.x86_64-linux.dist
            vpnguin.packages.x86_64-linux.dist
          ];

          iglooStatic = import ./nix/mk-igloo-static.nix {
            igloo-driver = iglooDriverChecked;
            inherit
              pkgs
              kernels
              penguin-tools
              toolDists
              libnvram
              muslHeaders
              nativeHelpersTree
              ;
            guestUtils = lib.fileset.toSource {
              root = ./guest-utils;
              fileset = ./guest-utils;
            };
            ltraceSrc = ltrace-src;
            ltraceNvramConf = ./src/resources/ltrace_nvram.conf;
          };

          # The interpreter the image runs: the shared runtime deps plus penguin
          # itself. cffi (in penguinRuntimeDeps) also backs the qemu fork's CFFI
          # API-mode env modules (_penguin_qemu_env_*.so import _cffi_backend).
          pythonEnv = py.withPackages (_ps: penguinRuntimeDeps ++ [ penguin ]);

          # The same interpreter plus the test runner, for checks.unit-tests.
          # src/pyproject.toml's [test] extra is penguinRuntimeDeps + pytest, so
          # reuse the runtime list instead of restating it.
          testPythonEnv = py.withPackages (
            ps:
            penguinRuntimeDeps
            ++ [ penguin ]
            ++ (with ps; [
              pytest
              pytest-asyncio
            ])
          );

          # sphinx-last-updated-by-git 0.3.8 -- the version in our pinned
          # nixpkgs -- does not build against the Sphinx 9.1.0 that the *same*
          # pin ships: its own test `test_exclude_patterns_deps_dates` fails,
          # because Sphinx 9 hands the extension absolute dependency paths
          # while 0.3.8 matches `git_exclude_patterns` against relative ones.
          # A failing check phase is an unbuildable derivation, so the whole
          # docs image goes with it.
          #
          # That is a real bug, not a stale test. Upstream fixed it in
          # mgeier/sphinx-last-updated-by-git@a7d0d311 ("Consider absolute
          # paths when excluding dependencies"), and nixpkgs adopted the fix
          # the same way -- by moving `src` forward, not by silencing the test
          # (nixpkgs@43cbe385, 2026-03-29). Our nixpkgs pin is b6067cc0
          # (2026-03-11), 18 days short of that bump, and it cannot move
          # independently (it has to match penguin-tools). So we make nixpkgs'
          # own move here, on this one package.
          #
          # Nothing else changes: same expression, same postPatch, same
          # disabledTests -- only src/version advance to the rev nixpkgs ships
          # today.
          #
          # REMOVAL CONDITION, so this does not outlive its reason: delete this
          # override the moment the shared nixpkgs pin moves past 2026-03-29
          # (nixpkgs@43cbe385). At that point nixpkgs carries the bump itself --
          # `nix eval nixpkgs#python3Packages.sphinx-last-updated-by-git.version`
          # will read 0.3.8-unstable-2026-03-22 or later -- and this block is
          # dead weight that pins a rev nixpkgs has already moved past. Check it
          # whenever the pin moves; there is no automation that will.
          sphinxLastUpdatedByGit = py.pkgs.sphinx-last-updated-by-git.overridePythonAttrs (_: {
            version = "0.3.8-unstable-2026-03-22";
            src = pkgs.fetchFromGitHub {
              owner = "mgeier";
              repo = "sphinx-last-updated-by-git";
              rev = "8d4eef2561996319e6f785b4faa914a1e6545476";
              hash = "sha256-30pZiqWs6Da+O8j08EIHrUoiJfJUPT6FdDiPBjmvRL8=";
              fetchSubmodules = true;
              leaveDotGit = true;
            };
          });

          # The docs toolchain (pyplugins/docgen/doc_generator.py imports sphinx
          # in-process and shells out to sphinx-apidoc + pdflatex). The docs
          # image is the runtime image plus these sphinx packages in the *same*
          # interpreter and a LaTeX toolchain on PATH -- mirroring the sphinx/
          # texlive set the old Dockerfile docs stage pip/apt-installed.
          docsPythonEnv = py.withPackages (
            ps:
            penguinRuntimeDeps
            ++ [
              penguin
              sphinxLastUpdatedByGit
            ]
            ++ (with ps; [
              sphinx
              sphinx-rtd-theme
              myst-parser
              sphinx-copybutton
              furo
              linkify-it-py
              sphinx-prompt
              sphinxemoji
              sphinx-notfound-page
              sphinx-autobuild
            ])
          );

          # Shared across the runtime and docs images; only pythonEnv/tag/
          # extraContents differ between them.
          mkImage =
            args:
            import ./nix/mk-image.nix (
              {
                inherit pkgs iglooStatic penguinQemu vhostDeviceVsock;
                created = imageCreated;
                labels = imageLabels;
                extractionBundle = fw2tar.packages.${system}.extractionBundle;
                pypluginsSrc = lib.fileset.toSource {
                  root = ./pyplugins;
                  fileset = ./pyplugins;
                };
                docsSrc = lib.fileset.toSource {
                  root = ./docs;
                  fileset = ./docs;
                };
                wrapperSrc = ./penguin;
                resourcesSrc = ./src/resources;
                fw2tarSrc = fw2tar.outPath;
              }
              // args
            );

          dockerImage = mkImage { inherit pythonEnv; };

          # Streaming variant of the runtime image (same layers, not realised as
          # a .tar.gz in the store). The output is a script that emits the image
          # tarball to stdout -- e.g. `nix run .#dockerImageStream | docker load`
          # or pipe straight to a registry push in CI.
          dockerImageStream = mkImage {
            inherit pythonEnv;
            stream = true;
          };

          # Streaming image tagged by the *nix build* rather than `latest`:
          # `tag = null` makes dockerTools derive the tag from the image's
          # layer-closure hash, so each distinct build loads as a unique,
          # reproducible `rehosting/penguin:<hash>` (same inputs -> same tag,
          # any change -> new tag). This backs `nix run .#load` (and the default
          # `nix run`), which streams it straight into the local docker/podman
          # daemon -- no `:latest` collision, no multi-GB tarball in the store.
          dockerImageStreamHashed = mkImage {
            inherit pythonEnv;
            stream = true;
            tag = null;
          };

          # The portable image (rehosting/penguin:portable): identical contents,
          # but with the Nix closure relocated out of /nix so it survives on a
          # host that bind-mounts its own /nix over the container's -- which the
          # pwn.college dojo platform does unconditionally. See the "Portable
          # variant" comment in nix/mk-image.nix for the mechanism and the
          # trade-off (one large layer instead of 115).
          portableImage = mkImage {
            inherit pythonEnv;
            portable = true;
            tag = "portable";
          };

          # The release docs image (rehosting/penguin:docs): the runtime image
          # plus the in-image sphinx toolchain and a LaTeX engine for the PDF
          # build. texlive scheme-medium provides pdflatex + latexmk + makeindex.
          #
          # It does NOT provide everything Sphinx's LaTeX writer \usepackage's:
          # the nine below are all missing from scheme-medium, and pdflatex dies
          # on the first one it hits ("File `fncychap.sty' not found"), so the
          # PDF never gets written and the docs job fails on a missing artifact.
          # The old Dockerfile docs stage got these from Debian's
          # texlive-latex-extra; the comment here used to claim scheme-medium
          # covered them, which is what let the gap through.
          #
          # Listed individually rather than pulling collection-latexextra (the
          # literal nix equivalent of the Debian package) because the cost
          # differs by two orders of magnitude: measured on this closure, the
          # nine add 1 MB, collection-latexextra adds 227 MB.
          #
          # This list is a FLOOR, not a specification. It was derived
          # empirically -- run pdflatex on the penguin.tex that Sphinx generates
          # today, add whatever `File 'X.sty' not found' names, repeat until a
          # PDF appears -- so it covers exactly what the current docs tree and
          # the current Sphinx ask for. A new Sphinx, a new extension, or a page
          # that uses a construct none of ours does today can all want one more
          # package. If you hit a missing .sty, that is not a regression in this
          # list: add the package here (the texlive attr is almost always the
          # .sty basename) and say what asked for it. Falling back to
          # collection-latexextra is the escape hatch if the list ever gets long
          # enough that 227 MB is the cheaper trade.
          docsImageArgs = {
            pythonEnv = docsPythonEnv;
            tag = "docs";
            extraContents = [
              (pkgs.texliveMedium.withPackages (
                ps: with ps; [
                  fncychap
                  wrapfig
                  capt-of
                  framed
                  needspace
                  upquote
                  tabulary
                  varwidth
                  titlesec
                ]
              ))
            ];
          };
          docsImage = mkImage docsImageArgs;

          # Streaming variant of docsImage, for CI, which only ever `docker
          # load`s it: `"$(nix build --no-link --print-out-paths
          # .#docsImageStream)" | docker load`. Streaming keeps the ~2 GB
          # per-commit .tar.gz out of the Nix store, which matters on runners
          # that share a persistent store. Tagged by build hash like
          # dockerImageStreamHashed (`rehosting/penguin:<hash>`, printed by
          # `docker load`), not `:docs`: CI jobs share a docker daemon, so a
          # fixed tag let concurrent jobs overwrite each other's image and made
          # removing it afterwards unsafe.
          docsImageStream = mkImage (docsImageArgs // { stream = true; tag = null; });
        in
        {
          inherit pythonEnv testPythonEnv penguinQemu iglooStatic muslHeaders nativeHelpersTree penguin pengutils vhostDeviceVsock dockerImage dockerImageStream dockerImageStreamHashed docsImage docsImageStream portableImage;
          nativeHelper-x86_64 = nativeHelpers.x86_64;
          default = pythonEnv;
        }
      );

      # Host-side dev shell for the `--pydev`-style loop: the assembled penguin
      # Python interpreter (all runtime deps + the penguin/pengutils/pyplugins
      # packages) with the *live worktree* sources layered on top via PYTHONPATH
      # so edits take effect without a rebuild. This is for host tooling --
      # imports, linting, gen_docs, config schema -- NOT emulation (PANDA-QEMU,
      # igloo_static and the guest tools only run inside the image).
      #
      # The shellHook re-prepends the interpreter to PATH *after* rc files run,
      # so it wins against a pyenv `init` that re-prepends ~/.pyenv/shims on
      # shell startup (otherwise the shim shadows this python3).
      # `nix flake check` -> run the host-side test suite reproducibly, in the
      # sandbox, on the same interpreter the image ships (3.13).
      #
      # The enum-boundary tests need a real igloo.ko ISF. It comes from the
      # igloo-driver *flake input* -- the exact release the image stages -- so
      # the suite neither downloads it at test time nor searches the store for
      # it. That is what lets this run as a pure derivation at all.
      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          inherit (self.packages.${system}) testPythonEnv;
          # Layout inside the extracted igloo_driver.tar.gz: <kver>/igloo.ko.<arch>.json.xz
          # (the tarball's single top-level dir is stripped by the nix fetcher).
          # Keep the kver/arch in sync with _ISF_KVER/_ISF_ARCH in
          # src/penguin/testing/harness.py.
          iglooKoIsf = "${iglooDriverChecked}/6.13/igloo.ko.armel.json.xz";
          # conftest.py puts the repo root on sys.path so tests can
          # `import pyplugins.<...>`; pyplugins/ is deliberately not packaged.
          testTree = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./tests/unit
              ./pengutils
              ./pyplugins
              # test_console_scan.py tests test_target's console scanner and
              # its shipped allowlist.
              ./tests/integration/test_target/console_scan.py
              ./tests/integration/test_target/console_scan_allow.yaml
              # test_portable_relocate.py runs this script as a subprocess, the
              # way mk-image.nix runs it. Without it the tests see python's
              # "can't open file" exit 2, not a relocation result.
              ./nix/relocate-store.py
              # test_test_target_patches.py checks the integration fixtures
              # (patch files exist, validate, and name real verifier checks).
              ./tests/integration/test_target
              # ...and that the guest probe they run is built, and that CI
              # runs every fixture base_config.yaml does not.
              ./guest-utils/native/Makefile
              ./guest-utils/native/getrandom_probe.c
              ./.github/workflows/build.yaml
              ./.github/workflows/nightly-stress.yaml
              ./nix/mk-native-helpers.nix
              # test_run_teardown.py drives the wrapper's `down` against a
              # fake container engine.
              ./penguin
            ];
          };
          # Self-test for nix/check-built-against.nix, on synthetic manifests
          # (no build, no download): a matching manifest must pass the driver
          # through, and each kind of mismatch must fail evaluation. Evaluating
          # this check fails if the lockstep check ever stops catching them.
          builtAgainstCases =
            let
              lbPkgs = {
                "kernel-4.10-armel".outPath = "/nix/store/aaaa-igloo-kernel-4.10-armel";
                "kernel-6.13-arm64".outPath = "/nix/store/bbbb-igloo-kernel-6.13-arm64";
                "kernels".outPath = "/nix/store/cccc-igloo-kernels"; # not a cell
              };
              header = "Built by igloo_driver's nix path against linux_builder.\n\nlinux_builder: 0123456789abcdef0123456789abcdef01234567\n\n";
              run =
                manifest:
                builtins.tryEval (
                  import ./nix/check-built-against.nix {
                    inherit (pkgs) lib;
                    igloo-driver = "/nix/store/dddd-driver";
                    linuxBuilderPackages = lbPkgs;
                    inherit manifest;
                  }
                );
              cases = {
                match = run (header + "  4.10/armel\t/nix/store/aaaa-igloo-kernel-4.10-armel\n  6.13/arm64\t/nix/store/bbbb-igloo-kernel-6.13-arm64\n");
                wrongKernel = run (header + "  4.10/armel\t/nix/store/zzzz-igloo-kernel-4.10-armel\n  6.13/arm64\t/nix/store/bbbb-igloo-kernel-6.13-arm64\n");
                missingModule = run (header + "  4.10/armel\t/nix/store/aaaa-igloo-kernel-4.10-armel\n");
                extraModule = run (header + "  4.10/armel\t/nix/store/aaaa-igloo-kernel-4.10-armel\n  6.13/arm64\t/nix/store/bbbb-igloo-kernel-6.13-arm64\n  6.13/riscv64\t/nix/store/eeee-igloo-kernel-6.13-riscv64\n");
                noCells = run "BUILT_AGAINST.txt with no cell lines\n";
                # A driver tree with no BUILT_AGAINST.txt (here: this repo's
                # nix/ directory) must fail with the explanatory throw.
                noManifest = builtins.tryEval (
                  import ./nix/check-built-against.nix {
                    inherit (pkgs) lib;
                    igloo-driver = ./nix;
                    linuxBuilderPackages = lbPkgs;
                  }
                );
              };
            in
            assert cases.match.success && cases.match.value == "/nix/store/dddd-driver";
            assert !cases.wrongKernel.success;
            assert !cases.missingModule.success;
            assert !cases.extraModule.success;
            assert !cases.noCells.success;
            assert !cases.noManifest.success;
            "match passes; wrongKernel, missingModule, extraModule, noCells, noManifest fail";
        in
        {
          # Evaluating this derivation evaluates the asserts above, and its
          # build also forces the real check on the pinned pair.
          built-against-check = pkgs.runCommand "penguin-built-against-check"
            {
              cases = builtAgainstCases;
              pinnedPair = "${iglooDriverChecked}";
            }
            ''
              echo "self-test: $cases" > $out
              echo "pinned igloo-driver agrees with linux-builder: $pinnedPair" >> $out
            '';

          unit-tests = pkgs.runCommand "penguin-unit-tests"
            {
              nativeBuildInputs = [ testPythonEnv ];
              PENGUIN_TEST_IGLOO_KO_ISF = iglooKoIsf;
            }
            ''
              cp -r ${testTree}/. .
              chmod -R u+w .
              # Fail loudly rather than silently skipping the ISF-backed tests:
              # the whole point of wiring the flake input in is that they run.
              test -f "$PENGUIN_TEST_IGLOO_KO_ISF" \
                || { echo "ISF missing: $PENGUIN_TEST_IGLOO_KO_ISF" >&2; exit 1; }
              mkdir -p "$out"
              # This environment has every Python package the image has, so a
              # test may not skip because one is missing.
              export PENGUIN_TEST_IMAGE_DEPS=1
              # The image's own QEMU: test_log_ring.py checks what it exports
              # (with nm), test_snapshots.py runs its qemu-img. test_fetch_web.py runs wget.
              qemu=${penguin-qemu.packages.${system}.penguin-qemu}
              export PENGUIN_QEMU_LIB="$qemu/lib/libqemu-system-armel.so"
              test -f "$PENGUIN_QEMU_LIB" || { echo "missing: $PENGUIN_QEMU_LIB" >&2; exit 1; }
              PATH="$PATH:$qemu/bin:${pkgs.wget}/bin:${pkgs.binutils-unwrapped}/bin"
              # -rs: print why each skipped test did not run
              python3 -m pytest tests/unit pengutils -q -rs \
                --junitxml="$out/unit-test-results.xml"
            '';
        }
      );

      # `nix run` -> build the penguin image and load it into the local
      # docker/podman daemon, tagged by the nix build (see
      # dockerImageStreamHashed). Streams the image straight into `<engine>
      # load` -- no `:latest` collision and no multi-GB tarball realised in the
      # store. `nix run .#load` is explicit; a bare `nix run` is the same (this
      # is apps.default, distinct from packages.default = the dev pythonEnv, so
      # `nix build` is unaffected).
      apps = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          streamHashed = self.packages.${system}.dockerImageStreamHashed;
          loadScript = pkgs.writeShellScript "penguin-nix-load" ''
            set -eu
            engine=docker
            if ! command -v docker >/dev/null 2>&1; then
              if command -v podman >/dev/null 2>&1; then
                engine=podman
              else
                echo "error: --load needs docker or podman on PATH; found neither" >&2
                exit 1
              fi
            fi
            echo "Streaming penguin image into $engine (tagged by nix build hash)..." >&2
            # `<engine> load` prints "Loaded image: <name>:<tag>" on stdout; the
            # streamer's layer progress goes to stderr. Capture the ref so we can
            # echo a copy-pasteable run line with the resolved hash tag.
            ref="$(${streamHashed} | "$engine" load | sed -n 's/^Loaded image: //p' | head -n1)"
            echo "" >&2
            if [ -n "$ref" ]; then
              echo "Loaded $ref" >&2
              echo "Run it with, e.g.:  ./penguin --image $ref run <project>" >&2
            else
              echo "Image loaded (see $engine output above for the tag)." >&2
            fi
          '';
          loadApp = {
            type = "app";
            program = "${loadScript}";
          };
        in
        {
          load = loadApp;
          default = loadApp;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          pythonEnv = self.packages.${system}.pythonEnv;
        in
        {
          default = pkgs.mkShell {
            packages = [ pythonEnv ];
            shellHook = ''
              export PATH="${pythonEnv}/bin:$PATH"
              export PYTHONPATH="$PWD/src:$PWD/pengutils:$PWD/pyplugins''${PYTHONPATH:+:$PYTHONPATH}"
              hash -r
              # penguin/__init__.py opens version.txt at import; it is generated
              # at build time (gitignored) and absent from the live worktree, so
              # importing from src/ would crash. Drop a dev placeholder if missing.
              if [ -f "$PWD/src/penguin/__init__.py" ] && [ ! -f "$PWD/src/penguin/version.txt" ]; then
                echo "0.0.0.dev0+devshell" > "$PWD/src/penguin/version.txt"
              fi
              echo "penguin devshell: $(python3 --version) @ ${pythonEnv}/bin/python3"
              echo "  live sources on PYTHONPATH: src/ pengutils/ pyplugins/"
            '';
          };
        }
      );
    };
}
