# The shells tests/unit/test_wrapper_shells.py runs the host wrapper and the
# installers under, as one directory of names. The host's own versions differ
# from machine to machine, and nixpkgs has only the newest bash, so the older
# ones users have (3.2 is macOS's /bin/bash) are built from the GNU releases.
{ pkgs }:
let
  inherit (pkgs) lib;
  oldBash =
    version: hash:
    pkgs.stdenv.mkDerivation {
      pname = "bash";
      inherit version;
      src = pkgs.fetchurl {
        url = "mirror://gnu/bash/bash-${version}.tar.gz";
        inherit hash;
      };
      nativeBuildInputs = [
        pkgs.bison
        pkgs.updateAutotoolsGnuConfigScriptsHook # these predate aarch64
      ];
      # C from before C99: implicit declarations, K&R prototypes.
      env.NIX_CFLAGS_COMPILE = "-std=gnu89 -w -fpermissive -fcommon";
      hardeningDisable = [ "format" ];
      configureFlags = [
        "--without-bash-malloc"
        "--disable-nls"
      ];
      # The makefiles of these releases are not parallel-safe.
      enableParallelBuilding = false;
      installPhase = "install -D bash $out/bin/bash";
    };
  shells = {
    "bash-3.2" = "${oldBash "3.2.57" "sha256-P6na+F6/NQaPCQzlEoPd7rPHXrW8cLGkp8sFhov+BqQ="}/bin/bash";
    "bash-4.2" = "${oldBash "4.2.53" "sha256-6Bsla6RBMtsUwNgcVYzrZKXDc0FP5Y0ulLHLSHmFy4s="}/bin/bash";
    "bash-4.4" = "${oldBash "4.4.18" "sha256-YE2e7F5O1f0hgO5E3XVt3KkuC2qkIXu6srYic4AxfyM="}/bin/bash";
    "bash-5" = lib.getExe pkgs.bashInteractive;
    zsh = lib.getExe pkgs.zsh;
    fish = lib.getExe pkgs.fish;
    dash = lib.getExe pkgs.dash;
    busybox = lib.getExe pkgs.busybox;
  };
in
pkgs.linkFarm "penguin-test-shells" shells
