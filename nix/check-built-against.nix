# The (kernel, module) lockstep check: igloo.ko must have been built against
# the exact kernels this flake stages.
#
# `inputs.linux-builder` stages the kernels; `inputs.igloo-driver` stages
# prebuilt igloo.ko blobs. A module is loadable only on the kernel derivation it
# was compiled against: Kconfig resolves CONFIG_STACKPROTECTOR_PER_TASK,
# CONFIG_INIT_STACK_* and the CC_HAS_* family by probing the compiler, so the
# module ABI moves when the compiler or the config moves, even with identical
# sources. A mismatched pair builds a clean image whose guest then fails every
# insmod ("disagrees about version of symbol module_layout", "invalid module
# format"), or loads and misbehaves. v0.0.96 loaded with 129 of 221 modversion
# CRCs wrong.
#
# What makes it checkable: igloo_driver's nix build writes BUILT_AGAINST.txt,
# naming the kernel STORE PATH each module was compiled against. A store path
# hashes the whole build closure (sources, configs, compiler), so comparing
# paths compares content.
#
# Compare paths, never tag names: linux_builder v4.0.2 and v4.0.3 are two tags
# on one commit, and a newer driver version can still be built against older
# kernels (v0.0.98 through v0.0.101 all record linux_builder v4.0.1).
#
# Returns `igloo-driver` unchanged when the pair agrees, so it sits in the data
# path: the driver cannot reach the image (or the unit-test ISF) without
# passing. Fails at EVALUATION time, before anything builds.
{
  lib,
  igloo-driver,
  # linux_builder's package set for the system whose `kernels` tree is staged.
  # Its `kernel-<version>-<target>` attrs are the per-cell kernel derivations
  # the `kernels` tree is assembled from.
  linuxBuilderPackages,
  # Overridable for the self-test in flake.nix (checks.*.built-against-check);
  # normal callers leave it alone and the driver's own manifest is read.
  manifest ? null,
}:

let
  manifestPath = "${igloo-driver}/BUILT_AGAINST.txt";

  # A driver tree without the manifest cannot be checked, so it fails closed,
  # with a message instead of readFile's bare "path does not exist".
  manifestText =
    if manifest != null then
      manifest
    else if builtins.pathExists manifestPath then
      builtins.readFile manifestPath
    else
      throw ''
        igloo_driver has no BUILT_AGAINST.txt at its top level, so this flake
        cannot check that igloo.ko was built against the kernels it stages.

        Expected: ${manifestPath}

        Either the release no longer ships the manifest, or the tarball's layout
        changed (the nix fetcher strips the top-level directory only when there is
        exactly one, so a second top-level entry leaves everything one level
        deeper). Pin a release that ships kernels/BUILT_AGAINST.txt, or update
        nix/check-built-against.nix to the new layout; do not silence this check.
      '';

  # "  4.10/armel<TAB>/nix/store/<hash>-igloo-kernel-4.10-armel"
  parseCell =
    line:
    let
      m = builtins.match "[[:space:]]*([0-9][0-9.]*)/([^[:space:]/]+)[[:space:]]+(/nix/store/[^[:space:]]+)[[:space:]]*" line;
    in
    if m == null then
      null
    else
      {
        name = "kernel-${builtins.elemAt m 0}-${builtins.elemAt m 1}";
        value = builtins.elemAt m 2;
      };

  lines = lib.splitString "\n" manifestText;

  # cell name -> kernel store path the driver's module was compiled against
  recorded = builtins.listToAttrs (builtins.filter (e: e != null) (map parseCell lines));

  # The linux_builder commit the driver's flake.lock pinned. Shown in the
  # failure message because it is the human-legible half of the answer; the
  # store paths are the authoritative half.
  recordedRev =
    let
      hits = builtins.filter (l: l != null) (
        map (l: builtins.match "linux_builder:[[:space:]]+([^[:space:]]+)[[:space:]]*" l) lines
      );
    in
    if hits == [ ] then "(not recorded)" else builtins.elemAt (builtins.head hits) 0;

  # cell name -> kernel store path this flake stages
  staged = lib.mapAttrs (_: drv: drv.outPath) (
    lib.filterAttrs (n: _: builtins.match "kernel-[0-9].*" n != null) linuxBuilderPackages
  );

  cells = lib.unique ((builtins.attrNames recorded) ++ (builtins.attrNames staged));

  # Three distinguishable failures, because they have different causes: a path
  # mismatch means the two pins name different kernel builds; a missing module
  # means that cell would ship a kernel with no driver; a surplus module means
  # the driver was built from a matrix this flake does not stage.
  problem =
    cell:
    let
      r = recorded.${cell} or null;
      s = staged.${cell} or null;
    in
    if r == null then
      "  ${cell}: this flake stages this kernel, but the driver ships no module for it"
    else if s == null then
      "  ${cell}: the driver was built against this kernel, but this flake does not stage it"
    else if r != s then
      "  ${cell}:\n      driver built against: ${r}\n      this flake stages   : ${s}"
    else
      null;

  problems = builtins.filter (x: x != null) (map problem cells);
  shown = lib.take 6 problems;
  elided = (builtins.length problems) - (builtins.length shown);
in

if recorded == { } then
  throw ''
    igloo_driver's BUILT_AGAINST.txt lists no kernel cells; cannot check that
    igloo.ko matches the kernels this flake stages. The manifest format may have
    changed: update nix/check-built-against.nix to match.
  ''
else if problems == [ ] then
  igloo-driver
else
  throw ''

    igloo_driver was NOT built against the kernels this flake stages.

    ${toString (builtins.length problems)} of ${toString (builtins.length cells)} kernel cells disagree.
    The driver's BUILT_AGAINST.txt records linux_builder ${recordedRev}.

    ${lib.concatStringsSep "\n" shown}
    ${if elided > 0 then "  ... and ${toString elided} more cell(s)." else ""}
    A module is loadable only on the kernel derivation it was compiled against.
    This pair would build a clean image whose guest then fails to load igloo.ko.

    Fix by moving BOTH pins to a pair that agrees: an igloo_driver release whose
    BUILT_AGAINST.txt names the linux_builder commit `inputs.linux-builder`
    resolves to. A newer driver version number does not imply newer kernels.
    If no released pair agrees, cut an igloo_driver release built against the
    kernels you want; do not silence this check.
  ''
