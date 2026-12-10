#!/usr/bin/env bash
# Best-effort: delete one image attr's own per-commit outputs from the Nix store.
#
#   .github/scripts/drop-image-outputs.sh .#docsImageStream
#
# The CI runners share one persistent Nix store, and every image build adds
# store paths that no later commit reuses: the image tarball, the stream
# script, the image config, the customisation layer and (portable image) the
# relocated root. Left alone they stay until the periodic GC, which at several
# GB per build cannot keep up.
#
# What gets deleted, all taken from the build closure of the attr given:
#   - outputs (and their .drv files) named like the per-commit image paths
#     below;
#   - everything in that same closure that nix would otherwise count as
#     keeping one of them alive: referrers (e.g. dockerTools' excludePaths and
#     layers.json), the outputs of a .drv in the set, the .drv of an output in
#     the set. `nix-store --delete` treats any such path that is not itself
#     being deleted as live, so the set has to be closed under all three.
# Anything that refers to a per-commit path is itself per-commit, so this never
# reaches a path another commit shares. Nothing outside the attr's own closure
# is considered, and nix-store --delete still refuses any path that is alive (a
# GC root, another build's temporary root, a live referrer). Always exits 0.
set -uo pipefail

attr=${1:?usage: $0 <flake-attr>}
per_commit='^/nix/store/[a-z0-9]{32}-(penguin\.tar\.gz|stream-penguin|penguin-conf\.json|penguin-customisation-layer|penguin-portable-root)(\.drv)?$'

tmp=$(mktemp -d) || exit 0
trap 'rm -rf "$tmp"' EXIT

drv=$(nix path-info --derivation "$attr" 2>/dev/null) || { echo "cannot resolve $attr; nothing deleted"; exit 0; }

# The attr's whole build closure: every .drv plus every output that exists.
nix-store -qR --include-outputs "$drv" 2>/dev/null | sort -u >"$tmp/closure"
grep -E "$per_commit" "$tmp/closure" >"$tmp/set"
if [ ! -s "$tmp/set" ]; then echo "nothing to delete"; exit 0; fi

# Close the set (inside the closure) under referrers, drv -> outputs and
# output -> drv, until it stops growing.
for _ in $(seq 20); do
  {
    cat "$tmp/set"
    xargs -a "$tmp/set" -d '\n' nix-store -q --referrers 2>/dev/null
    grep '\.drv$' "$tmp/set" | xargs -r -d '\n' nix-store -q --outputs 2>/dev/null
    grep -v '\.drv$' "$tmp/set" | xargs -r -d '\n' nix-store -q --deriver 2>/dev/null
  } | sort -u | comm -12 - "$tmp/closure" >"$tmp/next"
  if cmp -s "$tmp/set" "$tmp/next"; then break; fi
  mv "$tmp/next" "$tmp/set"
done

mapfile -t paths <"$tmp/set"
echo "deleting ${#paths[@]} store paths built for $attr:"
printf '  %s\n' "${paths[@]}"
# All in one call: nix-store --delete counts a referrer (or drv/output partner)
# as live unless it is in the same call. It stops at the first path that really
# is alive, so drop that one and retry with the rest.
for _ in $(seq "${#paths[@]}"); do
  left=()
  for p in "${paths[@]}"; do [ -e "$p" ] && left+=("$p"); done
  [ "${#left[@]}" -gt 0 ] || break
  if out=$(nix-store --delete "${left[@]}" 2>&1); then
    echo "$out" | tail -n 1
    break
  fi
  echo "$out" | tail -n 2
  live=$(echo "$out" | sed -n "s/^error: Cannot delete path '\([^']*\)' since it is still alive.*/\1/p" | head -n 1)
  [ -n "$live" ] || break
  echo "  kept (still alive): $live"
  paths=()
  for p in "${left[@]}"; do [ "$p" = "$live" ] || paths+=("$p"); done
done
exit 0
