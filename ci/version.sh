#!/usr/bin/env bash
# Compute a setuptools_scm-style version from git tags (a pure Nix flake can't
# read tags -- only self.rev); the image build gets it as
# PENGUIN_OVERRIDE_VERSION so `penguin --version` is correct.
# Prints it, and sets `v` in $GITHUB_OUTPUT when that is set.
# Needs a full-history checkout (fetch-depth: 0).
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

describe="$(git describe --tags --long --dirty 2>/dev/null || true)"
if [ -z "$describe" ]; then
  v="0.0.0.dev0"
else
  dirty=""
  case "$describe" in *-dirty) dirty=".dirty"; describe="${describe%-dirty}";; esac
  hash="${describe##*-g}"; rest="${describe%-g*}"; dist="${rest##*-}"
  base="${rest%-*}"; base="${base#v}"
  if [ "$dist" = "0" ] && [ -z "$dirty" ]; then
    v="$base"
  else
    maj="${base%%.*}"; r="${base#*.}"; min="${r%%.*}"; pat="${base##*.}"
    v="${maj}.${min}.$((pat + 1)).dev${dist}+g${hash}${dirty}"
  fi
fi
echo "Computed version: $v"
gh_set "${GITHUB_OUTPUT:-}" "v=$v"
