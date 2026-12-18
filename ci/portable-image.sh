#!/usr/bin/env bash
# Build .#portableImage (store relocation; assertions live in
# nix/relocate-store.py) and stop: no push.
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

run nix build .#portableImage -L --no-link
