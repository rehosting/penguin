#!/usr/bin/env bash
# Arch-independent integration tests that run once, outside the guest matrix.
#
#   ci/integration-test.sh compose|qmp_hook|frontdoor|resilience IMAGE
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "usage: ci/integration-test.sh compose|qmp_hook|frontdoor|resilience IMAGE"
name="$1" image="$2"
case "$name" in
  # Compose's mcast plumbing is arch-independent: armel only.
  compose)    extra=(--arch armel) ;;
  qmp_hook|frontdoor|resilience) extra=() ;;
  *) die "unknown integration test: $name" ;;
esac
t="$(matrix timeout "$name")"
run timeout "$t" python3 "$WS/tests/integration/$name/test.py" ${extra[@]+"${extra[@]}"} --image "$image"
