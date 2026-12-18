#!/usr/bin/env bash
# Run the isolated fixtures ci/matrix.yaml assigns to one guest-test cell.
#
#   ci/cell-fixtures.sh ARCH KERNEL IMAGE            fixtures with `cells:` here
#   ci/cell-fixtures.sh ARCH KERNEL IMAGE FIXTURE    a split-out cell: FIXTURE only
#
# Fixtures run in the order listed in ci/matrix.yaml; the first failure stops
# the rest (as separate workflow steps did). No fixtures: a no-op.
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

[ $# -eq 3 ] || [ $# -eq 4 ] || die "usage: ci/cell-fixtures.sh ARCH KERNEL IMAGE [FIXTURE]"
arch="$1" kernel="$2" image="$3" split="${4:-}"

fixtures="$(matrix cell-fixtures "$arch" "$kernel" "$split")"
if [ -z "$fixtures" ]; then
  echo "No isolated fixtures for $arch/$kernel."
  exit 0
fi
for fx in $fixtures; do
  echo "::group::Isolated fixture -- $fx ($arch/$kernel)"
  "$CI_DIR/test-target.sh" "$arch" "$kernel" "$image" "$fx"
  echo "::endgroup::"
done
