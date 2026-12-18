#!/usr/bin/env bash
# Boot smoke test for one (arch, kernel) cell.
#
#   ci/basic-target.sh ARCH KERNEL IMAGE
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

[ $# -eq 3 ] || die "usage: ci/basic-target.sh ARCH KERNEL IMAGE"
arch="$1" kernel="$2" image="$3"
t="$(matrix timeout basic_target)"
run timeout "$t" python3 "$WS/tests/integration/basic_target/test.py" \
  --arch "$arch" --kernel "$kernel" --image "$image"
