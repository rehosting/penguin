#!/usr/bin/env bash
# test_target for one (arch, kernel): the merged suite, or one isolated
# fixture (`test.py -t FIXTURE.yaml`).
#
#   ci/test-target.sh ARCH KERNEL IMAGE            merged suite
#   ci/test-target.sh ARCH KERNEL IMAGE FIXTURE    one fixture from ci/matrix.yaml
#
# Timeouts and --warn-report-only come from ci/matrix.yaml. --warn-report-only:
# kernel WARNs (and the W taint flag) are listed in the job summary and
# console_scan.xml but do not fail penguin's CI; crashes, BUG, KASAN, lockups
# etc. still do. The driver CI runs test.py without it.
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

[ $# -eq 3 ] || [ $# -eq 4 ] || die "usage: ci/test-target.sh ARCH KERNEL IMAGE [FIXTURE]"
arch="$1" kernel="$2" image="$3" fixture="${4:-}"

args=(--arch "$arch" --kernel "$kernel" --image "$image")
if [ -z "$fixture" ]; then
  t="$(matrix timeout test_target "$arch" "$kernel")"
  args+=(--warn-report-only)
else
  spec="$(matrix fixture "$fixture")"
  t="${spec% *}" warn="${spec#* }"
  if [ "$warn" = 1 ]; then
    args+=(--warn-report-only)
  fi
  args+=(-t "$fixture.yaml")
fi
run timeout "$t" python3 "$WS/tests/integration/test_target/test.py" "${args[@]}"
