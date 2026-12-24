#!/usr/bin/env bash
# Host-side unit tests, run as the flake's checks.<system>.unit-tests
# derivation (the ISF the enum-boundary tests need comes from the igloo-driver
# flake input; tests run on the image's interpreter). Leaves
# unit-test-results.xml in the repo root for the test reporter.
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

run nix build .#checks.x86_64-linux.unit-tests -L --out-link result-unit-tests
run cp result-unit-tests/unit-test-results.xml unit-test-results.xml
