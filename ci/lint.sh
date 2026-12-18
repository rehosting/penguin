#!/usr/bin/env bash
# flake8 lint.
#
#   ci/lint.sh deps     install flake8 + lintly
#   ci/lint.sh lintly   flake8 piped to lintly (same-repo PRs; needs
#                       LINTLY_API_KEY in the environment)
#   ci/lint.sh plain    flake8 only (fork PRs: no token)
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

case "${1:-}" in
  deps)
    run pip install flake8 lintly markupsafe==2.0.1
    ;;
  lintly)
    # --no-request-changes: post the annotations as a COMMENTED review rather
    # than CHANGES_REQUESTED. A bot's changes-requested review counts toward
    # reviewDecision and sticks until a human dismisses it -- Lintly never
    # posts an approval to supersede its own, so fixing the lint does not
    # clear it. The gate is unchanged: lintly still exits nonzero on
    # violations, so this step and the required `lint` check still fail, and a
    # check clears itself on the next push.
    if [ -n "${CI_DRY_RUN:-}" ]; then
      echo "+ (flake8 | lintly --no-request-changes) 2>lintly.err"
      exit 0
    fi
    (flake8 | lintly --no-request-changes) 2>lintly.err || {
      if grep -q 'diff exceeded the maximum number of lines' lintly.err; then
        echo "Bypassing lint failure due to large diff."
        exit 0
      else
        cat lintly.err
        exit 1
      fi
    }
    ;;
  plain)
    run flake8
    ;;
  *)
    die "usage: ci/lint.sh deps|lintly|plain"
    ;;
esac
