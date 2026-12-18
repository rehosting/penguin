# shellcheck shell=bash
# Common helpers for the ci/ scripts. Source it; do not run it.
#
#   CI_DRY_RUN=1   print each command run() would execute ("+ cmd args") and
#                  do not execute it. Matrix lookups still run.

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$CI_DIR/.." && pwd)"
# On Actions this is the checkout; locally, the repo root.
# shellcheck disable=SC2034  # used by the scripts that source this
WS="${GITHUB_WORKSPACE:-$ROOT}"
cd "$ROOT" || exit 2

run() {
  if [ -n "${CI_DRY_RUN:-}" ]; then
    echo "+ $*"
  else
    "$@"
  fi
}

# Query ci/matrix.yaml (see ci/matrix.py).
matrix() {
  python3 "$CI_DIR/matrix.py" "$@"
}

die() {
  echo "::error::$*" >&2
  exit 2
}

# Append NAME=VALUE to a GitHub file command ($GITHUB_OUTPUT / $GITHUB_ENV)
# when it is set; locally just print it.
gh_set() {
  local file="$1" kv="$2"
  if [ -n "$file" ] && [ -z "${CI_DRY_RUN:-}" ]; then
    echo "$kv" >> "$file"
  else
    echo "(would set) $kv"
  fi
}
