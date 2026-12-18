#!/usr/bin/env bash
# Build the docs image and render the docs with it (HTML + PDF), as docs.yaml
# does after a release.
#
#   ci/docs-image.sh build          build + docker load; sets DOCS_IMAGE in $GITHUB_ENV
#   ci/docs-image.sh render IMAGE   render; test.py asserts the PDF exists
#   ci/docs-image.sh remove IMAGE   best-effort `docker image rm`
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

case "${1:-}" in
  build)
    # Streamed, so the ~2 GB image tarball is never written to the store.
    # --no-link: nothing roots the outputs, so the cleanup step can delete
    # them. The image is tagged by its build hash, so concurrent jobs on the
    # shared docker daemon cannot overwrite it.
    if [ -n "${CI_DRY_RUN:-}" ]; then
      echo "+ nix build .#docsImageStream -L --no-link --print-out-paths"
      echo "+ \"\$stream\" | docker load"
      exit 0
    fi
    set -x
    stream=$(nix build .#docsImageStream -L --no-link --print-out-paths)
    ref=$("$stream" | docker load | tee /dev/stderr | sed -n 's/^Loaded image: //p')
    test -n "$ref"
    gh_set "${GITHUB_ENV:-}" "DOCS_IMAGE=$ref"
    ;;
  render)
    [ $# -eq 2 ] || die "usage: ci/docs-image.sh render IMAGE"
    t="$(matrix timeout docs_render)"
    run timeout "$t" python3 "$WS/tests/integration/test_target/test.py" -i "$2" --docs-only
    ;;
  remove)
    [ $# -eq 2 ] || die "usage: ci/docs-image.sh remove IMAGE"
    run docker image rm "$2" || true
    ;;
  *)
    die "usage: ci/docs-image.sh build|render IMAGE|remove IMAGE"
    ;;
esac
