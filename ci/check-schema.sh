#!/usr/bin/env bash
# Ensure docs/schema_doc.md matches the config schema.
set -euo pipefail
# shellcheck source=ci/lib.sh
. "$(dirname "$0")/lib.sh"

run pip install pydantic pydantic-partial pyyaml yamlcore
if [ -n "${CI_DRY_RUN:-}" ]; then
  echo "+ python3 src/penguin/penguin_config/gen_docs.py docs > schema_doc.md"
  echo "+ diff schema_doc.md docs/schema_doc.md"
  exit 0
fi
python3 src/penguin/penguin_config/gen_docs.py docs > schema_doc.md
if ! diff schema_doc.md docs/schema_doc.md; then
  echo "Config schema is out of date. Please run 'python3 src/penguin/penguin_config/gen_docs.py docs > docs/schema_doc.md && git add docs/schema_doc.md' and push a commit with the updated schema."
  exit 1
fi
