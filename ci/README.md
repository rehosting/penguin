# ci/

The logic behind the GitHub Actions workflows. The workflow YAML in
`.github/workflows/` is a thin shell -- triggers, permissions, secrets wiring,
runner labels, actions (checkout, Nix setup, image pull, test reports,
artifact upload) and the `ci_gate` required check -- and each `run:` step calls
one script here. Changes to what CI runs, how long it may take and which
fixtures run where are made here, without touching `.github/workflows/`.

| File | Used by | What it does |
| --- | --- | --- |
| `matrix.yaml` | everything below | Guest-test cells (arches, kernels), QUARANTINE, isolated fixtures and where they run, per-step timeouts |
| `matrix.py` | `changes` job, scripts | Expands/queries `matrix.yaml` (`cells`, `timeout`, `cell-fixtures`, `fixture`) |
| `lint.sh deps\|lintly\|plain` | `lint` | flake8 (+ lintly on same-repo PRs) |
| `unit-tests.sh` | `unit_tests` | Host-side unit tests via the flake check |
| `version.sh` | `version`, nightly-stress | setuptools_scm-style version from git tags |
| `basic-target.sh ARCH KERNEL IMAGE` | `run_tests*` | Boot smoke test |
| `test-target.sh ARCH KERNEL IMAGE [FIXTURE]` | `run_tests*`, nightly-stress | Merged suite, or one isolated fixture |
| `cell-fixtures.sh ARCH KERNEL IMAGE [FIXTURE]` | `run_tests*` | The isolated fixtures `matrix.yaml` assigns to a cell |
| `integration-test.sh NAME IMAGE` | `run_compose`, `run_qmp_hook`, `run_frontdoor`, `run_resilience` | One-off arch-independent tests |
| `portable-image.sh` | `portable_image` | Build `.#portableImage` (no push) |
| `docs-image.sh build\|render\|remove` | `docs_image` | Build the docs image, render HTML + PDF |
| `check-schema.sh` | test_schema | `docs/schema_doc.md` is up to date |

## Conventions

- Bash with `set -euo pipefail`, sourcing `lib.sh`. Inputs are arguments (or
  documented env vars such as `LINTLY_API_KEY`); scripts never see `${{ }}`.
- Timeouts are enforced here with `timeout`, from `matrix.yaml`. The
  workflow's `timeout-minutes` is only an outer backstop.
- `CI_DRY_RUN=1` prints each command instead of running it, e.g.

      CI_DRY_RUN=1 ci/test-target.sh armel 4.10 rehosting/penguin:dev
      CI_DRY_RUN=1 ci/cell-fixtures.sh x86_64 6.13 rehosting/penguin:dev

- `run_tests` check names come from the matrix values (`arch`, `kernel`,
  `fixture`), so a cell must carry no other keys.

## Security

These scripts run with whatever the calling job has: some jobs have registry
or Cachix credentials and a `GITHUB_TOKEN`. Review changes here like changes
to the workflows themselves.
