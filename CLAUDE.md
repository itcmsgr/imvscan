<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Rules for AI-assisted sessions

These rules bind every AI assistant and every agent it starts, for every change: features, fixes, documentation, packaging, hotfixes.

1. Before any push: `make check` on a clean checkout of the exact commit. A failed or not executed gate is reported as such. No push with a known failure. See `docs/development/VALIDATION.md`.
2. Never bypass a gate: no `--no-verify`, no blanket suppression, no edited evidence, no gate removed to get a pass.
3. A new check is a `make` target in the list of `scripts/ci/verify.py`, with a negative test. Never write a check only in a workflow file.
4. Commits carry `Assisted-by:` as in `AI_ASSISTED_DEVELOPMENT.md`. Never add `Co-Authored-By:` for an AI tool. Never add `Signed-off-by:`; the responsible human signs.
5. Push, merge, tag and release only when the project owner has authorised that step.
6. No provider data, credentials, malware or customer data in the repository (`CONTRIBUTING.md`).
