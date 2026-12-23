#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Run the project-health generator and architecture gate under isolated Python from the repository root
# Implements: ADR-015, ADR-044
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output,worktree,tmp"
#
# Assisted-by: Claude Code (Anthropic) — wrapper script
# =============================================================================
# Architecture inventory, invariant gate and baseline diff: thin wrapper so every caller runs the
# generator the same way (isolated Python, repository root as working directory).
#
#   scripts/ci/project-health.sh check                      invariants (cheap; ci/security-policy)
#   scripts/ci/project-health.sh self-test                  gate falsifiability
#   scripts/ci/project-health.sh generate [--out DIR] ...   reports (default target/project-health/)
#   scripts/ci/project-health.sh diff BASE.json NEW.json    compare two baselines
# Policy and interpretation: docs/architecture/ARCHITECTURE_INVENTORY.md.
set -eu
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
exec python3 -I "$here/project-health.py" "$@"
