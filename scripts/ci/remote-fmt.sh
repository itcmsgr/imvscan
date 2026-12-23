#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Apply rustfmt on the build host and copy only formatted Rust sources back
# Implements: ADR-025
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="worktree,build-host"
#
# Assisted-by: Claude Code (Anthropic) — remote build tooling
# =============================================================================
# Apply rustfmt on the build host and copy only the formatted .rs files back.
set -eu
unset CDPATH
cd "$(dirname "$0")/../.."
scripts/ci/remote-check.sh fmt-apply
HOST=${IMVSCAN_BUILD_HOST:?set IMVSCAN_BUILD_HOST to the build host (ssh destination or alias)}
rsync -a --include='*/' --include='*.rs' --exclude='*' "$HOST:imvscan-build/src/src" "$HOST:imvscan-build/src/tests" ./
