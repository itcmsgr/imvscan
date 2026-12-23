#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Build the binary RPM from the generated spec and staged tree with the distribution rpmbuild
# Implements: ADR-026
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — RPM build wrapper
# =============================================================================
# Build the binary RPM from the RPM input made by packaging/build.sh (generated spec + staged
# tree), with the distribution's own rpmbuild, inside an EL container or EL lab VM. The payload
# is the pre-staged tree, so DEB, RPM and portable archives carry the same program bytes.
#
#   rpm-build.sh RPM_INPUT_DIR OUT_DIR
set -eu
unset CDPATH
LC_ALL=C
export LC_ALL
in=$(cd "${1:?usage: rpm-build.sh RPM_INPUT_DIR OUT_DIR}" && pwd)
out=${2:?usage: rpm-build.sh RPM_INPUT_DIR OUT_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
command -v rpmbuild >/dev/null 2>&1 || { echo "rpm-build.sh: rpmbuild not installed" >&2; exit 2; }
SOURCE_DATE_EPOCH=$(cat "$in/SOURCE_DATE_EPOCH")
export SOURCE_DATE_EPOCH
top=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-rpm.XXXXXX")
trap 'rm -rf "$top"' EXIT INT TERM
mkdir -p "$top/stage"
tar -xf "$in/stage.tar" -C "$top/stage"
rpmbuild -bb --quiet \
    --define "_topdir $top/rpmbuild" \
    --define "stage_root $top/stage/root" \
    "$in/imvscan.spec"
find "$top/rpmbuild/RPMS" -name 'imvscan-*.rpm' -exec cp {} "$out/" \;
ls -l "$out"/imvscan-*.rpm
