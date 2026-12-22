#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pre-start gate for lab VMs on the shared KVM host: quiet marker, memory, load, swap, VM count
# Implements: ADR-047
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — shared-host start gate
# =============================================================================
# Pre-start gate for lab VMs on the shared KVM host (run there by lab.sh: ssh HOST sh -s < gate.sh).
# Exit 0 only when every check passes: no quiet marker from another project, MemAvailable above
# 8 GiB, 1-minute load below 16, at least 512 MiB free swap, fewer than two imv-* VMs running.
# shell-rules: no errexit, test harness: failures are counted and decide the exit code at the end
set -u
quiet=${1:-/var/lib/libvirt/images/NFTBAN_QUIET}
ok=0
if [ -e "$quiet" ]; then
    echo "gate: quiet marker present: $(head -c 300 "$quiet" 2>/dev/null)"
    ok=1
fi
m=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo)
s=$(awk '/^SwapFree:/ {print int($2 / 1024)}' /proc/meminfo)
st=$(awk '/^SwapTotal:/ {print int($2 / 1024)}' /proc/meminfo)
l=$(cut -d' ' -f1 /proc/loadavg)
r=$(virsh -c qemu:///system list --name 2>/dev/null | grep -c '^imv-' || true)
echo "gate: MemAvailable ${m} MiB; SwapFree ${s}/${st} MiB; load1 ${l}; running imv-* VMs ${r}"
[ "$m" -gt 8192 ] || { echo "gate: FAIL MemAvailable <= 8192 MiB"; ok=1; }
[ "$s" -ge 512 ] || { echo "gate: FAIL free swap < 512 MiB"; ok=1; }
awk -v l="$l" 'BEGIN { exit !(l < 16) }' || { echo "gate: FAIL load1 >= 16"; ok=1; }
[ "$r" -lt 2 ] || { echo "gate: FAIL two imv-* VMs already running"; ok=1; }
exit "$ok"
