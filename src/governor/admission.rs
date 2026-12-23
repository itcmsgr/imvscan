// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Admission outcome types: admitted with a coordination form, deferred or refused, and the serialization-fallback causes
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — admission outcome types with unit tests
// =============================================================================
//! Admission outcomes (docs/design/contracts/BUDGET.md §4). Types only: the admission
//! logic (reservation files under `flock`, device-group and host ledgers, the
//! serialization fallback) is a later slice. The library returns outcomes; the CLI maps
//! them to exit codes (DEFERRED 2, INSUFFICIENT_RESOURCES 3).

use serde::Serialize;

/// Result of asking to start a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Admission {
    /// The job may start, coordinated as stated.
    Admitted { coordination: Coordination },
    /// Not now: resources are expected to become available. No job record is created.
    Deferred { reason: DeferReason },
    /// The job can never fit the effective limits as configured; never a reduced job.
    InsufficientResources { reason: InsufficientReason },
}

/// How an admitted job is coordinated with other processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", content = "cause", rename_all = "snake_case")]
pub enum Coordination {
    /// Shared device-group and host budgets with leased shares.
    Shared,
    /// Serialization fallback: one reading job per device group and on the host.
    Exclusive(FallbackCause),
    /// No coordination possible (user mode without usable locks); disclosed in the report.
    None,
}

/// Why the serialization fallback applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackCause {
    /// Storage topology or device independence unknown.
    TopologyUnresolved,
    /// The lock directory is not on tmpfs/ramfs.
    LockDirNotTmpfs,
    /// A ledger has an unknown version or cannot be parsed or rebuilt.
    LedgerUnusable,
    /// A live job without a ledger entry exists (older binary).
    LiveJobWithoutEntry,
    /// `CLOCK_BOOTTIME` unavailable.
    BoottimeUnavailable,
    /// Not enough telemetry to decide safely.
    InsufficientTelemetry,
    /// The administrator selected exclusive coordination.
    AdministratorExclusive,
    /// This build implements no shared coordination yet.
    NotImplemented,
}

/// Why a job was deferred (lowercase job vocabulary `deferred/<reason>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferReason {
    /// No free reader or heavy slot.
    Slot,
    /// The scope overlaps a running job's scope.
    ScopeOverlap,
    /// The floor fits the static capacity but not the current headroom.
    Memory,
    /// The group cannot give this job its progress floor.
    GroupFloor,
    /// Severe host pressure.
    Pressure,
    /// Free disk space below the preflight floor.
    Disk,
}

/// Why a job can never be admitted as configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InsufficientReason {
    /// The fixed need (signature generation plus one worker) exceeds the static capacity.
    UnfitEffectiveLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_shape_is_stable() {
        let a = Admission::Admitted { coordination: Coordination::Exclusive(FallbackCause::NotImplemented) };
        assert_eq!(
            serde_json::to_string(&a).ok().as_deref(),
            Some(r#"{"outcome":"admitted","coordination":{"mode":"exclusive","cause":"not_implemented"}}"#)
        );
        let d = Admission::Deferred { reason: DeferReason::ScopeOverlap };
        assert_eq!(serde_json::to_string(&d).ok().as_deref(), Some(r#"{"outcome":"deferred","reason":"scope_overlap"}"#));
        let i = Admission::InsufficientResources { reason: InsufficientReason::UnfitEffectiveLimit };
        assert_eq!(
            serde_json::to_string(&i).ok().as_deref(),
            Some(r#"{"outcome":"insufficient_resources","reason":"unfit_effective_limit"}"#)
        );
    }
}
