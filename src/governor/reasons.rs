// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Governor decision reason codes, their mapping to job gaps and per-file reasons, and the bounded decision ring
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reason vocabulary, decision ring and unit tests
// =============================================================================
//! Governor reason codes and decisions (docs/design/contracts/REASON_CODES.md).
//!
//! Three vocabularies, each with its own job: governor decision reasons (UPPER_SNAKE, this
//! module), job gap and deferral kinds (lowercase), and per-file reasons (snake_case JSON,
//! `model::Reason`). A governor reason never sets a per-file reason by itself; only an
//! effect on coverage does.

use std::collections::VecDeque;

use serde::Serialize;

/// Why the governor made a material decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ReasonCode {
    IoHeadroomAvailable,
    IoLatencyIncreased,
    IoPressureCritical,
    MemoryPressureHigh,
    MemoryReserveReached,
    CpuContention,
    NoMarginalGain,
    DeviceRecovered,
    GroupShareChanged,
    GroupReaderAdmitted,
    GroupContended,
    RemoteLatencyIncreased,
    RemoteUnreachable,
    RemoteRecovered,
    RemoteWorkerStuck,
    RemoteAbandonedLimit,
    AdminLimitReached,
    TelemetryUnavailable,
    AdmissionDeferred,
    CoordMarkerContended,
    /// Work waited for the governor (a permit or share, throttled or paused). Duration
    /// only: never a job gap, never a per-file reason.
    GovernorWait,
}

impl ReasonCode {
    pub const ALL: [ReasonCode; 21] = [
        ReasonCode::IoHeadroomAvailable,
        ReasonCode::IoLatencyIncreased,
        ReasonCode::IoPressureCritical,
        ReasonCode::MemoryPressureHigh,
        ReasonCode::MemoryReserveReached,
        ReasonCode::CpuContention,
        ReasonCode::NoMarginalGain,
        ReasonCode::DeviceRecovered,
        ReasonCode::GroupShareChanged,
        ReasonCode::GroupReaderAdmitted,
        ReasonCode::GroupContended,
        ReasonCode::RemoteLatencyIncreased,
        ReasonCode::RemoteUnreachable,
        ReasonCode::RemoteRecovered,
        ReasonCode::RemoteWorkerStuck,
        ReasonCode::RemoteAbandonedLimit,
        ReasonCode::AdminLimitReached,
        ReasonCode::TelemetryUnavailable,
        ReasonCode::AdmissionDeferred,
        ReasonCode::CoordMarkerContended,
        ReasonCode::GovernorWait,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::IoHeadroomAvailable => "IO_HEADROOM_AVAILABLE",
            ReasonCode::IoLatencyIncreased => "IO_LATENCY_INCREASED",
            ReasonCode::IoPressureCritical => "IO_PRESSURE_CRITICAL",
            ReasonCode::MemoryPressureHigh => "MEMORY_PRESSURE_HIGH",
            ReasonCode::MemoryReserveReached => "MEMORY_RESERVE_REACHED",
            ReasonCode::CpuContention => "CPU_CONTENTION",
            ReasonCode::NoMarginalGain => "NO_MARGINAL_GAIN",
            ReasonCode::DeviceRecovered => "DEVICE_RECOVERED",
            ReasonCode::GroupShareChanged => "GROUP_SHARE_CHANGED",
            ReasonCode::GroupReaderAdmitted => "GROUP_READER_ADMITTED",
            ReasonCode::GroupContended => "GROUP_CONTENDED",
            ReasonCode::RemoteLatencyIncreased => "REMOTE_LATENCY_INCREASED",
            ReasonCode::RemoteUnreachable => "REMOTE_UNREACHABLE",
            ReasonCode::RemoteRecovered => "REMOTE_RECOVERED",
            ReasonCode::RemoteWorkerStuck => "REMOTE_WORKER_STUCK",
            ReasonCode::RemoteAbandonedLimit => "REMOTE_ABANDONED_LIMIT",
            ReasonCode::AdminLimitReached => "ADMIN_LIMIT_REACHED",
            ReasonCode::TelemetryUnavailable => "TELEMETRY_UNAVAILABLE",
            ReasonCode::AdmissionDeferred => "ADMISSION_DEFERRED",
            ReasonCode::CoordMarkerContended => "COORD_MARKER_CONTENDED",
            ReasonCode::GovernorWait => "GOVERNOR_WAIT",
        }
    }

    /// The job-level gap or deferral this reason can lead to (`kind/detail`), if any.
    /// Throttling and budget changes have none: they change duration, never coverage.
    pub fn job_gap(self) -> Option<&'static str> {
        match self {
            ReasonCode::IoPressureCritical => Some("deferred/pressure"),
            ReasonCode::MemoryPressureHigh => Some("resource_termination/memory_abort"),
            ReasonCode::AdmissionDeferred => Some("deferred/slot"),
            ReasonCode::RemoteWorkerStuck => Some("remote_unavailable/stuck_io"),
            ReasonCode::RemoteUnreachable => Some("remote_unavailable/error_burst"),
            ReasonCode::RemoteAbandonedLimit => Some("remote_unavailable/abandoned_limit"),
            _ => None,
        }
    }

    /// The per-file reason (snake_case JSON) for files whose coverage this reason affected.
    pub fn file_reason(self) -> Option<&'static str> {
        match self {
            ReasonCode::RemoteWorkerStuck | ReasonCode::RemoteUnreachable | ReasonCode::RemoteAbandonedLimit => Some("remote_unreachable"),
            _ => None,
        }
    }
}

/// The budget level a decision applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "level", content = "key", rename_all = "snake_case")]
pub enum Domain {
    Host,
    /// Physical device or storage pool (opaque group key, never a path).
    DeviceGroup(String),
    /// Network filesystem endpoint (opaque key, never a path).
    NetworkEndpoint(String),
    Job,
}

/// The control a decision changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Control {
    Workers,
    /// Percent of the time.
    ReadShare,
    InflightReads,
    MetadataRate,
    SqliteBatch,
    CompileConcurrency,
    AdmittedReaders,
    MemoryBudget,
    DownloadConcurrency,
    DownloadRate,
    /// Pause or resume of the job (`from`/`to` 1 = paused).
    Paused,
}

/// One material governor decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    /// Sequence number within the process (assigned by the ring; never reused).
    pub seq: u64,
    /// Milliseconds since the governor started.
    pub at_ms: u64,
    pub code: ReasonCode,
    pub domain: Domain,
    pub control: Control,
    pub from: u64,
    pub to: u64,
}

/// The most recent decisions, at most [`DecisionRing::CAPACITY`]; older ones are dropped
/// and counted, so memory stays bounded for any job length.
#[derive(Debug, Clone, Default)]
pub struct DecisionRing {
    items: VecDeque<Decision>,
    next_seq: u64,
    dropped: u64,
}

impl DecisionRing {
    pub const CAPACITY: usize = 256;

    pub fn new() -> Self {
        Self::default()
    }

    /// Append a decision (its `seq` is assigned here) and return the sequence number.
    pub fn push(&mut self, mut d: Decision) -> u64 {
        d.seq = self.next_seq;
        self.next_seq += 1;
        if self.items.len() == Self::CAPACITY {
            self.items.pop_front();
            self.dropped += 1;
        }
        self.items.push_back(d);
        self.next_seq - 1
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Decisions dropped because the ring was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Oldest first.
    pub fn snapshot(&self) -> Vec<Decision> {
        self.items.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(code: ReasonCode) -> Decision {
        Decision { seq: 0, at_ms: 0, code, domain: Domain::Host, control: Control::Workers, from: 2, to: 1 }
    }

    #[test]
    fn ring_is_bounded_at_256_and_keeps_the_newest() {
        let mut r = DecisionRing::new();
        assert!(r.is_empty());
        for _ in 0..1000 {
            r.push(d(ReasonCode::CpuContention));
        }
        assert_eq!(r.len(), DecisionRing::CAPACITY);
        assert_eq!(r.dropped(), 1000 - 256);
        let s = r.snapshot();
        assert_eq!(s.first().map(|x| x.seq), Some(1000 - 256));
        assert_eq!(s.last().map(|x| x.seq), Some(999));
        assert!(s.windows(2).all(|w| w[1].seq == w[0].seq + 1), "contiguous, oldest first");
    }

    #[test]
    fn codes_serialize_upper_snake_and_match_as_str() {
        let mut seen = std::collections::HashSet::new();
        for c in ReasonCode::ALL {
            assert_eq!(serde_json::to_value(c).ok(), Some(serde_json::Value::String(c.as_str().into())));
            assert!(c.as_str().bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
            assert!(seen.insert(c.as_str()));
        }
    }

    #[test]
    fn throttling_reasons_never_map_to_a_file_reason() {
        for c in [
            ReasonCode::IoLatencyIncreased,
            ReasonCode::CpuContention,
            ReasonCode::NoMarginalGain,
            ReasonCode::GroupContended,
            ReasonCode::GovernorWait,
        ] {
            assert_eq!(c.file_reason(), None);
            assert_eq!(c.job_gap(), None);
        }
        assert_eq!(ReasonCode::RemoteUnreachable.file_reason(), Some("remote_unreachable"));
        let v = serde_json::to_value(Decision { domain: Domain::DeviceGroup("dg-1".into()), ..d(ReasonCode::IoLatencyIncreased) }).ok();
        assert_eq!(v.map(|v| v["domain"].clone()), Some(serde_json::json!({"level": "device_group", "key": "dg-1"})));
    }
}
