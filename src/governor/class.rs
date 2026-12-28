// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Job classes and the mapping of every heavy subsystem to exactly one class
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — job class and job kind types with unit tests
// =============================================================================
//! Job classes (docs/design/contracts/BUDGET.md §3). Every job maps to exactly one class;
//! the class decides how the job is admitted. A new subsystem adds a [`JobKind`] and maps
//! it to an existing class; a new class is an additive change.

use serde::{Deserialize, Serialize};

/// How a job is admitted and governed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobClass {
    /// Reads scanned content: device-group and host admission, read rate, workers.
    Reader,
    /// Holds or builds a signature generation: heavy-job exclusion and a memory reservation.
    Heavy,
    /// Full re-reads of the product's own data (full verification, database checks):
    /// admitted and I/O-governed like a reader of the device that holds the data.
    Maintenance,
    /// Network acquisition of feeds: concurrency and rate from policy and measurement.
    Acquisition,
    /// Small bookkeeping (retention, cache housekeeping): no admission.
    Light,
    /// Database reads only: never admitted, never blocked.
    DbOnly,
}

impl JobClass {
    pub fn as_str(self) -> &'static str {
        match self {
            JobClass::Reader => "reader",
            JobClass::Heavy => "heavy",
            JobClass::Maintenance => "maintenance",
            JobClass::Acquisition => "acquisition",
            JobClass::Light => "light",
            JobClass::DbOnly => "db_only",
        }
    }

    /// Whether the class takes an admission reservation (and can be DEFERRED).
    pub fn needs_admission(self) -> bool {
        matches!(self, JobClass::Reader | JobClass::Heavy | JobClass::Maintenance | JobClass::Acquisition)
    }

    /// Whether the class reads from local or network storage under a device-group share.
    pub fn governs_device_io(self) -> bool {
        matches!(self, JobClass::Reader | JobClass::Maintenance)
    }
}

/// The product's resource-relevant workloads. Each maps to one [`JobClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobKind {
    MalwareScan,
    DeepAnalysis,
    IntegrityScan,
    InventoryBuild,
    Duplicates,
    SimilarImages,
    /// A report that re-reads files (`--verify`).
    VerifyingReport,
    SignatureCompile,
    SignatureActivate,
    FeedDownload,
    FeedImport,
    FullVerify,
    SignatureVerify,
    DbCheck,
    DbMaintenance,
    CacheMaintenance,
    Reporting,
}

impl JobKind {
    /// For messages.
    pub fn text(self) -> &'static str {
        match self {
            JobKind::SignatureCompile => "signature compile",
            JobKind::SignatureActivate => "signature activation",
            JobKind::SignatureVerify => "signature verification",
            JobKind::FeedDownload => "signature download",
            JobKind::FeedImport => "signature import",
            JobKind::FullVerify => "full verification",
            JobKind::DbCheck => "database check",
            JobKind::DbMaintenance | JobKind::CacheMaintenance => "maintenance",
            JobKind::Reporting | JobKind::VerifyingReport => "report",
            _ => "scan",
        }
    }

    /// A job that others wait for without being asked, because it takes minutes at most.
    pub fn is_short(self) -> bool {
        !matches!(self.class(), JobClass::Reader)
    }

    pub const ALL: [JobKind; 17] = [
        JobKind::MalwareScan,
        JobKind::DeepAnalysis,
        JobKind::IntegrityScan,
        JobKind::InventoryBuild,
        JobKind::Duplicates,
        JobKind::SimilarImages,
        JobKind::VerifyingReport,
        JobKind::SignatureCompile,
        JobKind::SignatureActivate,
        JobKind::FeedDownload,
        JobKind::FeedImport,
        JobKind::FullVerify,
        JobKind::SignatureVerify,
        JobKind::DbCheck,
        JobKind::DbMaintenance,
        JobKind::CacheMaintenance,
        JobKind::Reporting,
    ];

    pub fn class(self) -> JobClass {
        match self {
            JobKind::MalwareScan
            | JobKind::DeepAnalysis
            | JobKind::IntegrityScan
            | JobKind::InventoryBuild
            | JobKind::Duplicates
            | JobKind::SimilarImages
            | JobKind::VerifyingReport => JobClass::Reader,
            JobKind::SignatureCompile | JobKind::SignatureActivate => JobClass::Heavy,
            JobKind::FeedDownload => JobClass::Acquisition,
            JobKind::FeedImport | JobKind::FullVerify | JobKind::SignatureVerify | JobKind::DbCheck => JobClass::Maintenance,
            JobKind::DbMaintenance | JobKind::CacheMaintenance => JobClass::Light,
            JobKind::Reporting => JobClass::DbOnly,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_one_class_and_full_verify_is_maintenance() {
        assert_eq!(JobKind::MalwareScan.class(), JobClass::Reader);
        for k in [JobKind::FullVerify, JobKind::SignatureVerify, JobKind::DbCheck] {
            assert_eq!(k.class(), JobClass::Maintenance);
            assert!(k.class().needs_admission() && k.class().governs_device_io(), "admitted and I/O-governed");
        }
        assert_eq!(JobKind::FeedDownload.class(), JobClass::Acquisition, "feed downloads: acquisition");
        assert_eq!(JobKind::FeedImport.class(), JobClass::Maintenance, "feed import: maintenance");
        assert_eq!(JobKind::DbCheck.class(), JobClass::Maintenance, "db check: maintenance, not light");
        assert_eq!(JobKind::DbMaintenance.class(), JobClass::Light, "retention-type maintenance stays light");
        assert!(JobClass::Acquisition.needs_admission());
        assert!(!JobClass::DbOnly.needs_admission() && !JobClass::Light.needs_admission());
        let names: std::collections::BTreeSet<_> = JobKind::ALL.iter().map(|k| k.class().as_str()).collect();
        assert_eq!(names.len(), 6, "all six classes are used: {names:?}");
    }
}
