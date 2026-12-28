// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Immutable per-job limit policy: fixed coverage policy, fixed security limits, job limits, and its deterministic serialization and cache identity
// Implements: ADR-072, ADR-012
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — limit policy types, canonical form and unit tests
// =============================================================================
//! The limit policy of one job (docs/design/contracts/BUDGET.md §5). It is fixed when the
//! job starts and never changes with host load or available capacity: the governor may
//! change how fast work runs, never what is analysed. Dynamic quantities (workers, read
//! rates, elastic memory) are grants of the [`super::JobBudget`], not part of the policy.

use std::time::Duration;

use serde::Serialize;

use crate::filesystem::reader::HoleBudget;

/// Version of the policy layout and of its canonical form. A change of meaning is a new
/// version; adding a field with a value that keeps old behaviour is not.
pub const LIMIT_POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimitPolicy {
    pub version: u32,
    pub coverage: CoveragePolicy,
    pub object: ObjectLimits,
    pub job: JobLimits,
}

/// Fixed policies that decide what a COMPLETE result covers. Part of the cache identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoveragePolicy {
    /// Bounded body buffer: larger files get hashes only and are PARTIAL (`size_limit`).
    pub max_body_size: usize,
    pub profile: AnalysisProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisProfile {
    Standard,
    Deep,
}

/// Fixed security limits per outer object (one scanned file and everything decoded from
/// it). Counted cumulatively; independent of available capacity. A hit makes the object
/// PARTIAL with an explicit reason; partial findings are kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectLimits {
    /// Decoded bytes from all members and layers together.
    pub decoded_bytes: u64,
    /// Largest single member taken into memory.
    pub member_bytes: u64,
    /// Maximum nesting depth (the outer object is depth 0).
    pub max_depth: u32,
    /// Maximum entries (members) enumerated.
    pub max_entries: u64,
    /// Decompression ratio bound, enforced once `after_bytes` have been decoded.
    pub ratio: RatioLimit,
    /// Largest decoder window or allocation; never sized from a declared size.
    pub decoder_alloc_bytes: u64,
    /// On-CPU time of decoding (milliseconds of CPU, not wall clock).
    pub decode_cpu_ms: u64,
    /// Body-signature verification work units per file.
    pub match_work: u64,
    /// Body-signature candidate hits per file.
    pub match_hits: u64,
    /// Sparse-file hole zeros hashed (`None` = unlimited).
    pub hole: Option<HoleLimit>,
    /// YARA-X per-file timeout, seconds. A wall-clock duration inside the matching engine,
    /// never CPU time; the engine checks it at its own interruption points, so a scan may
    /// end somewhat after it. Hit: PARTIAL `yara_timeout`.
    pub yara_timeout_s: u64,
    /// Per-object stall backstop on elapsed processing time (wall clock minus governor
    /// wait), seconds; `None` = no backstop. Hit: PARTIAL `stalled_timeout`. The engine
    /// enforces it; the configuration sets none, because no measurement supports a value yet.
    pub stall_timeout_s: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RatioLimit {
    pub max_ratio: u32,
    pub after_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HoleLimit {
    pub base: u64,
    pub factor: u64,
}

impl From<HoleLimit> for HoleBudget {
    fn from(h: HoleLimit) -> Self {
        HoleBudget { base: h.base, factor: h.factor }
    }
}

/// Fixed cumulative limits for the whole job (`None` = no job-level limit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobLimits {
    pub decoded_bytes: Option<u64>,
    pub entries: Option<u64>,
    /// Absolute elapsed deadline of the job, seconds.
    pub max_duration_s: Option<u64>,
}

const MIB: u64 = 1024 * 1024;

impl Default for ObjectLimits {
    /// Initial lab defaults for decoders (unpacking feasibility study); not yet measured on
    /// production workloads. Body-matching values are the current fixed engine budgets.
    fn default() -> Self {
        ObjectLimits {
            decoded_bytes: 128 * MIB,
            member_bytes: 8 * MIB,
            max_depth: 3,
            max_entries: 10_000,
            ratio: RatioLimit { max_ratio: 1000, after_bytes: 16 * MIB },
            decoder_alloc_bytes: 8 * MIB,
            decode_cpu_ms: 10_000,
            match_work: crate::signatures::body::WORK_BUDGET,
            match_hits: crate::signatures::body::HIT_BUDGET as u64,
            hole: Some(HoleLimit { base: HoleBudget::DEFAULT_BASE, factor: HoleBudget::DEFAULT_FACTOR }),
            yara_timeout_s: 30,
            stall_timeout_s: None,
        }
    }
}

/// What follows when a YARA-X scan ended at its clock limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YaraLimit {
    /// The scan used the time that the file may have: `yara_timeout`.
    Spent,
    /// The scan got too little of the CPU. Once more, with this clock limit.
    Again(Duration),
    /// Too little of the CPU again, or no time left for another try: `stalled_timeout`.
    Stalled,
}

impl LimitPolicy {
    /// YARA-X has a clock limit only, so on a busy server a harmless file can reach it without having used its time. `cpu` is
    /// the CPU time of the scan that ended there, `left` the time until the deadline of the job. A file gets one more try. Its
    /// clock limit grows with what the first try lacked, at most to ten times the limit, so a file that is made to be slow
    /// gains little. Unknown CPU time counts as used.
    pub fn after_yara_limit(&self, cpu: Option<Duration>, first: bool, left: Option<Duration>) -> YaraLimit {
        let limit = self.yara_timeout();
        // YARA-X counts in ticks of one second, and the first one can come early.
        let used = (limit * 9 / 10).min(limit.saturating_sub(Duration::from_secs(1))).max(limit / 2);
        let Some(cpu) = cpu.filter(|c| *c < used) else { return YaraLimit::Spent };
        if !first {
            return YaraLimit::Stalled;
        }
        let times = (2 * limit.as_millis() / cpu.as_millis().max(1)).clamp(2, 10);
        let next = limit * u32::try_from(times).unwrap_or(10);
        match left {
            Some(left) if left < limit => YaraLimit::Stalled,
            left => YaraLimit::Again(left.map_or(next, |l| l.min(next))),
        }
    }

    /// The policy that today's configuration expresses: body limit, YARA timeout and hole
    /// budget from `scan.*`; Standard profile; decoder limits at their defaults (no
    /// decoder runs yet); the job deadline from `scan.max_duration_s` (0 = none).
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        let s = &cfg.scan;
        LimitPolicy {
            version: LIMIT_POLICY_VERSION,
            coverage: CoveragePolicy { max_body_size: s.max_body_size, profile: AnalysisProfile::Standard },
            object: ObjectLimits {
                yara_timeout_s: s.yara_timeout_s,
                hole: s.sparse_hole_base.bytes().map(|base| HoleLimit { base, factor: s.sparse_hole_factor }),
                ..ObjectLimits::default()
            },
            job: JobLimits { decoded_bytes: None, entries: None, max_duration_s: (s.max_duration_s > 0).then_some(s.max_duration_s) },
        }
    }

    pub fn yara_timeout(&self) -> Duration {
        Duration::from_secs(self.object.yara_timeout_s)
    }

    pub fn hole_budget(&self) -> Option<HoleBudget> {
        self.object.hole.map(HoleBudget::from)
    }

    /// Deterministic one-line form of the whole policy: `lp<version>;key=value;...` with
    /// keys in a fixed order and `none` for an absent value. Recorded with the job.
    pub fn canonical(&self) -> String {
        fn o(v: Option<u64>) -> String {
            v.map_or_else(|| "none".to_string(), |n| n.to_string())
        }
        let (c, b, j) = (&self.coverage, &self.object, &self.job);
        let hole = b.hole.map_or_else(|| "none".to_string(), |h| format!("{}+{}x", h.base, h.factor));
        format!(
            "lp{};max_body={};profile={};decoded={};member={};depth={};entries={};ratio={}@{};alloc={};decode_cpu_ms={};\
             match_work={};match_hits={};hole={};yara_timeout_s={};stall_timeout_s={};job_decoded={};job_entries={};max_duration_s={}",
            self.version,
            c.max_body_size,
            c.profile.as_str(),
            b.decoded_bytes,
            b.member_bytes,
            b.max_depth,
            b.max_entries,
            b.ratio.max_ratio,
            b.ratio.after_bytes,
            b.decoder_alloc_bytes,
            b.decode_cpu_ms,
            b.match_work,
            b.match_hits,
            hole,
            b.yara_timeout_s,
            o(b.stall_timeout_s),
            o(j.decoded_bytes),
            o(j.entries),
            o(j.max_duration_s),
        )
    }

    /// The part of the policy that belongs to the result cache identity: only what changes
    /// a COMPLETE (or NOT_UNPACKED) result. Security limits, timeouts and job limits are not
    /// in it: hitting one makes a result PARTIAL, and PARTIAL is never cached. Worker count,
    /// rates and throttling are not in the policy at all. For the Standard profile the form
    /// is exactly the body-limit component the cache has always used, so valid cached
    /// results stay valid.
    pub fn cache_identity(&self) -> String {
        match self.coverage.profile {
            AnalysisProfile::Standard => format!("max_body={}", self.coverage.max_body_size),
            p => format!("max_body={};profile={}", self.coverage.max_body_size, p.as_str()),
        }
    }
}

impl AnalysisProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            AnalysisProfile::Standard => "standard",
            AnalysisProfile::Deep => "deep",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteLimit, Config};

    #[test]
    fn a_second_yara_scan_stays_within_the_time_that_is_left() {
        let s = Duration::from_secs;
        let p = |limit| {
            let mut p = LimitPolicy::from_config(&Config::default());
            p.object.yara_timeout_s = limit;
            p
        };
        let first = |limit, cpu_ms, left| p(limit).after_yara_limit(Some(Duration::from_millis(cpu_ms)), true, left);
        assert_eq!(first(30, 0, None), YaraLimit::Again(s(300)), "at most ten times the limit");
        assert_eq!(first(30, 3000, Some(s(100))), YaraLimit::Again(s(100)));
        assert_eq!(first(30, 3000, Some(s(29))), YaraLimit::Stalled);
        assert_eq!((first(30, 26_900, None), first(30, 27_000, None)), (YaraLimit::Again(s(60)), YaraLimit::Spent));
        // A limit of one second: the first tick can come at once.
        assert_eq!((first(1, 400, None), first(1, 500, None)), (YaraLimit::Again(s(5)), YaraLimit::Spent));
    }

    #[test]
    fn canonical_form_is_stable() {
        let p = LimitPolicy::from_config(&Config::default());
        // Golden value: a change here changes recorded policies; bump LIMIT_POLICY_VERSION
        // if the meaning of a field changes.
        assert_eq!(
            p.canonical(),
            "lp1;max_body=8388608;profile=standard;decoded=134217728;member=8388608;depth=3;entries=10000;\
             ratio=1000@16777216;alloc=8388608;decode_cpu_ms=10000;match_work=50000000;match_hits=20000000;\
             hole=1073741824+4x;yara_timeout_s=30;stall_timeout_s=none;job_decoded=none;job_entries=none;max_duration_s=none"
        );
        assert_eq!(p.canonical(), LimitPolicy::from_config(&Config::default()).canonical(), "deterministic");
    }

    #[test]
    fn json_shape_is_stable() {
        let p = LimitPolicy::from_config(&Config::default());
        let v = serde_json::to_value(&p).ok();
        let keys = |v: &serde_json::Value| {
            let mut k = v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
            k.sort();
            k
        };
        let v = v.unwrap_or_default();
        assert_eq!(keys(&v), ["coverage", "job", "object", "version"]);
        assert_eq!(v["coverage"], serde_json::json!({"max_body_size": 8388608, "profile": "standard"}));
        assert_eq!(v["object"]["hole"], serde_json::json!({"base": 1073741824u64, "factor": 4}));
        assert_eq!(v["object"]["stall_timeout_s"], serde_json::Value::Null);
        assert_eq!(v["job"], serde_json::json!({"decoded_bytes": null, "entries": null, "max_duration_s": null}));
        let s1 = serde_json::to_string(&p).unwrap_or_default();
        let s2 = serde_json::to_string(&p.clone()).unwrap_or_default();
        assert_eq!(s1, s2);
    }

    #[test]
    fn config_values_flow_into_the_policy() {
        let mut cfg = Config::default();
        cfg.scan.max_body_size = 4096;
        cfg.scan.yara_timeout_s = 5;
        cfg.scan.sparse_hole_base = ByteLimit::Unlimited;
        let p = LimitPolicy::from_config(&cfg);
        assert_eq!(p.coverage.max_body_size, 4096);
        assert_eq!(p.yara_timeout(), Duration::from_secs(5));
        assert_eq!(p.hole_budget(), None);
        assert!(p.canonical().contains(";hole=none;"));
        assert_eq!(p.job.max_duration_s, None, "0 is no limit, not a limit of zero");
        cfg.scan.max_duration_s = 90;
        assert_eq!(LimitPolicy::from_config(&cfg).job.max_duration_s, Some(90));
        cfg.scan.sparse_hole_base = ByteLimit::Bytes(10);
        cfg.scan.sparse_hole_factor = 2;
        assert_eq!(LimitPolicy::from_config(&cfg).hole_budget(), Some(HoleBudget { base: 10, factor: 2 }));
    }

    #[test]
    fn cache_identity_ignores_everything_but_coverage() {
        let base = LimitPolicy::from_config(&Config::default());
        assert_eq!(base.cache_identity(), "max_body=8388608", "the component the cache has always used");
        let mut other = base.clone();
        other.object.yara_timeout_s = 1;
        other.object.stall_timeout_s = Some(1);
        other.object.decoded_bytes = 1;
        other.object.hole = None;
        other.job.max_duration_s = Some(1);
        assert_eq!(other.cache_identity(), base.cache_identity(), "limits that only ever produce PARTIAL");
        other.coverage.max_body_size = 1;
        assert_ne!(other.cache_identity(), base.cache_identity());
        let mut deep = base.clone();
        deep.coverage.profile = AnalysisProfile::Deep;
        assert_ne!(deep.cache_identity(), base.cache_identity());
    }
}
