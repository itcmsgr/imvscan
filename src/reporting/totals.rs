// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Every number of a scan report that covers all files, added up result by result
// Implements: ADR-021, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — totals during the scan, with tests
// =============================================================================
//! The numbers of a scan report that cover all files. A result is added as soon as the scan has it,
//! in any order, so that it need not stay in memory for them. Lists of the first paths are bounded and
//! do not depend on that order.

use std::collections::BTreeMap;

use super::{
    COVERAGE_PATHS_MAX, Counts, DETECTION_COMPLETE, DETECTION_NOT_UNPACKED, DETECTION_PARTIAL, DetectionCoverage, ExcludedPath, Metrics,
    SCOPE_COMPLETE, SCOPE_COMPLETE_WITHIN_POLICY, SCOPE_INCOMPLETE, ScopeCoverage, Timing, label, reason_key, zero_incomplete_by_reason,
};
use crate::model::{CacheUse, Coverage, DetectionStatus, Disposition, FileResult, Verdict};

/// The entries with the smallest paths, at most [`COVERAGE_PATHS_MAX`], and whether there were more. Entries that are
/// added as `last` come after all others and are the first to be left out.
#[derive(Debug)]
struct First<T> {
    /// Key: the order of the results in a report; the number keeps equal paths apart.
    entries: BTreeMap<(bool, String, Vec<u8>, u64), T>,
    added: u64,
}

impl<T> First<T> {
    fn new() -> Self {
        First { entries: BTreeMap::new(), added: 0 }
    }

    fn add(&mut self, f: &FileResult, last: bool, entry: impl FnOnce() -> T) {
        self.added += 1;
        let full = self.entries.len() >= COVERAGE_PATHS_MAX;
        if full
            && self
                .entries
                .last_key_value()
                .is_some_and(|((l, p, b, _), _)| (last, f.path.as_str(), f.path_bytes.as_slice()) >= (*l, p.as_str(), b.as_slice()))
        {
            return;
        }
        self.entries.insert((last, f.path.clone(), f.path_bytes.clone(), self.added), entry());
        if full {
            self.entries.pop_last();
        }
    }

    fn list(self) -> (Vec<T>, bool) {
        let more = self.added > self.entries.len() as u64;
        (self.entries.into_values().collect(), more)
    }
}

/// See the module documentation.
#[derive(Debug)]
pub struct Totals {
    counts: Counts,
    suspicious: u64,
    excluded_by_reason: BTreeMap<String, u64>,
    excluded: First<ExcludedPath>,
    partial: u64,
    partial_by_reason: BTreeMap<String, u64>,
    containers_by_format: BTreeMap<String, u64>,
    containers: First<String>,
    corpus: u64,
    read: u64,
    inspected: crate::model::Inspected,
}

impl Default for Totals {
    fn default() -> Self {
        Totals {
            counts: Counts { incomplete_by_reason: zero_incomplete_by_reason(), ..Default::default() },
            suspicious: 0,
            excluded_by_reason: BTreeMap::new(),
            excluded: First::new(),
            partial: 0,
            partial_by_reason: BTreeMap::new(),
            containers_by_format: BTreeMap::new(),
            containers: First::new(),
            corpus: 0,
            read: 0,
            inspected: Default::default(),
        }
    }
}

impl Totals {
    /// The totals of results that are all there.
    pub fn of(files: &[FileResult]) -> Self {
        let mut t = Totals::default();
        files.iter().for_each(|f| t.add(f));
        t
    }

    pub fn add(&mut self, f: &FileResult) {
        self.count(f);
        self.cover(f);
        if f.disposition != Disposition::Skipped {
            self.corpus += f.size;
        }
        self.read += f.bytes_read;
        self.inspected.hash += f.inspected.hash;
        self.inspected.pattern += f.inspected.pattern;
        self.inspected.yara += f.inspected.yara;
        self.inspected.hole_zeros += f.inspected.hole_zeros;
    }

    fn count(&mut self, f: &FileResult) {
        let c = &mut self.counts;
        c.files_discovered += 1;
        match f.disposition {
            Disposition::Scanned => c.files_scanned += 1,
            Disposition::Skipped => c.files_skipped += 1,
            Disposition::Error => c.files_error += 1,
        }
        if f.is_incomplete() {
            c.files_incomplete += 1;
            let mut keys: Vec<&'static str> = f.reasons.iter().filter_map(|r| r.incomplete_key()).collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                *c.incomplete_by_reason.entry(k.to_string()).or_default() += 1;
            }
        }
        let status = &mut c.detection_status;
        match f.detection_status() {
            DetectionStatus::Detected => status.detected += 1,
            DetectionStatus::Suspicious => self.suspicious += 1,
            DetectionStatus::TestFile => status.test_file += 1,
            DetectionStatus::NoDetection => status.no_detection += 1,
            DetectionStatus::NotScanned => status.not_scanned += 1,
            DetectionStatus::Error => status.error += 1,
        }
        if f.verdict == Verdict::Detected {
            c.files_detected += 1;
        }
        c.files_test += u64::from(f.test_file.is_some());
        match f.cache {
            CacheUse::Hit => c.files_cache_hit += 1,
            CacheUse::HashReevaluated => c.files_hash_reevaluated += 1,
            CacheUse::None => {}
        }
        c.other_findings.add(f);
        c.findings += f.findings.len() as u64;
        for x in &f.findings {
            *c.detections_by_provider.entry(x.provider.clone()).or_default() += 1;
        }
        *c.by_verdict.entry(label(&f.verdict)).or_default() += 1;
        *c.by_coverage.entry(label(&f.coverage)).or_default() += 1;
        for r in &f.reasons {
            *c.by_reason.entry(reason_key(r)).or_default() += 1;
        }
    }

    fn cover(&mut self, f: &FileResult) {
        match f.disposition {
            Disposition::Error => {}
            Disposition::Skipped => {
                // A skip is a policy exclusion by construction; its reason names the policy.
                let reason = f.reasons.iter().find(|r| r.is_policy_exclusion()).map(reason_key).unwrap_or_else(|| "policy".into());
                self.excluded.add(f, false, || ExcludedPath { path: f.path.clone(), path_hex: f.path_hex.clone(), reason: reason.clone() });
                *self.excluded_by_reason.entry(reason).or_default() += 1;
            }
            Disposition::Scanned => {
                if f.coverage == Coverage::Partial {
                    self.partial += 1;
                    for r in f.reasons.iter().filter(|r| r.counts_as_incomplete()) {
                        *self.partial_by_reason.entry(reason_key(r)).or_default() += 1;
                    }
                }
                if let Some(format) = f.container_format() {
                    *self.containers_by_format.entry(format.to_string()).or_default() += 1;
                    self.containers.add(f, crate::engine::container::is_font(format), || f.path.clone());
                }
            }
        }
    }

    pub fn metrics(&self, t: Timing) -> Metrics {
        let secs = (t.scan_ms as f64 / 1000.0).max(1e-3);
        Metrics {
            corpus_bytes: self.corpus,
            bytes_read: self.read,
            bytes_not_read: self.corpus.saturating_sub(self.read),
            bytes_inspected_hash: self.inspected.hash,
            bytes_inspected_pattern: self.inspected.pattern,
            bytes_inspected_yara: self.inspected.yara,
            bytes_hole_zeros: self.inspected.hole_zeros,
            load_ms: t.load_ms,
            scan_ms: t.scan_ms,
            wall_ms: t.wall_ms,
            cpu_time_ms: crate::platform::cpu_time_ms(),
            peak_rss_bytes: crate::platform::peak_rss_bytes(),
            files_scanned_per_sec: self.counts.files_scanned as f64 / secs,
            effective_mib_per_sec: self.corpus as f64 / 1_048_576.0 / secs,
            read_mib_per_sec: self.read as f64 / 1_048_576.0 / secs,
        }
    }

    /// The counts and both coverages. `analysed`: the PHP analysis was on; otherwise the number of
    /// suspicious files is not known. `interrupted`: the scan did not reach every file.
    pub fn finish(mut self, analysed: bool, interrupted: bool) -> (Counts, ScopeCoverage, DetectionCoverage) {
        self.counts.files_suspicious = (analysed || self.suspicious > 0).then_some(self.suspicious);
        self.counts.detection_status.suspicious = self.counts.files_suspicious;
        let failed = self.counts.files_error;
        let policy_excluded = self.excluded.added;
        let (policy_excluded_paths, policy_excluded_paths_truncated) = self.excluded.list();
        let scope = ScopeCoverage {
            coverage: if failed > 0 || interrupted {
                SCOPE_INCOMPLETE
            } else if policy_excluded > 0 {
                SCOPE_COMPLETE_WITHIN_POLICY
            } else {
                SCOPE_COMPLETE
            },
            policy_excluded,
            policy_excluded_by_reason: self.excluded_by_reason,
            policy_excluded_paths,
            policy_excluded_paths_truncated,
            failed,
            interrupted,
        };
        let containers_not_unpacked = self.containers.added;
        let (container_paths, container_paths_truncated) = self.containers.list();
        let detection = DetectionCoverage {
            coverage: if self.partial > 0 {
                DETECTION_PARTIAL
            } else if containers_not_unpacked > 0 {
                DETECTION_NOT_UNPACKED
            } else {
                DETECTION_COMPLETE
            },
            files_partial: self.partial,
            by_reason: self.partial_by_reason,
            containers_not_unpacked,
            containers_by_format: self.containers_by_format,
            container_paths,
            container_paths_truncated,
            providers_not_used: Vec::new(),
        };
        (self.counts, scope, detection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Reason;

    /// The lists have the smallest paths in path order, whatever the order of the results is.
    #[test]
    fn the_first_paths_do_not_depend_on_the_order_of_the_results() {
        let n = COVERAGE_PATHS_MAX + 40;
        let file = |i: usize| {
            let path = format!("/s/{i:04}");
            let mut f = if i.is_multiple_of(2) {
                FileResult::new(path.clone(), false, 1, Disposition::Skipped, vec![Reason::OwnRuleFile], vec![], false, 0)
            } else {
                FileResult::new(
                    path.clone(),
                    false,
                    1,
                    Disposition::Scanned,
                    vec![Reason::ContainerNotUnpacked("zip".into())],
                    vec![],
                    false,
                    1,
                )
            };
            f.set_path(path.as_bytes());
            f
        };
        let sorted: Vec<_> = (0..2 * n).map(file).collect();
        let mixed: Vec<_> = (0..2 * n).map(|i| file((i * 7919 + 13) % (2 * n))).collect();
        let text = |v: &[FileResult]| {
            let (c, s, d) = Totals::of(v).finish(true, false);
            serde_json::to_string(&(&c, &s, &d)).unwrap()
        };
        assert_eq!(text(&sorted), text(&mixed));
        let (c, s, d) = Totals::of(&mixed).finish(true, false);
        assert_eq!((c.files_discovered, s.policy_excluded, d.containers_not_unpacked), (2 * n as u64, n as u64, n as u64));
        assert!(s.policy_excluded_paths_truncated && d.container_paths_truncated);
        let want: Vec<_> = (0..COVERAGE_PATHS_MAX).map(|i| format!("/s/{:04}", 2 * i)).collect();
        assert_eq!(s.policy_excluded_paths.iter().map(|p| p.path.clone()).collect::<Vec<_>>(), want);
        assert_eq!(d.container_paths.len(), COVERAGE_PATHS_MAX);
        assert_eq!((d.container_paths[0].as_str(), d.container_paths[99].as_str()), ("/s/0001", "/s/0199"));
        // Exactly as many as fit: nothing is left out.
        let (_, s, _) = Totals::of(&sorted[..2 * COVERAGE_PATHS_MAX]).finish(true, false);
        assert!(!s.policy_excluded_paths_truncated && s.policy_excluded_paths.len() == COVERAGE_PATHS_MAX);
    }

    /// Fonts do not push an archive out of the list, whatever their number, their paths and the order.
    #[test]
    fn fonts_come_last_in_the_list_of_containers() {
        let file = |path: &str, format: &str| {
            let reasons = vec![Reason::ContainerNotUnpacked(format.into())];
            let mut f = FileResult::new(path.into(), false, 1, Disposition::Scanned, reasons, vec![], false, 1);
            f.set_path(path.as_bytes());
            f
        };
        let mut all: Vec<_> = (0..COVERAGE_PATHS_MAX + 5).map(|i| file(&format!("/a/{i:04}.woff2"), "woff2")).collect();
        all.push(file("/z/b.zip", "zip"));
        all.insert(0, file("/z/a.pdf", "pdf"));
        for order in 0..2 {
            let (_, _, d) = Totals::of(&all).finish(true, false);
            assert_eq!((d.containers_not_unpacked, d.container_paths.len()), (all.len() as u64, COVERAGE_PATHS_MAX), "{order}");
            assert!(d.container_paths_truncated);
            assert_eq!(d.container_paths[..3], ["/z/a.pdf", "/z/b.zip", "/a/0000.woff2"], "{order}");
            all.reverse();
        }
    }
}
