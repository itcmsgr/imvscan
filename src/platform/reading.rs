// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Telemetry value state: known, unlimited, unknown, unsupported or error, with conservative combination rules
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reading state type, combination rules and unit tests
// =============================================================================
//! The state of one telemetry value (docs/design/contracts/BUDGET.md §8.1).
//!
//! Every value a probe reports is a [`Reading`]: `Known(value)`, `Unlimited`, `Unknown`,
//! `Unsupported` or `Error`. Only an explicit statement of the kernel ("max", "-1", the
//! v1 page-counter maximum, a controller that is not enabled) is `Unlimited`. A value that
//! cannot be read is never `Unlimited` and never a guess, and combining it with other
//! values can only make the result missing, never larger.

use serde::Serialize;

/// The state of one telemetry value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Reading<T> {
    /// Read and valid.
    Known(T),
    /// The kernel states that no limit applies. Only limits take this state.
    Unlimited,
    /// No value can be determined now, without an error: not visible from this process
    /// (a cgroup level outside its namespace), or not yet measurable (the first sample of
    /// an interval).
    Unknown,
    /// The kernel or layout does not provide the value (no PSI, no `MemAvailable`, a
    /// cgroup v2 file on v1, a filesystem without per-operation statistics).
    Unsupported,
    /// The source exists but could not be read or parsed (permission, oversized,
    /// malformed, inconsistent).
    Error,
}

impl<T> Reading<T> {
    pub fn known(&self) -> Option<&T> {
        match self {
            Reading::Known(v) => Some(v),
            _ => None,
        }
    }

    pub fn into_known(self) -> Option<T> {
        match self {
            Reading::Known(v) => Some(v),
            _ => None,
        }
    }

    pub fn is_known(&self) -> bool {
        matches!(self, Reading::Known(_))
    }

    /// `Unknown`, `Unsupported` or `Error`: no value and no statement of "no limit".
    pub fn is_missing(&self) -> bool {
        matches!(self, Reading::Unknown | Reading::Unsupported | Reading::Error)
    }

    /// The state name used in the contract and in `Sample::missing`.
    pub fn state(&self) -> &'static str {
        match self {
            Reading::Known(_) => "known",
            Reading::Unlimited => "unlimited",
            Reading::Unknown => "unknown",
            Reading::Unsupported => "unsupported",
            Reading::Error => "error",
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Reading<U> {
        self.and_then(|v| Reading::Known(f(v)))
    }

    pub fn and_then<U>(self, f: impl FnOnce(T) -> Reading<U>) -> Reading<U> {
        match self {
            Reading::Known(v) => f(v),
            Reading::Unlimited => Reading::Unlimited,
            Reading::Unknown => Reading::Unknown,
            Reading::Unsupported => Reading::Unsupported,
            Reading::Error => Reading::Error,
        }
    }

    pub fn as_ref(&self) -> Reading<&T> {
        match self {
            Reading::Known(v) => Reading::Known(v),
            Reading::Unlimited => Reading::Unlimited,
            Reading::Unknown => Reading::Unknown,
            Reading::Unsupported => Reading::Unsupported,
            Reading::Error => Reading::Error,
        }
    }

    /// A parse result: `Some` is known, `None` is an error (the source was read).
    pub fn parsed(v: Option<T>) -> Self {
        v.map_or(Reading::Error, Reading::Known)
    }

    /// The state of a source that could not be read: absent (`ENOENT`) or refused by the
    /// kernel as not supported (`EOPNOTSUPP`, e.g. PSI disabled at boot) is `Unsupported`;
    /// anything else (permission, oversized, not UTF-8, a directory) is `Error`.
    pub fn from_io_error(e: &std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound || rustix::io::Errno::from_io_error(e) == Some(rustix::io::Errno::OPNOTSUPP) {
            Reading::Unsupported
        } else {
            Reading::Error
        }
    }

    /// Severity of a missing state: the state kept when missing values are combined.
    fn severity(&self) -> u8 {
        match self {
            Reading::Error => 3,
            Reading::Unknown => 2,
            Reading::Unsupported => 1,
            Reading::Known(_) | Reading::Unlimited => 0,
        }
    }

    /// The more severe of two missing states (`Error` > `Unknown` > `Unsupported`), as a
    /// reading of any type; `None` if neither is missing.
    pub fn worst_missing<U, V>(a: &Reading<U>, b: &Reading<V>) -> Option<Reading<T>> {
        let s = a.severity().max(b.severity());
        match s {
            3 => Some(Reading::Error),
            2 => Some(Reading::Unknown),
            1 => Some(Reading::Unsupported),
            _ => None,
        }
    }

    /// Combine two values into a derived one (a sum, a ratio). Both known: `f`; any missing:
    /// the more severe missing state; otherwise (an unlimited input) unlimited.
    pub fn zip_with<U, V>(self, other: Reading<U>, f: impl FnOnce(T, U) -> V) -> Reading<V> {
        if let Some(m) = Reading::<V>::worst_missing(&self, &other) {
            return m;
        }
        match (self, other) {
            (Reading::Known(a), Reading::Known(b)) => Reading::Known(f(a, b)),
            _ => Reading::Unlimited,
        }
    }
}

impl<T: Ord> Reading<T> {
    /// Two limits that both apply: the smaller binds. A missing limit makes the result
    /// missing (the more severe state): it can never be read as "no limit", and it can
    /// never be dropped in favour of the other, larger-or-equal, known limit.
    pub fn min_limit(self, other: Reading<T>) -> Reading<T> {
        if let Some(m) = Reading::<T>::worst_missing(&self, &other) {
            return m;
        }
        match (self, other) {
            (Reading::Known(a), Reading::Known(b)) => Reading::Known(a.min(b)),
            (Reading::Known(a), _) | (_, Reading::Known(a)) => Reading::Known(a),
            _ => Reading::Unlimited,
        }
    }
}

/// Whether `path` exists (without following a final symlink). A permission or other error
/// is `Error`, never "absent": probes test presence only through this function.
pub fn presence(path: &std::path::Path) -> Reading<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Reading::Known(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Reading::Known(false),
        Err(_) => Reading::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Reading<u64>; 5] = [Reading::Known(7), Reading::Unlimited, Reading::Unknown, Reading::Unsupported, Reading::Error];

    #[test]
    fn states_are_distinct_and_only_three_are_missing() {
        let names: Vec<_> = ALL.iter().map(|r| r.state()).collect();
        assert_eq!(names, ["known", "unlimited", "unknown", "unsupported", "error"]);
        let missing: Vec<_> = ALL.iter().map(|r| r.is_missing()).collect();
        assert_eq!(missing, [false, false, true, true, true]);
        assert_eq!(Reading::Known(7).known(), Some(&7));
        assert!(ALL[1..].iter().all(|r| r.known().is_none()), "only KNOWN has a value");
    }

    #[test]
    fn a_missing_limit_never_becomes_unlimited_or_larger() {
        for m in [Reading::Unknown, Reading::Unsupported, Reading::Error] {
            assert_eq!(m.min_limit(Reading::Unlimited), m);
            assert_eq!(Reading::Unlimited.min_limit(m), m);
            assert_eq!(m.min_limit(Reading::Known(5)), m, "the known limit is not the effective one");
            assert_eq!(Reading::Known(5).min_limit(m), m);
        }
        assert_eq!(Reading::Unknown.min_limit(Reading::<u64>::Error), Reading::Error, "error is the more severe");
        assert_eq!(Reading::Unsupported.min_limit(Reading::<u64>::Unknown), Reading::Unknown);
        assert_eq!(Reading::Known(5).min_limit(Reading::Known(3)), Reading::Known(3));
        assert_eq!(Reading::Known(5).min_limit(Reading::Unlimited), Reading::Known(5));
        assert_eq!(Reading::<u64>::Unlimited.min_limit(Reading::Unlimited), Reading::Unlimited);
    }

    #[test]
    fn derived_values_keep_the_worst_state() {
        assert_eq!(Reading::Known(2).zip_with(Reading::Known(3), |a: u64, b: u64| a + b), Reading::Known(5));
        assert_eq!(Reading::Known(2).zip_with(Reading::<u64>::Unknown, |a: u64, b| a + b), Reading::Unknown);
        assert_eq!(Reading::<u64>::Error.zip_with(Reading::<u64>::Unsupported, |a, b| a + b), Reading::Error);
        assert_eq!(Reading::Known(2).map(|v: u64| v * 2), Reading::Known(4));
        assert_eq!(Reading::<u64>::Unsupported.map(|v| v * 2), Reading::Unsupported);
        assert_eq!(Reading::<u64>::parsed(None), Reading::Error);
    }

    #[test]
    fn io_errors_map_to_unsupported_or_error() {
        let nf = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(Reading::<u8>::from_io_error(&nf), Reading::Unsupported);
        let op = std::io::Error::from_raw_os_error(rustix::io::Errno::OPNOTSUPP.raw_os_error());
        assert_eq!(Reading::<u8>::from_io_error(&op), Reading::Unsupported, "PSI disabled at boot");
        let perm = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(Reading::<u8>::from_io_error(&perm), Reading::Error);
        let big = std::io::Error::new(std::io::ErrorKind::InvalidData, "kernel file larger than the read cap");
        assert_eq!(Reading::<u8>::from_io_error(&big), Reading::Error);
    }

    #[test]
    fn presence_distinguishes_absent_from_unreadable() {
        assert_eq!(presence(std::path::Path::new("/")), Reading::Known(true));
        assert_eq!(presence(std::path::Path::new("/nonexistent-imvscan-presence")), Reading::Known(false));
        let long = "/".to_string() + &"a".repeat(5000);
        assert_eq!(presence(std::path::Path::new(&long)), Reading::Error, "ENAMETOOLONG is not 'absent'");
    }

    #[test]
    fn json_names_the_state() {
        assert_eq!(serde_json::to_value(Reading::Known(3u64)).ok(), Some(serde_json::json!({"state": "known", "value": 3})));
        assert_eq!(serde_json::to_value(Reading::<u64>::Unlimited).ok(), Some(serde_json::json!({"state": "unlimited"})));
        assert_eq!(serde_json::to_value(Reading::<u64>::Error).ok(), Some(serde_json::json!({"state": "error"})));
    }
}
