// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Governor intent presets, administrator ceilings and the conservative fallback values
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — preset, ceiling and fallback types with unit tests
// =============================================================================
//! Intent presets and administrator ceilings (docs/design/contracts/BUDGET.md §2).
//!
//! `auto` is the default the product is built towards: the governor chooses workers, read
//! rates, admitted readers and elastic memory from measurements. `manual` is an operational
//! option: the administrator chooses the worker count. Ceilings are optional upper bounds
//! that apply under every preset; none of them is a default limit.

use serde::Serialize;

/// CPU nice value of a scan that makes way for other programs. The one place for it: lab tests compare 10 and 19.
pub const YIELDING_NICE: i8 = 10;

/// The best-effort level that the kernel itself gives to the I/O of a process with this nice value.
const fn io_level(nice: i8) -> u8 {
    ((nice + 20) / 5) as u8
}

/// Intent preset. [`Preset::Manual`] and [`Preset::Auto`] can be used; the others are
/// accepted names whose controller lands later and are refused with an explicit error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// Use the capacity the workload can actually use; protect the host (target default).
    Auto,
    /// Bias toward service latency: larger reserve, slower increase.
    Production,
    /// Lowest share; lowest weight among concurrent jobs.
    Background,
    /// Finish sooner within the safety limits; highest weight among concurrent jobs.
    Completion,
    /// Administrator-chosen values only; no adaptation.
    #[default]
    Manual,
}

impl Preset {
    pub const ALL: [Preset; 5] = [Preset::Auto, Preset::Production, Preset::Background, Preset::Completion, Preset::Manual];

    pub fn as_str(self) -> &'static str {
        match self {
            Preset::Auto => "auto",
            Preset::Production => "production",
            Preset::Background => "background",
            Preset::Completion => "completion",
            Preset::Manual => "manual",
        }
    }

    /// Whether this build can run a job under the preset.
    pub fn is_implemented(self) -> bool {
        matches!(self, Preset::Manual | Preset::Auto)
    }

    /// Initial CPU nice value and I/O scheduling class of a job under this preset. They
    /// express the administrator's intent; the governor may change the allocation during
    /// the job (BUDGET.md §2). `None` = leave the process as it was started; that is the
    /// behaviour of `manual`. Initial, experimental values; they are not permanent
    /// restrictions. The best-effort level is the kernel's default for the nice value
    /// (`(nice + 20) / 5`).
    pub fn scheduling(self) -> Option<Scheduling> {
        match self {
            Preset::Auto | Preset::Production => {
                Some(Scheduling { nice: YIELDING_NICE, io_class: IoClass::BestEffort(io_level(YIELDING_NICE)) })
            }
            Preset::Background => Some(Scheduling { nice: 19, io_class: IoClass::Idle }),
            Preset::Completion => Some(Scheduling { nice: 0, io_class: IoClass::BestEffort(4) }),
            Preset::Manual => None,
        }
    }
}

impl std::str::FromStr for Preset {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Preset::ALL.into_iter().find(|p| p.as_str() == s).ok_or_else(|| format!("unknown governor preset '{s}'"))
    }
}

/// Initial process scheduling of a job, from its preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Scheduling {
    /// CPU nice value (-20..=19).
    pub nice: i8,
    pub io_class: IoClass,
}

/// Linux I/O scheduling class (ioprio).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IoClass {
    BestEffort(u8),
    Idle,
}

/// Administrator ceilings: upper bounds the governor never crosses under any preset.
/// `None` = no administrator ceiling (the governor's own computation still applies).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Ceilings {
    /// Memory ceiling A in MiB (`limits.memory_budget_mib`; 0 in the configuration = none).
    pub memory_mib: Option<u64>,
    /// Maximum worker threads of one job.
    pub workers: Option<usize>,
    /// Maximum reading jobs admitted per device group and on the host.
    pub max_readers: Option<u32>,
    /// Most bytes per second from the disks for this process (`governor.max_read_mib_per_second`; 0 = none).
    pub read_rate_bytes_per_s: Option<u64>,
    /// Maximum concurrent feed downloads.
    pub download_concurrency: Option<u32>,
    /// Maximum feed download rate, bytes per second.
    pub download_rate_bytes_per_s: Option<u64>,
}

impl Ceilings {
    /// The ceilings expressible with today's configuration: memory and reading.
    /// (`scan.workers` is the manual worker count, not a ceiling.)
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        let set = |n: u64| (n > 0).then_some(n);
        Ceilings {
            memory_mib: set(cfg.limits.memory_budget_mib),
            read_rate_bytes_per_s: set(cfg.governor.max_read_mib_per_second).map(|n| n.saturating_mul(1 << 20)),
            ..Ceilings::default()
        }
    }

    /// Whether a job that is estimated to need `bytes` stays within the memory ceiling, if any.
    pub fn admits_memory(&self, bytes: u64) -> bool {
        self.memory_mib.is_none_or(|mib| bytes <= mib.saturating_mul(1 << 20))
    }

    /// `want` bounded by the worker ceiling, if any.
    pub fn bound_workers(&self, want: usize) -> usize {
        self.workers.map_or(want, |c| want.min(c))
    }
}

/// Conservative values used when the governor cannot measure enough to decide (missing
/// telemetry, unsafe coordination). They are a fallback, never a ceiling and never the
/// default of the adaptive presets; initial values, to be confirmed by measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Fallback {
    pub workers: usize,
    /// Reading jobs per device group and on the host (serialization fallback).
    pub readers_per_group: u32,
    pub download_concurrency: u32,
}

pub const CONSERVATIVE_FALLBACK: Fallback = Fallback { workers: 2, readers_per_group: 1, download_concurrency: 1 };

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_names_round_trip_and_two_can_be_used() {
        for p in Preset::ALL {
            assert_eq!(p.as_str().parse::<Preset>(), Ok(p));
            assert_eq!(serde_json::to_value(p).ok(), Some(serde_json::Value::String(p.as_str().into())));
            assert_eq!(p.is_implemented(), matches!(p, Preset::Manual | Preset::Auto));
        }
        assert!("fast".parse::<Preset>().is_err());
        assert_eq!(Preset::Manual.scheduling(), None, "manual never changes process scheduling");
    }

    #[test]
    fn initial_scheduling_per_preset() {
        let s = |p: Preset| p.scheduling().map(|s| (s.nice, s.io_class));
        assert_eq!(s(Preset::Production), Some((YIELDING_NICE, IoClass::BestEffort(io_level(YIELDING_NICE)))));
        assert_eq!(s(Preset::Auto), s(Preset::Production), "auto starts like production");
        assert_eq!(s(Preset::Background), Some((19, IoClass::Idle)));
        assert_eq!(s(Preset::Completion), Some((0, IoClass::BestEffort(4))));
        for p in Preset::ALL {
            if let Some(x) = p.scheduling() {
                assert!((0..=19).contains(&x.nice), "never raises priority above the default");
                if let IoClass::BestEffort(l) = x.io_class {
                    assert_eq!(u32::from(l), (u32::try_from(x.nice).unwrap_or(0) + 20) / 5, "kernel default level for the nice value");
                }
            }
        }
    }

    #[test]
    fn ceilings_from_config_map_only_the_memory_ceiling() {
        let mut cfg = crate::config::Config::default();
        assert_eq!(Ceilings::from_config(&cfg), Ceilings::default(), "0 = no administrator ceiling");
        cfg.limits.memory_budget_mib = 768;
        cfg.scan.workers = 7;
        let c = Ceilings::from_config(&cfg);
        assert_eq!(c.memory_mib, Some(768));
        assert!(c.admits_memory(768 << 20) && !c.admits_memory((768 << 20) + 1) && Ceilings::default().admits_memory(u64::MAX));
        assert_eq!(c.workers, None, "scan.workers is the manual count, never a ceiling");
        assert_eq!(c.bound_workers(9), 9);
        assert_eq!(Ceilings { workers: Some(4), ..c }.bound_workers(9), 4);
    }
}
