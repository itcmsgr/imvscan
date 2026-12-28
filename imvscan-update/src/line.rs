// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: One download at a time, and none while the server is overloaded
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — downloads one at a time and under load
// =============================================================================
//! Before a request to a provider: one download at a time on this server, whoever the provider is, and with the preset `auto` none
//! while programs stand still because of the memory or the disks. A download that cannot wait any longer starts all the same.
//! What a provider permits is decided elsewhere and is never loosened here.

use std::fs::File;
use std::time::{Duration, Instant};

use imvscan::config::Config;
use imvscan::feeds::download;
use imvscan::governor::{Preset, heavy};
use imvscan::platform::failure::fault_error;
use imvscan::platform::paths::Paths;

use crate::output::say;

/// Rules of this age are fetched also from an overloaded server.
pub const OLD_DAYS: i64 = 7;
/// The same in the last days of a licence.
pub const LAST_DAYS: i64 = 3;

pub struct Line<'a> {
    p: &'a Paths,
    cfg: &'a Config,
    /// What is left of the time that one run waits for a calmer server.
    left: Duration,
}

impl<'a> Line<'a> {
    pub fn new(p: &'a Paths, cfg: &'a Config) -> Self {
        Line { p, cfg, left: if fault_error("pressure") { Duration::from_secs(1) } else { heavy::wait() } }
    }

    /// The right to download until the file is dropped. `now`: why the download cannot wait for a calmer server, if so.
    pub fn turn(&mut self, now: impl FnOnce() -> Option<String>) -> Result<File, String> {
        self.calm(now)?;
        let from = Instant::now();
        let mut said = false;
        loop {
            if let Some(f) = download::turn(self.p).map_err(|e| e.0)? {
                return Ok(f);
            }
            if from.elapsed() >= heavy::wait() {
                return Err("another download of iMVScan is still running".into());
            }
            if !said {
                said = true;
                say(&format!("Waiting for another download of iMVScan to end, at most {} s ...", heavy::wait().as_secs()));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn calm(&mut self, now: impl FnOnce() -> Option<String>) -> Result<(), String> {
        if self.cfg.governor.preset == Preset::Manual {
            return Ok(());
        }
        let calm = |wait| heavy::calm(self.cfg, &self.p.feeds_state, wait);
        let Err(why) = calm(Duration::ZERO) else { return Ok(()) };
        if let Some(reason) = now() {
            say(&format!("The server is overloaded ({why}), but this download does not wait: {reason}."));
            return Ok(());
        }
        if !self.left.is_zero() {
            say(&format!("The server is overloaded ({why}). Waiting at most {} s before the download ...", self.left.as_secs()));
        }
        match calm(self.left) {
            Ok(waited) => {
                self.left = self.left.saturating_sub(waited);
                Ok(())
            }
            Err(why) => {
                self.left = Duration::ZERO;
                Err(format!("the server is overloaded ({why}); the next run tries again"))
            }
        }
    }
}
