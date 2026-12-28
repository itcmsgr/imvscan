// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Internal-failure handling: panic hook records the defect and maps it to exit status 4; debug-only fault injection (panic, kill, delay)
// Implements: ADR-036, ADR-036a
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — panic-policy implementation and tests
// Assisted-by: Claude Code (Anthropic) — non-panicking fault injection for error paths
// =============================================================================
//! Unexpected internal failures (ADR-036).
//!
//! A panic is a defect. It is recorded by the hook (message + location, first
//! panic wins), the command is aborted without producing a report, and the
//! process exits with `EXIT_INTERNAL` (4). It is never mapped to a configuration
//! error and never to a scan result.

use std::sync::Mutex;

static LAST: Mutex<Option<String>> = Mutex::new(None);

pub fn install_hook() {
    std::panic::set_hook(Box::new(|info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "<non-string panic payload>".into());
        let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
        if let Ok(mut g) = LAST.lock()
            && g.is_none()
        {
            *g = Some(format!("{msg} (at {loc}, thread {thread})"));
        }
    }));
}

/// Used only when a panic has been positively classified as environmental.
pub fn forget_last_panic() {
    if let Ok(mut g) = LAST.lock() {
        *g = None;
    }
}

pub fn last_panic() -> String {
    LAST.lock().ok().and_then(|g| g.clone()).unwrap_or_else(|| "unknown".into())
}

/// Test-only fault injection: panics when `IMVSCAN_FAULT` names this point.
/// Debug builds only; compiled out of release builds.
#[cfg(debug_assertions)]
pub fn fault_point(name: &str) {
    match std::env::var("IMVSCAN_FAULT") {
        // An internal failure: the panic unwinds through the scan job (→ `failed`).
        Ok(v) if v == name => panic!("injected fault at {name}"),
        // A process that dies with no chance to record anything (power loss, OOM kill):
        // the scan record stays `running` and is later recovered as `interrupted`.
        Ok(v) if v.strip_prefix("kill:") == Some(name) => {
            let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
        }
        // Widen a race window (concurrency tests): pause here, then continue normally.
        Ok(v) if v.strip_prefix("delay:") == Some(name) => std::thread::sleep(std::time::Duration::from_millis(1500)),
        _ => {}
    }
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn fault_point(_: &str) {}

/// The same for `IMVSCAN_FAULT=late:<name>`, only when the job runs for some seconds: it has then saved what it found.
#[cfg(debug_assertions)]
pub fn fault_point_late(name: &str, runs_for: std::time::Duration) {
    if runs_for.as_millis() > 2500 && std::env::var("IMVSCAN_FAULT").is_ok_and(|v| v.strip_prefix("late:") == Some(name)) {
        panic!("injected late fault at {name}");
    }
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn fault_point_late(_: &str, _: std::time::Duration) {}

/// Test-only: free and total bytes of every file system, from `IMVSCAN_FAULT=space:FREE:TOTAL`, so that a
/// full disk can be tested without one. Debug builds only; always None in release.
#[cfg(debug_assertions)]
pub fn fault_space() -> Option<(u64, u64)> {
    let v = std::env::var("IMVSCAN_FAULT").ok()?;
    let (free, total) = v.strip_prefix("space:")?.split_once(':')?;
    Some((free.parse().ok()?, total.parse().ok()?))
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn fault_space() -> Option<(u64, u64)> {
    None
}

/// Another release key for tests of the whole program: `IMVSCAN_TEST_RELEASE_KEY` names a directory with
/// `fingerprint` and `release-key.asc`. Debug builds only: a release build trusts its own key alone.
#[cfg(debug_assertions)]
pub fn test_release_key() -> Option<(String, String)> {
    let dir = std::path::PathBuf::from(std::env::var_os("IMVSCAN_TEST_RELEASE_KEY")?);
    let read = |name: &str| super::read_regular_text(&dir.join(name), true, 64 << 10).ok();
    Some((read("fingerprint")?.trim().to_string(), read("release-key.asc")?))
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn test_release_key() -> Option<(String, String)> {
    None
}

/// Test-only: `IMVSCAN_TEST_CLOCK_AHEAD` sets the clock of [`super::wall_ns`] ahead by so many seconds (behind with a minus), so that a
/// file that a test has just made is as old as the test needs. The rule itself stays the same. Debug builds only; always 0 in release.
#[cfg(debug_assertions)]
pub fn test_clock_ahead() -> i64 {
    std::env::var("IMVSCAN_TEST_CLOCK_AHEAD").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn test_clock_ahead() -> i64 {
    0
}

/// Test-only fault injection without a panic: `true` when `IMVSCAN_FAULT` is `error:<name>`,
/// so the caller takes its ordinary error path. Debug builds only; always `false` in release.
#[cfg(debug_assertions)]
pub fn fault_error(name: &str) -> bool {
    std::env::var("IMVSCAN_FAULT").is_ok_and(|v| v.strip_prefix("error:") == Some(name))
}
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn fault_error(_: &str) -> bool {
    false
}
