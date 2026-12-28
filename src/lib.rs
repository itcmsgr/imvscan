// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Crate root: module map of the read-only, report-only, offline scanner library
// Implements: ADR-002
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — crate structure
// =============================================================================
//! iMVScan — Intelligent Malware & Virus Scanner (offline, report-only malware scanner for Linux).
//!
//! Read-only, report-only, offline. No code path in this crate writes to a
//! scanned tree, opens a network socket or executes external programs.

pub mod config;
pub mod engine;
pub mod feeds;
pub mod filesystem;
pub mod generation;
pub mod governor;
pub mod intel;
pub mod maintenance;
pub mod metrics;
pub mod model;
pub mod platform;
pub mod reporting;
pub mod ruleset;
pub mod scanjob;
pub mod selftest;
pub mod signatures;
pub mod state;

// One helper for the tests and for `selftest`, which uses a part of it.
#[allow(dead_code)]
#[path = "../tests/support/private_dir.rs"]
mod private_dir;
