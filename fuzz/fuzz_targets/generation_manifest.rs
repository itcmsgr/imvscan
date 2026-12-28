// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: generation manifest through the reader, the verification and the loader of the scanner
// Implements: SEC-009, SEC-003
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: `manifest.json` of a signature generation, with fixed rule files beside it.
//! Properties: no panic; a source that is accepted lies in the generation and has the recorded
//! digest; the accounting reconciles and never counts more active rules than were loaded.
#![no_main]

use std::sync::OnceLock;

use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/generation.rs"]
mod generation;
use generation::Generation;

fuzz_target!(|data: &[u8]| {
    static GENERATION: OnceLock<Generation> = OnceLock::new();
    GENERATION.get_or_init(|| Generation::new(&fresh("generation"))).accepts(data);
});
