// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Shared fuzz helpers: scratch directories, byte-driven choices, prefix-index versus reference-automaton equivalence check
// Implements: SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz harness helpers
// =============================================================================
//! Shared helpers for the cargo-fuzz targets (nightly, scheduled/manual; never a required CI job).
//!
//! Every target asserts properties, not just "no panic": accounting reconciles (SEC-003),
//! the default matcher equals the reference matcher (collect, sort, verify), and loaders either
//! succeed or return an error (a panic is a defect, ADR-036).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use imvscan::signatures::body::{BodyBuilder, BodySet};

#[path = "../../tests/support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

/// Private scratch directory of the process (below TMPDIR), created once. A static is never dropped:
/// scripts/p3/fuzz.sh gives each target its own TMPDIR and removes it.
pub fn scratch() -> &'static Path {
    static DIR: OnceLock<PrivateDir> = OnceLock::new();
    DIR.get_or_init(|| PrivateDir::new("fuzz"))
}

/// A fresh empty subdirectory of the scratch dir.
pub fn fresh(name: &str) -> PathBuf {
    let d = scratch().join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("fresh dir");
    d
}

/// Byte-driven choice source (a tiny `arbitrary::Unstructured`).
pub struct Bytes<'a>(pub &'a [u8]);
impl Bytes<'_> {
    pub fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        let v = (self.byte() as usize) << 8 | self.byte() as usize;
        v % n
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Compare the default matcher (strongest-part anchoring, verify-on-hit) with the
/// reference (every part anchor collected, sorted, verified) on `buf`: identical
/// matching rule lists whenever the reference completes; the default never exceeds
/// the work budget where the reference completes and never loses a reference match.
pub fn assert_equivalent(prefix: &BodySet, reference: &BodySet, buf: &[u8]) {
    let (mut x, mut y) = (Vec::new(), Vec::new());
    let ra = prefix.matches(buf, &mut x);
    let rb = reference.matches(buf, &mut y);
    assert!(ra.is_ok() || rb.is_err(), "default exceeded the work budget where the reference completed");
    x.sort_unstable();
    y.sort_unstable();
    if rb.is_ok() {
        assert_eq!(x, y, "matching rules differ (default vs reference)");
    } else {
        assert!(y.iter().all(|r| x.binary_search(r).is_ok()), "default lost a reference match");
    }
    // One reused per-worker scratch across files gives the same result as a fresh one.
    let mut sc = imvscan::signatures::body::MatchScratch::default();
    let rev: Vec<u8> = buf.iter().rev().copied().collect();
    for input in [buf, &rev[..], &[][..], buf] {
        let (mut fresh, mut reused) = (Vec::new(), Vec::new());
        let rf = prefix.matches(input, &mut fresh).is_ok();
        let rr = prefix.matches_with(input, &mut reused, &mut sc).is_ok();
        assert_eq!((rf, fresh), (rr, reused), "reused scratch changed the result");
    }
}

/// Build the same signature list twice: (prefix index, reference automaton).
pub fn build_both(fill: impl Fn(&mut BodyBuilder)) -> (BodySet, BodySet) {
    let mut a = BodyBuilder::default();
    fill(&mut a);
    let mut b = BodyBuilder::default();
    fill(&mut b);
    (a.build().expect("prefix build"), b.build_reference().expect("reference build"))
}
