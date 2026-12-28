// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: normalised text and HTML views (bounds, alphabet, no panic)
// Implements: SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: the normalised views of hostile file content.
//! Properties: no panic; a view is never longer than the content; it has no capital letter, no
//! control character and no two spaces in a row; a text view is its own text view; all views
//! together stay within the work budget of the content.
#![no_main]

use imvscan::governor::Stop;
use imvscan::signatures::normalize::{Tags, Work, has_view, html, looks_like_html, text};
use libfuzzer_sys::fuzz_target;

fn check(raw: &[u8], view: &[u8]) {
    assert!(view.len() <= raw.len());
    assert!(!view.iter().any(|b| b.is_ascii_uppercase() || b.is_ascii_control()));
    assert!(!view.windows(2).any(|w| w == b"  "));
}

fuzz_target!(|data: &[u8]| {
    let mut work = Work::new(data.len(), Stop::default());
    has_view(data, &mut work).unwrap();
    looks_like_html(data, &mut work).unwrap();
    let (mut view, mut again) = (Vec::new(), Vec::new());
    for tags in [Tags::Keep, Tags::Remove] {
        html(data, tags, &mut view, &mut work).unwrap();
        check(data, &view);
    }
    text(data, &mut view, &mut work).unwrap();
    check(data, &view);
    text(&view, &mut again, &mut Work::new(view.len(), Stop::default())).unwrap();
    assert_eq!(view, again);
});
