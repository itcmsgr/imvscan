// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: analysis of hostile PHP code (bounded work, stable answer, no panic)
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
//! Fuzz target: the analysis of hostile PHP code.
//! Properties: no panic; the same answer twice; the work stays within its limit, which is linear in the
//! length; the lists stay within their limits; every line lies within the file; a stop is obeyed.
#![no_main]

use imvscan::intel::php::{LIMITS, Limit, Php, examine};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let code = [&b"<?php "[..], data].concat();
    for body in [data, &code] {
        let result = examine(body, &|| None);
        assert_eq!(result, examine(body, &|| None));
        if let Php::Found(f) = &result {
            assert!(f.limit != Some(Limit::Work) && f.observations.len() <= LIMITS.per_file);
            let lines = body.iter().filter(|b| **b == b'\n').count() as u64 + 1;
            for o in &f.observations {
                assert!((1..=lines).contains(&o.line) && o.source_line.is_none_or(|n| (1..=lines).contains(&n)));
            }
        }
        if body.len() > 1 << 17 {
            assert!(!matches!(examine(body, &|| Some(Limit::Stopped)), Php::Nothing));
        }
    }
});
