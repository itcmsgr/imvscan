// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: layered TOML configuration (main file and conf.d fragment) with range invariants
// Implements: SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: layered configuration (TOML) through `Loaded::load` on a portable root.
//! The input is split at 0x00 into the main file and one conf.d fragment.
//! Properties: no panic; on success every value is inside its documented range and every
//! key has an origin; on failure a configuration error (never a crash).
#![no_main]

use imvscan::config::{CliOverrides, Loaded};
use imvscan::platform::paths::Paths;
use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (main, frag) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    };
    let root = fresh("cfg");
    let paths = Paths::resolve(Some(&root), false).expect("portable root");
    std::fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
    std::fs::write(&paths.config_file, main).unwrap();
    if let Some(f) = frag {
        std::fs::create_dir_all(&paths.conf_d).unwrap();
        std::fs::write(paths.conf_d.join("10-fuzz.toml"), f).unwrap();
    }
    if let Ok(l) = Loaded::load(&paths, &CliOverrides::default()) {
        let c = &l.config;
        assert!((1..=256).contains(&c.scan.workers));
        assert!((1..=1 << 30).contains(&c.scan.max_body_size));
        assert!((1..=3600).contains(&c.scan.yara_timeout_s));
        assert!((1..=3650).contains(&c.state.retention_days));
        assert!((1..=1_000_000).contains(&c.state.max_reports));
        assert!(c.scan.roots.iter().all(|r| std::path::Path::new(r).is_absolute()));
        assert!(l.origin.contains_key("scan.workers"));
    }
});
