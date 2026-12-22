// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: provider definition and administrator feed TOML through the feed registry
// Implements: ADR-037, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: feed provider definitions (`share/feeds/<id>.toml`) and the administrator
//! feed file (`feeds.d/<id>.toml`) through `Registry::load` and `Registry::status`.
//! The input is split at 0x00 into the provider definition and the admin file.
//! Properties: no panic; a loaded registry only holds valid, non-reserved ids equal to the
//! file name; status evaluation of every provider never panics.
#![no_main]

use imvscan::feeds::{LOCAL, ProviderDef, Registry};
use imvscan::platform::paths::Paths;
use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (def, admin) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], Some(&data[i + 1..])),
        None => (data, None),
    };
    // Direct deserialization (no file system).
    if let Ok(s) = std::str::from_utf8(def) {
        let _ = toml::from_str::<ProviderDef>(s);
    }
    let root = fresh("feeds");
    let paths = Paths::resolve(Some(&root), false).expect("portable root");
    std::fs::create_dir_all(&paths.share_feeds).unwrap();
    std::fs::write(paths.share_feeds.join("fuzzprov.toml"), def).unwrap();
    if let Some(a) = admin {
        std::fs::create_dir_all(&paths.etc_feeds).unwrap();
        std::fs::write(paths.etc_feeds.join("fuzzprov.toml"), a).unwrap();
    }
    if let Ok(reg) = Registry::load(&paths) {
        for (id, d) in &reg.defs {
            assert_eq!(id, &d.provider.id);
            assert_eq!(id, "fuzzprov");
            assert_ne!(id, LOCAL);
        }
        let _ = reg.status(&paths, "2026-12-06");
    }
});
