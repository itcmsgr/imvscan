// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Signature generation with a manifest of the caller, for the fuzz target and the fuzz smoke test
// Implements: SEC-009, SEC-003
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — generation fixture and loader properties
// =============================================================================
//! One generation on disk with fixed rule files and a manifest that the caller chooses.
//! Shared by `tests/fuzz_smoke.rs` and `fuzz/fuzz_targets/generation_manifest.rs`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use imvscan::feeds::sha256_hex;
use imvscan::generation::{check_metadata, history, load, read_manifest, verify};
use imvscan::platform::paths::Paths;
use imvscan::reporting::{active_rules, rule_coverage};

const ID: &str = "000001";
/// Two formats that run and one that does not. The seeds in `fuzz/seeds/generation_manifest` record their digests.
const RULES: [(&str, &[u8]); 3] = [
    ("sources/local/a.ndb", b"Seed.Ndb:0:*:696d767363616e2d66757a7a\n"),
    ("sources/local/c.hdb", b"d41d8cd98f00b204e9800998ecf8427e:1:Seed.Hdb\n"),
    ("sources/local/d.cdb", b"Seed.Cdb:CL_TYPE_ZIP:*:*:*:*:*:*:*:*\n"),
];

pub struct Generation {
    paths: Paths,
    dir: PathBuf,
}

impl Generation {
    /// Below `root`, an empty directory.
    pub fn new(root: &Path) -> Self {
        let paths = Paths::resolve(Some(root), false).expect("portable root");
        let dir = paths.signatures.join("generations").join(ID);
        for (path, content) in RULES {
            let p = dir.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, content).unwrap();
        }
        Generation { paths, dir }
    }

    /// Gives the program `manifest` and checks what it does with it. True: a scan would use the generation.
    pub fn accepts(&self, manifest: &[u8]) -> bool {
        fs::write(self.dir.join("manifest.json"), manifest).unwrap();
        let _ = check_metadata(&self.paths, ID);
        let _ = history(&self.paths);
        if let Ok((_, m)) = verify(&self.paths, ID, &imvscan::governor::heavy::Gate::open()) {
            m.sources.iter().for_each(|s| self.is_recorded(&s.path, &s.sha256));
        }
        let Ok(l) = load(&self.paths, Some(ID)) else { return false };
        assert_eq!(read_manifest(&self.paths, ID).unwrap().id, ID);
        let skipped = |p: &String| l.manifest.scan_load.as_ref().is_some_and(|s| s.not_executable.contains(p));
        for s in l.manifest.sources.iter().filter(|s| !skipped(&s.path)) {
            self.is_recorded(&s.path, &s.sha256);
        }
        // The numbers of the manifest never make a rule set look larger than what was loaded.
        let rc = rule_coverage(&l.rules);
        let loaded = l.manifest.sources.iter().filter(|s| !s.path.ends_with(".cdb")).count() as u64;
        assert!(rc.rules_active == active_rules(&l.rules) && rc.rules_active <= loaded, "{} active rules", rc.rules_active);
        assert!(l.rules.coverage.sources.iter().all(|c| c.reconciles()), "accounting must reconcile");
        true
    }

    /// A source that was accepted is a file of the generation with the recorded content.
    fn is_recorded(&self, path: &str, sha256: &str) {
        let inside = Path::new(path).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
        assert!(inside, "unsafe source path accepted: {path}");
        assert_eq!(sha256_hex(&fs::read(self.dir.join(path)).unwrap()), sha256, "{path}");
    }
}
