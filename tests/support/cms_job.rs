// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: A scan with a CMS reference of the owner of the site, for tests: the job of the command with the rule about this owner off
// Implements: ADR-014, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test helper
// =============================================================================
//! The command refuses a reference that belongs to the owner of the site, and a test can only make files
//! of one owner. So these scans call the scan job of the command, with `same_owner` set.

use std::path::Path;
use std::time::Duration;

use imvscan::config::Config;
use imvscan::intel::cms;
use imvscan::platform::CancelToken;
use imvscan::platform::paths::Paths;
use imvscan::scanjob::{self, JobError, Request, Rules};
use serde_json::Value;

/// The exit code and the report of "imvscan --root ROOT scan ARGS".
pub fn run(root: &Path, args: &[&str]) -> Result<(i32, Value), JobError> {
    let paths = Paths::resolve(Some(root), false).unwrap();
    let mut config = Config::default();
    let mut request = Request {
        paths: Some(&paths),
        config: &Config::default(),
        rules: Rules::Generation(None),
        roots: Vec::new(),
        full: false,
        all_files: false,
        cms: cms::Options { same_owner: true, ..Default::default() },
        baseline: None,
        duplicates: None,
        observations: false,
        php_analysis: true,
        cancel: CancelToken::new(),
        wait_admission: Duration::ZERO,
        say: |_| (),
        progress: None,
    };
    let mut args = args.iter().skip_while(|a| **a == "scan");
    while let Some(a) = args.next() {
        let mut value = || *args.next().unwrap();
        match *a {
            "--format" => assert_eq!(value(), "json"),
            "--rules" => request.rules = Rules::Dir(Path::new(value())),
            "--cms-reference" => request.cms.references.push(value().into()),
            "--max-body-size" => config.scan.max_body_size = value().parse().unwrap(),
            "--all" => request.all_files = true,
            "--observations" => request.observations = true,
            "--no-php-analysis" => request.php_analysis = false,
            a => {
                assert!(!a.starts_with('-'), "{a} is not known here");
                request.roots.push(a.into());
            }
        }
    }
    request.config = &config;
    scanjob::run(request).map(|o| (o.exit_code, serde_json::to_value(&o.report).unwrap()))
}
