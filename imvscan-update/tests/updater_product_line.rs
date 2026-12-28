// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: imvscan-update begins its text for people with the product line of iMVScan
// Implements: ADR-043
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests of the product line
// =============================================================================

use std::process::Command;

use imvscan::reporting::product_line;

#[path = "../../tests/support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

fn run(root: &std::path::Path, args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_imvscan-update")).arg("--root").arg(root).args(args).output().unwrap();
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn every_text_begins_with_the_product_line() {
    let root = PrivateDir::new("update-line");
    let feeds = root.join("usr/share/imvscan/feeds");
    std::fs::create_dir_all(&feeds).unwrap();
    for e in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../data/feeds")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), feeds.join(e.file_name())).unwrap();
    }
    // One manual page for every command: "man/imvscan-update-key-set.1".
    let pages = run(&root, &["__generate"]);
    let words = |l: &'static str| -> Vec<&'static str> {
        l.trim_start_matches("man/imvscan-update").trim_end_matches(".1").split('-').filter(|w| !w.is_empty()).collect()
    };
    let commands: Vec<Vec<&str>> = pages.clone().leak().lines().map(words).collect();
    assert!(commands.len() > 8 && !pages.contains(&product_line()), "{pages}");
    for mut args in commands {
        args.push("--help");
        assert_eq!(run(&root, &args).lines().next(), Some(product_line().as_str()), "{args:?}");
    }
    for args in [&["update"][..], &["test", "malwareexpert"], &["disable", "malwareexpert"]] {
        let text = run(&root, args);
        assert_eq!(text.lines().next(), Some(product_line().as_str()), "{args:?}: {text}");
        assert_eq!(text.matches(&product_line()).count(), 1, "{args:?}: {text}");
    }
    assert!(run(&root, &["--version"]).starts_with("imvscan-update "));
    assert!(!run(&root, &["__generate", "man/imvscan-update.1"]).contains(&product_line()));
}
