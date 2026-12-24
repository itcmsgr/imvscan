// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Every command begins its text for people with the product line, and no output for programs has it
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

use std::collections::BTreeSet;
use std::fs;
use std::process::{Command, Stdio};

use imvscan::reporting::product_line;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const RULE: &str = "rule Line_Test { strings: $a = \"IMVSCAN-LINE-MARKER\" condition: $a }\n";

/// Neither text for people nor JSON.
const FOR_PROGRAMS: [&str; 3] = ["completion", "metrics show", "report html"];

struct Host(PrivateDir);

impl Host {
    fn new(tag: &str) -> Self {
        let h = Host(PrivateDir::new(tag));
        for d in ["etc/imvscan/rules.d", "tree", "rules"] {
            fs::create_dir_all(h.0.join(d)).unwrap();
        }
        for f in ["etc/imvscan/rules.d/a.yar", "rules/a.yar"] {
            fs::write(h.0.join(f), RULE).unwrap();
        }
        fs::write(h.0.join("tree/a.txt"), "hello\n").unwrap();
        h.pipe("signatures compile");
        h
    }
    fn line(&self, args: &str) -> String {
        let args = args.replace("DIR", &self.0.display().to_string());
        format!("'{}' --root '{}' {args} 2>/dev/null", env!("CARGO_BIN_EXE_imvscan"), self.0.display())
    }
    fn pipe(&self, args: &str) -> String {
        let o = Command::new("sh").args(["-c", &self.line(args)]).output().unwrap();
        String::from_utf8(o.stdout).unwrap()
    }
    /// Standard output is a terminal. Messages on standard error are left out.
    fn terminal(&self, args: &str) -> String {
        let mut c = Command::new("script");
        c.args(["-qec", &self.line(args), "/dev/null"]).env("SHELL", "/bin/sh").stdin(Stdio::null());
        String::from_utf8(c.output().expect("this test needs script(1)").stdout).unwrap().replace("\r\n", "\n")
    }
}

/// What is wrong with the text that a command prints on a terminal.
fn fault(command: &str, text: &str) -> Option<String> {
    let first = text.lines().next().unwrap_or_default();
    if text.trim().is_empty() {
        return Some(format!("{command}: no output, so nothing was tested"));
    }
    if FOR_PROGRAMS.contains(&command) || serde_json::from_str::<Value>(text).is_ok() {
        // The page has it below its head.
        return (first == product_line()).then(|| format!("{command}: the product line is in an output for programs"));
    }
    if first != product_line() {
        return Some(format!("{command}: begins with {first:?}"));
    }
    (text.matches(&product_line()).count() > 1).then(|| format!("{command}: the product line is there more than once"))
}

/// Every command that has no subcommand, from the program itself.
fn commands(tree: &Value, out: &mut BTreeSet<String>) {
    for c in tree["subcommands"].as_array().into_iter().flatten() {
        if c["subcommands"].is_array() {
            commands(c, out);
        } else {
            out.insert(c["path"].as_str().unwrap().to_string());
        }
    }
}

#[test]
fn every_command_for_people_begins_with_the_product_line() {
    let h = Host::new("product-line");
    for step in ["signatures compile", "scan DIR/tree", "baseline create old DIR/tree", "baseline create gone DIR/tree"] {
        h.pipe(step);
    }
    let mut all = BTreeSet::new();
    commands(&serde_json::from_str::<Value>(&h.pipe("help --json")).unwrap()["tree"], &mut all);
    assert!(all.len() > 40, "{all:?}");
    let arguments = |c: &str| match c {
        "completion" => "bash",
        "scan" => "DIR/tree",
        "baseline create" => "new DIR/tree",
        "baseline show" => "old",
        "baseline delete" => "gone",
        "rules coverage" => "DIR/rules",
        "signatures activate" => "000001",
        // The first of the completed scans, as the test finds it below.
        "report show" => "SCAN",
        // Refused, because there is no such provider: the message is on standard error.
        "feeds import" => "none DIR/rules",
        _ => "",
    };
    let list: Value = serde_json::from_str(&h.pipe("report list --json")).unwrap();
    let scan = list["scans"][0]["id"].as_str().unwrap();
    let mut faults = Vec::new();
    for c in &all {
        let text = h.terminal(&format!("{c} {}", arguments(c).replace("SCAN", scan)));
        if c == "feeds import" {
            assert_eq!(text, "");
            continue;
        }
        faults.extend(fault(c, &text));
    }
    for text in ["help scan", "help --all", "scan --help", "--help"] {
        faults.extend(fault(text, &h.terminal(text)));
    }
    assert!(faults.is_empty(), "{faults:#?}");
}

#[test]
fn programs_never_get_it() {
    let h = Host::new("product-line-programs");
    h.pipe("scan DIR/tree");
    for c in
        ["scan DIR/tree", "status --json", "doctor --json", "report latest --json", "feeds list", "signatures status", "version --json"]
    {
        let text = h.pipe(c);
        assert!(serde_json::from_str::<Value>(&text).is_ok() && !text.contains(&product_line()), "{c}: {text}");
    }
    // `version` is text for people on a terminal only. Scripts have read its first line since before the product line existed.
    for c in ["version", "version --verbose"] {
        let (piped, shown) = (h.pipe(c), h.terminal(c));
        assert_eq!(shown, format!("{}\n\n{piped}", product_line()), "{c}");
    }
    assert!(h.pipe("version").starts_with("imvscan ") && h.pipe("version").lines().count() == 1);
    assert_eq!(h.pipe("--version"), format!("imvscan {}\n", env!("CARGO_PKG_VERSION")));
    assert!(!h.pipe("__generate man/imvscan.1").contains(&product_line()));
}

#[test]
fn a_report_file_and_the_page_have_it_too() {
    let h = Host::new("product-line-files");
    h.pipe("scan --format human --output DIR/report.txt DIR/tree");
    let text = fs::read_to_string(h.0.join("report.txt")).unwrap();
    assert_eq!(fault("scan", &text), None, "{text}");
    let page = h.pipe("report html");
    let commit = imvscan::reporting::build_identity().short();
    let top = page.split("<h1>").next().unwrap();
    assert!(top.contains(&format!("<p>{} ({commit})</p>", product_line())), "{top}");
}

#[test]
fn a_command_that_forgets_it_is_found() {
    assert!(fault("new", "Result     : NO MATCH\n").is_some());
    assert!(fault("new", "").is_some());
    assert!(fault("new", "{ \"a\": 1 }").is_none());
    assert!(fault("completion", &format!("{}\n", product_line())).is_some());
}
