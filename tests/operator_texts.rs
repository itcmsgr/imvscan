// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: What an administrator reads: progress, next steps, states before the first scan, errors and tables
// Implements: ADR-043
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests of the texts for people
// =============================================================================

use std::fs;
use std::process::{Command, Stdio};
use std::time::Duration;

use imvscan::reporting::product_line;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARK: &str = "IMVSCAN-TEXT-MARKER";

struct Host(PrivateDir);

impl Host {
    fn new(tag: &str) -> Self {
        let h = Host(PrivateDir::new(tag));
        for (from, to) in [("data/feeds", "feeds"), ("data/signatures/bartblaze-yara", "signatures/bartblaze-yara")] {
            let to = h.0.join("usr/share/imvscan").join(to);
            fs::create_dir_all(&to).unwrap();
            for e in fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(from)).unwrap() {
                let e = e.unwrap();
                fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
        h.w("tree/a.txt", "text");
        h.w("etc/imvscan/rules.d/a.yar", &format!("rule Text_Test {{ strings: $a = \"{MARK}\" condition: $a }}\n"));
        h
    }
    fn w(&self, rel: &str, text: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn cmd(&self, args: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").env_remove("IMVSCAN_FAULT").current_dir(&*self.0);
        c.arg("--root").arg(&*self.0).args(args.split_whitespace());
        c
    }
    /// Exit code, stdout, stderr.
    fn run(&self, args: &str) -> (i32, String, String) {
        let o = self.cmd(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
    }
    /// What a terminal of 80 columns shows, stdout and stderr. `more`: the end of the command line.
    fn terminal(&self, fault: &str, args: &str, more: &str) -> String {
        let line = format!(
            "stty cols 80; cd '{0}'; IMVSCAN_TEST=1 IMVSCAN_FAULT={fault} '{1}' --root '{0}' {args} {more}",
            self.0.display(),
            env!("CARGO_BIN_EXE_imvscan")
        );
        let mut c = Command::new("script");
        c.args(["-qec", &line, "/dev/null"]).env("SHELL", "/bin/sh").stdin(Stdio::null());
        String::from_utf8(c.output().expect("this test needs script(1)").stdout).unwrap().replace("\r\n", "\n")
    }
}

/// What is left on the screen: a carriage return begins the line again.
fn screen(s: &str) -> String {
    let mut out = String::new();
    for line in s.split('\n') {
        let mut shown: Vec<char> = Vec::new();
        for part in line.split('\r') {
            for (i, c) in part.chars().enumerate() {
                if i < shown.len() { shown[i] = c } else { shown.push(c) }
            }
        }
        out += shown.into_iter().collect::<String>().trim_end();
        out.push('\n');
    }
    out
}

const SO_FAR: &str = "files checked so far";

/// Number 2: somebody who waits sees at once what runs, and later how far it is. Nothing of it stays or gets into a pipe.
#[test]
fn a_scan_shows_what_it_does_only_to_somebody_who_watches() {
    let h = Host::new("text-progress");
    let t = h.terminal("", "scan tree", "");
    let first: Vec<&str> = t.lines().take(4).collect();
    assert_eq!(first, [product_line().as_str(), "", "Scanning tree ...", "Preparing the included rules (only once) ..."], "{t}");
    assert!(t.matches(&product_line()).count() == 1 && !t.contains(SO_FAR), "a short scan: {t}");
    assert!(!h.terminal("", "scan tree", "").contains("Preparing"), "only once");
    // JSON for a program, the start for the person.
    let t = h.terminal("", "scan --format json tree", "2>/dev/null");
    assert!(serde_json::from_str::<Value>(&t).is_ok(), "{t}");
    let (_, out, err) = h.run("scan --format human tree");
    assert!(!out.contains("Scanning") && !err.contains("Scanning") && !err.contains(&product_line()), "a pipe: {out} {err}");
    if !cfg!(debug_assertions) {
        return; // The slow worker is a debug-build fault point.
    }
    for i in 0..300 {
        h.w(&format!("slow/{i}.txt"), MARK);
    }
    let slow = "scan --no-cache --workers 1 --max-duration 5 slow";
    let t = h.terminal("delay:worker", slow, "");
    assert!(t.contains(SO_FAR) && t.contains(" with findings"), "{t}");
    assert!(!screen(&t).contains(SO_FAR) && t.matches(&product_line()).count() == 1, "{}", screen(&t));
    for (args, more) in [("--format json", "2>&1"), ("--output out.txt --format human", ""), ("--format human", "2>&1 | cat")] {
        let t = h.terminal("delay:worker", &slow.replace("scan", &format!("scan {args}")), more);
        assert!(!t.contains(SO_FAR), "{args} {more}: {t}");
    }
    // Ctrl-C reaches the program from the terminal; here a signal does.
    let stop = "& p=$!; sleep 4; kill -INT $p; wait $p";
    let t = h.terminal("delay:worker", "scan --no-cache --workers 1 slow", stop);
    assert!(t.contains(SO_FAR) && !screen(&t).contains(SO_FAR), "{t}");
}

/// A paused scan says so to somebody who watches, once, and says when it goes on. Nothing of it gets into a pipe or into JSON.
#[cfg(debug_assertions)]
#[test]
fn a_pause_is_shown_only_to_somebody_who_watches() {
    let h = Host::new("text-pause");
    h.w("etc/imvscan/imvscan.toml", "[governor]\npreset = \"auto\"\n");
    for i in 0..300 {
        h.w(&format!("many/{i}.txt"), &format!("{i}"));
    }
    h.run("scan tree");
    let (begin, end) =
        ("Scan paused: the server is short of memory. It goes on by itself when there is room again.\n", "The pause is over.\n");
    let t = h.terminal("error:pause", "scan --no-cache many", "");
    assert_eq!((t.matches(begin).count(), t.matches(end).count()), (1, 1), "{t}");
    assert!(t.find(begin) < t.find(end) && t.contains("300"), "{t}");
    for (args, more) in [("--format json", "2>&1"), ("--output out.txt --format human", ""), ("--format human", "2>&1 | cat")] {
        let t = h.terminal("error:pause", &format!("scan {args} --no-cache many"), more);
        assert!(!t.contains("paused:") && !t.contains("pause is over"), "{args} {more}: {t}");
    }
}

/// Number 3: the option that the text names belongs to the command that is named.
#[test]
fn the_full_check_is_named_with_its_command() {
    let h = Host::new("text-verify");
    h.run("scan tree");
    for c in ["status", "doctor", "report health"] {
        let (_, out, _) = h.run(c);
        assert!(out.contains("--full-verify"), "{c}: {out}");
        for (i, _) in out.match_indices("--full-verify") {
            assert!(out[..i].ends_with("report health "), "{c}: {out}");
        }
    }
    assert_eq!(h.run("report health --full-verify").0, 0);
}

/// Number 4: before the first scan nothing is known. The exit codes for monitoring are those of 0.2.0: 3 without rules, 0 and WARN with them.
#[test]
fn before_the_first_scan_health_says_what_doctor_says() {
    let h = Host::new("text-first");
    let (code, health, _) = h.run("report health");
    assert!(code == 3 && health.contains("INITIALIZATION REQUIRED, exit 3") && !health.contains("[FAIL"), "{code} {health}");
    assert!(health.contains("Security   : not known, no scan has completed yet. Next: ") && !health.contains("no findings"), "{health}");
    let json = |c: &str| serde_json::from_str::<Value>(&h.run(c).1).unwrap();
    assert_eq!((json("report health --json")["status"].as_str(), h.run("doctor").0), (Some("fail"), 0));
    // The rules are prepared, as after the installation of a package.
    assert_eq!(h.run("signatures compile").0, 0);
    let (code, health, _) = h.run("report health");
    assert!(code == 0 && health.contains("\nHealth     : WARN ") && !health.contains("no findings"), "{code} {health}");
    assert!(health.contains("Security   : not known, no scan has completed yet. Next: "), "{health}");
    assert_eq!((json("report health --json")["status"].as_str(), h.run("doctor").0), (Some("warn"), 0));
    // After a scan it is known.
    h.run("scan tree");
    let health = h.run("report health").1;
    assert!(health.contains("no findings in the latest completed scan") && !health.contains("INITIALIZATION"), "{health}");
    // Rules that are gone after a scan are a failure, not a first start.
    let rules = h.0.join("var/lib/imvscan/signatures");
    // The files of a generation are write-protected.
    assert!(Command::new("chmod").args(["-R", "u+w"]).arg(&rules).status().unwrap().success());
    fs::remove_dir_all(&rules).unwrap();
    assert_eq!((h.run("report health").0, h.run("doctor").0), (3, 3));
}

/// Number 5.
#[test]
fn no_licence_key_is_needed_and_none_is_announced() {
    let h = Host::new("text-licence");
    let all = [h.run("license show").1, h.run("help --all").1].concat();
    assert!(all.contains("iMVScan needs no licence key. Your own provider subscriptions: imvscan-update setup PROVIDER"));
    assert!(!all.contains("planned"), "{all}");
}

#[test]
fn every_result_names_what_to_do_next() {
    let h = Host::new("text-next");
    let next = |out: &str| out.split("Next step").nth(1).unwrap_or_default().to_string();
    let (code, _, err) = h.run("scan");
    assert!(code == 3 && err.contains("Name the directory to scan, for example: imvscan scan /var/www"), "{err}");
    for c in ["report latest", "report detections", "stats"] {
        let (code, _, err) = h.run(c);
        assert!(code == 3 && err.contains("There is no scan yet. Next: ") && err.contains(" scan DIRECTORY"), "{c}: {err}");
    }
    for c in ["signatures verify", "report feeds"] {
        let (code, _, err) = h.run(c);
        assert!(code == 3 && err.contains("No rules are prepared yet: the first scan does it."), "{c}: {err}");
    }
    fs::create_dir(h.0.join("empty")).unwrap();
    let (code, out, _) = h.run("scan --format human empty");
    assert!(
        code == 0 && out.contains("Needs attention : No file was checked") && out.contains("Files           : 0 files checked"),
        "{out}"
    );
    assert!(next(&out).contains("Is this the directory of your website?"), "{out}");
    let (_, out, _) = h.run("baseline create site tree --format human");
    assert!(next(&out).contains("scan --baseline site"), "{out}");
    let (code, _, err) = h.run("signatures activate 000099");
    assert!(code == 3 && err.contains("There is no generation 000099. Kept: imvscan signatures status"), "{err}");
    // The commands are those of this portable installation.
    let out = h.run("doctor").1;
    assert!(out.contains("\nNext step  : imvscan scan <directory>\n"), "{out}");
    let start = format!("\nIn these commands imvscan stands for: {} --root {}\n", env!("CARGO_BIN_EXE_imvscan"), h.0.display());
    assert!(out.ends_with(&start) && out.matches("stands for").count() == 1, "{out}");
    // Said to people only.
    let (_, json, err) = h.run("doctor --json");
    assert!(serde_json::from_str::<Value>(&json).is_ok() && err.is_empty(), "{err}");
    assert!(h.run("scan").2.ends_with(&start));
    assert!(
        h.run("scan --format human --output out.txt tree").0 == 0 && fs::read_to_string(h.0.join("out.txt")).unwrap().ends_with(&start)
    );
}

/// Without prepared rules an error keeps its own cause. No rules can be prepared here: there are none.
#[test]
fn missing_rules_do_not_hide_another_cause() {
    let h = Host::new("text-cause");
    fs::remove_dir_all(h.0.join("usr")).unwrap();
    fs::remove_dir_all(h.0.join("etc")).unwrap();
    let none = "there are no active rules";
    let (code, _, err) = h.run("scan tree");
    assert!(code == 3 && err.contains(none), "{err}");
    for (args, cause) in [
        ("scan no-such-directory", "this path does not exist: "),
        ("scan --workers 100000 tree", "workers"),
        ("scan --rules no-such-rules tree", "no-such-rules"),
    ] {
        let (code, _, err) = h.run(args);
        assert!(code != 0 && err.contains(cause) && !err.contains(none), "{args}: {code} {err}");
    }
    // A wrong setting.
    h.w("etc/imvscan/imvscan.toml", "[scan]\nno_such_key = 1\n");
    let (code, _, err) = h.run("scan tree");
    assert!(code == 3 && err.contains("no_such_key") && !err.contains(none), "{err}");
}

#[test]
fn a_command_without_its_part_shows_the_short_help() {
    let h = Host::new("text-help");
    for (args, wanted) in [("", "Commands:"), ("report", "detections"), ("feeds", "import")] {
        let (code, out, err) = h.run(args);
        assert!(code == 3 && err.is_empty() && out.contains(wanted) && !out.contains("__generate"), "{args}: {out}");
    }
    let (code, _, err) = h.run("scann");
    assert!(code == 3 && err.contains("All commands: imvscan help\n"), "{err}");
    let (_, _, err) = h.run("scan --fromat json tree");
    assert!(err.contains("'--fromat' found") && !err.contains("as a value") && !err.contains("\n\n\n"), "{err}");
    let (_, _, err) = h.run("scan --workers many tree");
    assert!(err.contains("a whole number is needed") && !err.contains("invalid digit"), "{err}");
}

/// The lines of tables fit in 80 columns. The program breaks no line itself: a path or a command would no longer be whole. The terminal
/// does it, and what is copied from it is whole.
#[test]
fn a_terminal_of_80_columns_shows_whole_lines() {
    let h = Host::new("text-width");
    let long = format!("tree/{}/{}.txt", "d".repeat(60), "f".repeat(60));
    h.w(&long, MARK);
    let mut faults = Vec::new();
    for c in ["report list", "feeds list", "signatures status"] {
        let t = h.terminal("", c, "");
        for l in t.lines().filter(|l| l.chars().count() > 80) {
            // Only one word that is longer than the line, or the line that names this program and its root, whose length is the length
            // of the two paths.
            if !l.starts_with("In these commands imvscan stands for: ") && !l.split_whitespace().any(|w| w.chars().count() > 45) {
                faults.push(format!("{c}: {l}"));
            }
        }
    }
    let words =
        |t: &str| t.lines().filter(|l| l.contains("  Next step") || l.contains("  Not checked")).map(str::to_string).collect::<Vec<_>>();
    let t = h.terminal("", "scan tree", "");
    assert!(t.contains(&long), "{t}");
    assert_eq!(words(&t), words(&h.run("scan --format human tree").1));
    assert!(faults.is_empty(), "{faults:#?}");
    // A pipe keeps every line whole.
    let (_, out, _) = h.run("scan --format human tree");
    assert!(out.lines().any(|l| l.starts_with("  Next step") && l.chars().count() > 100), "{out}");
}

/// Number 24: a later completed scan ends the warning about an interrupted one.
#[test]
fn one_interrupted_scan_does_not_warn_for_good() {
    if !cfg!(debug_assertions) {
        return;
    }
    let h = Host::new("text-interrupted");
    h.run("scan tree");
    let mut c = h.cmd("scan --no-cache --workers 1 tree");
    let mut child = c.env("IMVSCAN_FAULT", "delay:worker").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    child.kill().unwrap();
    child.wait().unwrap();
    let level = || {
        let v: Value = serde_json::from_str(&h.run("doctor --json").1).unwrap();
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["level"] == "warn")
            .map(|c| c["check"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let status = h.run("status").1;
    if status.contains("LAST COMPLETED SCAN") {
        assert!(status.contains(" scan ") && status.trim_end().ends_with("/tree"), "scan again: {status}");
    }
    h.run("scan tree");
    assert_eq!(level(), Vec::<String>::new());
    assert!(!h.run("status").1.contains("LAST COMPLETED SCAN"));
}
