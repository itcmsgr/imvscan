// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Findings of a scan that ended early are shown everywhere until a later complete scan has covered the same paths
// Implements: ADR-043
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests of findings of stopped scans
// =============================================================================

use std::fs;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const RUNS: &str = "<?php eval($_POST['x']);";
const MARK: &str = "IMVSCAN-EARLY-MARKER";

struct Host(PrivateDir);

impl Host {
    fn new(tag: &str) -> Self {
        let h = Host(PrivateDir::new(tag));
        h.w("etc/imvscan/rules.d/a.yar", &format!("rule Early_Test {{ strings: $a = \"{MARK}\" condition: $a }}\n"));
        h.w("clean/a.txt", "text");
        assert_eq!(h.run(&["signatures", "compile"]).0, 0);
        h
    }
    fn w(&self, rel: &str, text: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").env_remove("IMVSCAN_FAULT").current_dir(&*self.0).arg("--root").arg(&*self.0).args(args);
        c
    }
    fn run(&self, args: &[&str]) -> (i32, String) {
        let o = self.cmd(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap())
    }
    /// What a terminal of 80 columns shows; `path` is `$P` in the command line.
    fn terminal(&self, args: &str, path: &std::ffi::OsStr) -> String {
        let bin = env!("CARGO_BIN_EXE_imvscan");
        let line = format!("stty cols 80; cd '{0}'; '{bin}' --root '{0}' {args}", self.0.display());
        let mut c = Command::new("script");
        c.args(["-qec", &line, "/dev/null"]).env("SHELL", "/bin/sh").env("P", path).stdin(Stdio::null());
        String::from_utf8(c.output().expect("this test needs script(1)").stdout).unwrap().replace("\r\n", "\n")
    }
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.run(args).1).unwrap()
    }
    /// 40 files of each kind; the scan of them ends early.
    fn infected(&self) {
        for i in 0..40 {
            self.w(&format!("tree/a{i}.txt"), MARK);
            self.w(&format!("tree/b{i}.php"), RUNS);
        }
    }
    fn stop(&self, how: &str) -> String {
        self.stop_in(how, "tree")
    }
    fn stop_in(&self, how: &str, tree: &str) -> String {
        let mut c = self.cmd(&["scan", "--workers", "1", tree]);
        c.stdout(Stdio::null()).stderr(Stdio::null());
        match how {
            "signal" => {
                let mut child = c.env("IMVSCAN_FAULT", "delay:worker").spawn().unwrap();
                std::thread::sleep(Duration::from_millis(2500));
                assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
                child.wait().unwrap();
            }
            "time" => drop(c.env("IMVSCAN_FAULT", "delay:worker").args(["--max-duration", "2"]).status().unwrap()),
            // Before the record is written; the findings are saved.
            "error" => drop(c.env("IMVSCAN_FAULT", "before_report").status().unwrap()),
            _ => drop(c.env("IMVSCAN_FAULT", "kill:findings_saved").status().unwrap()),
        }
        self.json(&["report", "list", "--json"])["scans"][0]["id"].as_str().unwrap().to_string()
    }
    /// Which outputs do not name the scan `id` and what it found.
    fn silent(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let command = format!("imvscan report detections {id}");
        // The text has the command as it has to be typed for this directory.
        let typed = format!(" report detections {id}");
        for c in [
            &["status"][..],
            &["doctor"],
            &["report", "health"],
            &["report", "latest"],
            &["report", "detections"],
            &["report", "coverage"],
            &["report", "performance"],
            &["report", "compare"],
            &["report", "html"],
            &["stats"],
        ] {
            let text = self.run(c).1;
            if !(text.contains(&typed) && (text.contains("DETECTED") || text.contains("SUSPICIOUS")) && text.contains("ALERT")) {
                out.push(c.join(" "));
            }
        }
        if self.json(&["status", "--json"])["next_step"] != command.as_str() {
            out.push("next_step".into());
        }
        if self.json(&["report", "health", "--json"])["security_status"] != "findings" {
            out.push("security_status".into());
        }
        let m = self.run(&["metrics", "show"]).1;
        let value = |n: &str| m.lines().find_map(|l| l.strip_prefix(n)?.trim().parse::<u64>().ok()).unwrap_or(0);
        if value("imvscan_last_scan_files_detected ") + value("imvscan_last_scan_files_suspicious ") == 0 {
            out.push("metrics".into());
        }
        out
    }
}

#[test]
fn a_clean_scan_does_not_hide_what_a_stopped_scan_found() {
    if !cfg!(debug_assertions) {
        return; // The slow worker is a debug-build fault point.
    }
    for how in ["signal", "time", "error", "kill"] {
        let h = Host::new(&format!("early-{how}"));
        h.infected();
        assert_eq!(h.run(&["scan", "clean"]).0, 0);
        let id = h.stop(how);
        assert_eq!(h.silent(&id), Vec::<String>::new(), "{how}: directly after it");
        // A complete scan of something else, also the newest one, changes nothing.
        assert_eq!(h.run(&["scan", "clean"]).0, 0);
        assert_eq!(h.silent(&id), Vec::<String>::new(), "{how}: after a scan of another path");
        // The same path among others: covered. Its own result counts now.
        fs::remove_dir_all(h.0.join("tree")).unwrap();
        fs::create_dir(h.0.join("tree")).unwrap();
        assert_eq!(h.run(&["scan", "clean", "tree"]).0, 0);
        assert_eq!(h.silent(&id).len(), 13, "{how}: after a complete scan of the same path");
        assert_eq!(h.json(&["report", "health", "--json"])["security_status"], "none", "{how}");
    }
}

/// A website can choose the name of its directory, and a reader copies a printed command into a shell of root: nothing of
/// such a name stands in a command. Shown by the outputs themselves, on a terminal and in a pipe.
#[test]
fn a_name_never_gets_into_a_printed_command() {
    if !cfg!(debug_assertions) {
        return;
    }
    let h = Host::new("early-names");
    let names = [
        "a'; touch RUN; #",
        "a b RUN",
        "a;touch RUN",
        "a`touch RUN`",
        "a$(touch RUN)",
        "a\ntouch RUN",
        "-dash",
        "a\\'RUN",
        "a\"RUN",
        "a&RUN",
        "x imvscan scan A;touch RUN",
        "a\nimvscan scan A;touch RUN",
        "x sudo imvscan doctor RUN `imvscan-update RUN`",
    ];
    for n in names {
        // Relative: a leading hyphen is the begin of the argument.
        h.w(&format!("{n}/tree/x.txt"), MARK);
        let path = h.0.join(n).join("tree").to_str().unwrap().to_string();
        h.stop_in("error", &path);
    }
    // The name alone, as somebody types it in that directory.
    let mut c = h.cmd(&["scan", "--", "-dash"]);
    assert!(!c.env("IMVSCAN_FAULT", "before_report").output().unwrap().status.success());
    let terminal = |args: &str| h.terminal(args, "".as_ref());
    let mut commands = 0;
    for args in ["status", "doctor", "report health", "report latest", "report detections", "report coverage", "report list", "stats"] {
        let words: Vec<&str> = args.split(' ').collect();
        for (how, text) in [("pipe", h.run(&words).1), ("terminal", terminal(args))] {
            // What a reader copies: a line, or a line from the program on.
            for l in text.lines().filter(|l| !l.trim_start().starts_with("DIRECTORY")).filter_map(|l| l.find("imvscan ").map(|i| &l[i..])) {
                commands += 1;
                let copied = l.split('`').next().unwrap();
                assert!(!copied.contains("RUN") && !copied.contains(['\'', '"', ';', '$', '&', '\\']), "{args}, {how}: {l}");
                assert!(
                    ["scan DIRECTORY", "/-dash", "SCAN"].iter().any(|e| copied.contains(e)) || !copied.contains(" scan "),
                    "{args}, {how}: {l}"
                );
            }
        }
    }
    assert!(commands > 80, "{commands}");
    // The names are there as data, each on a line of its own.
    for how in [h.run(&["status"]).1, h.run(&["doctor"]).1, terminal("status"), terminal("doctor")] {
        let shown = how.lines().filter(|l| l.contains("DIRECTORY") && l.contains("RUN")).count();
        // "-dash" is plain with the path before it.
        assert!(shown >= names.len() - 1, "{shown}: {how}");
    }
    // For programs: text of the same command, without the name in it.
    let v = h.json(&["doctor", "--json"]);
    for c in v["checks"].as_array().unwrap() {
        assert!(c.get("lines").is_none());
        // The path itself stands at the end, as data.
        let d = c["detail"].as_str().unwrap().split(". DIRECTORY: ").next().unwrap();
        assert!(
            d.split("imvscan scan ").skip(1).all(|x| x.starts_with("DIRECTORY`") || x.contains("/-dash`") || x.contains("/-dash/tree`")),
            "{d}"
        );
    }
    // What was found comes before a new scan.
    let doctor = h.run(&["doctor"]).1;
    assert!(doctor.split("Next step").nth(1).unwrap().contains(" report detections SCAN-"), "{doctor}");
    // The root and the program as they were typed.
    let root = h.0.join("r'; touch RUN; #");
    fs::create_dir(&root).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
    let o = c.env("IMVSCAN_TEST", "1").arg("--root").arg(&root).arg("doctor").output().unwrap();
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains("--root ROOT\nROOT: ") && text.lines().filter(|l| l.contains("--root ")).all(|l| !l.contains("RUN")), "{text}");
}

/// Whatever the owner of a website calls a directory or a file: every output shows it as it is, escaped, on one line, and the scan ends
/// with its result.
#[test]
fn a_name_stays_data_in_every_output() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use imvscan::reporting::escape::{field, html};
    let h = Host::new("early-data");
    let names: [&[u8]; 6] = [
        b"x imvscan scan A;touch MARK",
        b"a\nimvscan scan A;touch MARK",
        b"caf\xe9 imvscan scan A;touch MARK",
        b"caf\xe9",
        b"q'; touch MARK; #",
        b"$(touch MARK)",
    ];
    for n in names {
        let dir = h.0.join("names").join(OsStr::from_bytes(n));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(OsStr::from_bytes(n)), MARK).unwrap();
        let (d, f) = (dir.to_string_lossy(), dir.join(OsStr::from_bytes(n)));
        let f = f.to_string_lossy();
        let whole = |how: &str, t: &str, code: i32| {
            assert_eq!(code, 1, "{how}: {t}");
            assert!(t.lines().any(|l| l.contains(&field(&f).to_string())), "{how}: {f}: {t}");
            assert!(t.lines().any(|l| l.contains(&field(&d).to_string()) && l.contains("Scanned ")), "{how}: {d}: {t}");
        };
        let o = h.cmd(&["scan", "--format", "human"]).arg(&dir).output().unwrap();
        whole("scan in a pipe", &String::from_utf8(o.stdout).unwrap(), o.status.code().unwrap());
        let t = h.terminal("scan \"$P\"; echo exit $?", dir.as_os_str());
        assert!(t.contains(&format!("Scanning {} ...", field(&d))) && t.contains("\nexit 1\n"), "{t}");
        whole("scan on a terminal", &t, 1);
        for args in ["status", "doctor", "report latest", "report detections", "report coverage", "report health", "report html"] {
            let words: Vec<&str> = args.split(' ').collect();
            for (how, t) in [("pipe", h.run(&words).1), ("terminal", h.terminal(args, "".as_ref()))] {
                assert!(!t.is_empty(), "{args}, {how}");
                for l in t.lines().map(str::trim_start) {
                    assert!(!["imvscan scan A", "sudo", "touch", "MARK", "A;"].iter().any(|b| l.starts_with(b)), "{args}, {how}: {l}");
                }
                // The program and the root are named once, never within a name.
                assert!(t.matches(" --root ").count() <= 1, "{args}, {how}: {t}");
                let shown = if args == "report html" { html(&f) } else { field(&f).to_string() };
                if ["report detections", "report html"].contains(&args) {
                    assert!(t.lines().any(|l| l.contains(&shown)), "{args}, {how}: {shown}: {t}");
                }
            }
        }
        // A usage error and a path that is not there.
        for args in [&["scan", "--workers"][..], &["scan", "--no-such"], &["scan"]] {
            let gone = h.0.join("gone").join(OsStr::from_bytes(n));
            let o = h.cmd(args).arg(&gone).output().unwrap();
            let t = String::from_utf8(o.stderr).unwrap();
            assert!(o.status.code() == Some(3) && !t.lines().any(|l| l.starts_with("imvscan scan A")), "{args:?}: {t}");
        }
    }
}

/// What ends the message is that the files were looked at again, not that the command was the same.
#[test]
fn a_scan_of_the_directory_above_ends_it_unless_it_could_not_read_the_files() {
    use std::os::unix::fs::PermissionsExt;
    if !cfg!(debug_assertions) {
        return;
    }
    let h = Host::new("early-parent");
    for i in 0..40 {
        h.w(&format!("tree/a/sub/a{i}.txt"), MARK);
    }
    h.w("tree/locked/x.txt", "text");
    let id = h.stop_in("signal", "tree/a");
    fs::remove_dir_all(h.0.join("tree/a/sub")).unwrap();
    let mode = |d: &str, m| fs::set_permissions(h.0.join(d), fs::Permissions::from_mode(m)).unwrap();
    if !rustix::process::geteuid().is_root() {
        // The directory of the files cannot be read: nothing is known about them.
        mode("tree/a", 0);
        h.run(&["scan", "tree"]);
        assert_eq!(h.silent(&id), Vec::<String>::new(), "their directory was not readable");
        mode("tree/a", 0o700);
        // Another one that stays unreadable for good does not keep the message.
        mode("tree/locked", 0);
    }
    h.run(&["scan", "tree"]);
    mode("tree/locked", 0o700);
    assert_eq!(h.silent(&id).len(), 13, "after a scan of the directory above");
}

#[test]
fn a_scan_that_did_not_look_again_covers_nothing() {
    if !cfg!(debug_assertions) {
        return;
    }
    // Suspicious code only, and later scans without the analysis that finds it.
    let h = Host::new("early-analysis");
    for i in 0..40 {
        h.w(&format!("tree/b{i}.php"), RUNS);
    }
    let id = h.stop("signal");
    h.run(&["scan", "--no-php-analysis", "tree"]);
    assert_eq!(h.silent(&id), Vec::<String>::new());
    // A path that no longer exists was not looked at. A scan of the nearest directory that exists looks at what is left of it.
    let h = Host::new("early-path");
    for i in 0..40 {
        h.w(&format!("site/tree/a{i}.txt"), MARK);
    }
    let id = h.stop_in("signal", "site/tree");
    fs::rename(h.0.join("site/tree"), h.0.join("moved")).unwrap();
    h.run(&["scan", "clean", "site/tree"]);
    assert_eq!(h.silent(&id), Vec::<String>::new());
    let above = fs::canonicalize(h.0.join("site")).unwrap();
    let wanted = format!(" scan {}", above.display());
    for c in [&["status"][..], &["doctor"], &["report", "latest"]] {
        assert!(h.run(c).1.contains(&wanted), "{c:?}: {}", h.run(c).1);
    }
    h.run(&["scan", above.to_str().unwrap()]);
    assert_eq!(h.silent(&id).len(), 13, "after a scan of the directory above the deleted one");
    // A report that is too large to look for single files: not looked at, and the text says what ends the message.
    let h = Host::new("early-large");
    for i in 0..40 {
        h.w(&format!("site/tree/a{i}.txt"), MARK);
    }
    let id = h.stop_in("signal", "site/tree");
    fs::remove_dir_all(h.0.join("site/tree")).unwrap();
    fs::create_dir(h.0.join("site/tree")).unwrap();
    h.run(&["scan", "site"]);
    assert_eq!(h.silent(&id).len(), 13);
    let later = h.json(&["report", "list", "--json"])["scans"][0]["id"].as_str().unwrap().to_string();
    let file = h.0.join(format!("var/lib/imvscan/reports/{later}.json"));
    let db = rusqlite::Connection::open(h.0.join("var/lib/imvscan/db/state.sqlite")).unwrap();
    // Only then is the report read at all.
    db.execute("UPDATE scans SET files_incomplete = 1 WHERE id = ?1", [&later]).unwrap();
    assert_eq!(h.silent(&id).len(), 13);
    let mut text = fs::read(&file).unwrap();
    text.resize(33 << 20, b' ');
    fs::write(&file, text).unwrap();
    assert_eq!(h.silent(&id), Vec::<String>::new());
    for c in [&["status"][..], &["doctor"], &["report", "latest"]] {
        assert!(h.run(c).1.contains("the report of a later scan is too large"), "{c:?}: {}", h.run(c).1);
    }
    h.run(&["scan", "site/tree"]);
    assert_eq!(h.silent(&id).len(), 13, "every file of the same paths was checked");
    // Stopped before it found anything: no alert.
    let h = Host::new("early-nothing");
    for i in 0..200 {
        h.w(&format!("tree/c{i}.txt"), "text");
    }
    h.run(&["scan", "clean"]);
    let id = h.stop("signal");
    assert_eq!(h.silent(&id).len(), 13);
}
