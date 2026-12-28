// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Readable status, signatures status and feeds list: terminal and pipe, same data as the JSON, nothing claimed that was not checked, no credential
// Implements: ADR-037, ADR-043, ADR-044
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests of the readable status views
// =============================================================================
//! `status`, `signatures status` and `feeds list`: text for people on a terminal, JSON for every program that
//! reads them through a pipe, both from the same data.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARKER: &[u8] = b"IMVSCAN-VIEW-MARKER";

struct Root(PrivateDir);

impl Root {
    /// The shipped provider definitions, one small included rule source, and one rule of the administrator.
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        for (from, to) in [("data/feeds", "feeds"), ("data/signatures/bartblaze-yara", "signatures/bartblaze-yara")] {
            let to = r.p("usr/share/imvscan").join(to);
            fs::create_dir_all(&to).unwrap();
            for e in fs::read_dir(repo.join(from)).unwrap() {
                let e = e.unwrap();
                fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
        let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
        r.w("etc/imvscan/rules.d/local.ndb", format!("Test.View:0:*:{hex}\n").as_bytes());
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) {
        fs::create_dir_all(self.p(rel).parent().unwrap()).unwrap();
        fs::write(self.p(rel), d).unwrap();
    }
    fn line(&self, args: &str) -> String {
        format!("'{}' --root '{}' {args}", env!("CARGO_BIN_EXE_imvscan"), self.0.display())
    }
    fn pipe(&self, args: &str) -> (i32, String) {
        let o = Command::new("sh").args(["-c", &self.line(args)]).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap())
    }
    fn terminal(&self, args: &str) -> (i32, String) {
        let o = Command::new("script")
            .args(["-qec", &self.line(args), "/dev/null"])
            .env("SHELL", "/bin/sh")
            .stdin(Stdio::null())
            .output()
            .expect("this test needs script(1)");
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap().replace("\r\n", "\n"))
    }
    fn json(&self, args: &str) -> Value {
        let (c, o) = self.pipe(args);
        assert_eq!(c, 0, "{args}: {o}");
        serde_json::from_str(&o).unwrap_or_else(|e| panic!("{args}: {e}: {o}"))
    }
}

/// The value of a line `  LABEL   VALUE`.
fn value<'a>(text: &'a str, label: &str) -> &'a str {
    let l = text.lines().find(|l| l.trim_start().starts_with(label)).unwrap_or_else(|| panic!("no line {label}: {text}"));
    l.trim_start()[label.len()..].trim()
}

#[test]
fn a_pipe_gets_json_and_a_terminal_gets_text() {
    let r = Root::new("view-format");
    for (cmd, head) in [("signatures status", "ACTIVE RULES"), ("feeds list", "IN USE (5)")] {
        let plain = r.pipe(cmd).1;
        assert!(serde_json::from_str::<Value>(&plain).is_ok(), "{cmd} in a pipe: {plain}");
        assert_eq!(r.pipe(&format!("{cmd} --json")).1, plain);
        assert_eq!(r.pipe(&format!("{cmd} --format json")).1, plain);
        assert_eq!(r.terminal(&format!("{cmd} --json")).1, plain, "asked for on a terminal");
        let text = r.terminal(cmd).1;
        assert_eq!(text.lines().nth(2), Some(head), "{cmd} on a terminal: {text}");
        assert_eq!(r.pipe(&format!("{cmd} --format human")).1, text);
        assert_eq!(r.pipe(&format!("{cmd} --json --format human")).0, 3, "contradiction");
    }
    // `status` was text everywhere before, and stays so.
    let text = r.pipe("status").1;
    let words = |t: &str| t.split_whitespace().map(str::to_string).collect::<Vec<_>>();
    // A terminal only breaks the long lines.
    assert!(text.starts_with("iMVScan ") && words(&r.terminal("status").1) == words(&text), "{text}");
    assert!(r.json("status --json").is_object());
}

#[test]
fn status_shows_real_numbers_and_claims_nothing_that_was_not_checked() {
    let r = Root::new("view-status");
    // Before anything: no number, no claim.
    let t = r.pipe("status").1;
    assert!(value(&t, "Installation").starts_with("Initialization required"), "{t}");
    assert_eq!((value(&t, "Active rules"), value(&t, "Status")), ("None yet", "No previous scan"), "{t}");
    assert!(t.contains("\nNEXT STEP\n  imvscan scan <directory>\n\nIn these commands "), "{t}");
    assert!(!r.p("var").exists(), "status created something");

    // Rules active, no scan: ready.
    assert_eq!(r.pipe("signatures compile").0, 0);
    let (t, v) = (r.pipe("status").1, r.json("status --json"));
    assert_eq!((value(&t, "Installation"), v["installation"]["state"].as_str()), ("Ready", Some("READY")), "{t}");
    let k = &v["rules"];
    let feeds = r.json("report feeds --json");
    let sum = |f: &str| -> u64 { feeds["by_provider"].as_object().unwrap().values().map(|g| g[f].as_u64().unwrap()).sum() };
    for (label, field, source) in [
        ("Active rules", "active", "rules_active"),
        ("Suppressed rules", "suppressed", "rules_suppressed"),
        ("Unsupported rules", "unsupported", "rules_unsupported"),
    ] {
        assert_eq!((value(&t, label), k[field].as_u64()), (sum(source).to_string().as_str(), Some(sum(source))), "{t}");
    }
    let included = feeds["by_provider"]["bartblaze-yara"]["rules_received"].to_string();
    assert_eq!((value(&t, "Included rules  "), value(&t, "Your own rules")), (included.as_str(), "1"), "{t}");
    assert_eq!((value(&t, "Rule providers"), value(&t, "Optional providers")), ("1 (bartblaze-yara)", "None in use"));
    for (label, want) in [
        ("Scan mode", "Read-only"),
        ("Network required", "No"),
        ("Automatic scans", "None"),
        ("Automatic rule update", "Not part of this installation. It does not renew the included rules"),
    ] {
        assert!(value(&t, label).starts_with(want), "{t}");
    }
    assert!(value(&t, "Rule files").contains("not checked"), "{t}");
    assert!(!t.to_uppercase().contains("VERIFIED"), "nothing was verified: {t}");
    assert_eq!(r.pipe("report health --full-verify").0, 0);
    assert!(value(&r.pipe("status").1, "Full check").contains("imvscan"), "it is named, not claimed");

    // A scan with a detection: the installation is as ready as before.
    r.w("tree/bad.txt", MARKER);
    let tree = r.p("tree");
    assert_eq!(r.pipe(&format!("scan '{}'", tree.display())).0, 1);
    let t = r.pipe("status").1;
    assert_eq!((value(&t, "Installation"), value(&t, "Files detected"), value(&t, "File coverage")), ("Ready", "1", "COMPLETE"), "{t}");
    assert!(value(&t, "Result").starts_with("DETECTED") && t.contains("\n  imvscan report latest\n\nIn "), "{t}");

    // Damage of the installation is shown, whatever the scan said.
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nno_such_key = 1\n");
    let t = r.pipe("status").1;
    assert!(value(&t, "Installation").starts_with("Failure") && value(&t, "Configuration").starts_with("FAILURE"), "{t}");
    assert!(t.contains("\n  imvscan doctor\n\nIn "), "{t}");
    fs::remove_file(r.p("etc/imvscan/imvscan.toml")).unwrap();
    // A history that cannot be read is not "no previous scan".
    let db = r.p("var/lib/imvscan/db/state.sqlite");
    fs::write(&db, b"not a database, only text, longer than a header of one hundred bytes, which is what the program looks at first")
        .unwrap();
    let t = r.pipe("status").1;
    assert!(value(&t, "Status").starts_with("Not checked"), "{t}");
}

/// Directories that this user may not read: the rights are missing, and nothing is called a failure or empty.
#[test]
fn status_without_the_rights_says_so() {
    if rustix::process::geteuid().is_root() {
        return; // root may read everything
    }
    let r = Root::new("view-rights");
    r.w("tree/a.txt", b"nothing");
    assert_eq!(r.pipe(&format!("scan '{}'", r.p("tree").display())).0, 0);
    let state = r.p("var/lib/imvscan");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o000)).unwrap();
    let t = r.pipe("status").1;
    let v = r.json("status --json");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(value(&t, "Installation").contains("lacks the rights") && value(&t, "Active rules").contains("lacks the rights"), "{t}");
    assert!(!t.to_uppercase().contains("FAILURE") && !t.contains("No previous scan") && !t.contains("None yet"), "{t}");
    assert!(t.contains("\nNEXT STEP\n  sudo imvscan status\n\nIn ") && !t.contains("UNREADABLE"), "{t}");
    assert_eq!((v["installation"]["state"].as_str(), v["next_step"].as_str()), (Some("FAILURE"), Some("sudo imvscan status")));
    // With the rights it is ready again.
    assert_eq!(value(&r.pipe("status").1, "Installation"), "Ready");
}

#[test]
fn lists_put_what_is_in_use_first_and_never_show_a_credential() {
    let r = Root::new("view-lists");
    assert_eq!(r.pipe("signatures compile").0, 0);
    let t = r.pipe("signatures status --format human").1;
    assert!(value(&t, "Rule generation").starts_with("000001, prepared ") && value(&t, "Rule generation").ends_with("(today)"), "{t}");
    assert!(
        value(&t, "local").contains("1 of 1 active (your own rules)") && value(&t, "bartblaze-yara").contains("(included, data from 20"),
        "{t}"
    );
    assert!(value(&t, "File digests").starts_with("Not checked"), "{t}");

    // A provider with a credential, also one inside an address: only its state is shown, in both forms.
    let marker = "SYNTHETIC-KEY-4712";
    r.w("etc/imvscan/secrets.d/securiteinfo", marker.as_bytes());
    fs::set_permissions(r.p("etc/imvscan/secrets.d/securiteinfo"), fs::Permissions::from_mode(0o600)).unwrap();
    let def = fs::read_dir(r.p("usr/share/imvscan/feeds")).unwrap().map(|e| e.unwrap().path());
    let def = def.filter(|p| fs::read_to_string(p).unwrap().contains("\nurl = \"")).min().expect("a definition with an address");
    let account = ["user", marker].join(":");
    let text = fs::read_to_string(&def).unwrap().replacen("\nurl = \"https://", &format!("\nurl = \"https://{account}@"), 1);
    assert!(text.contains(marker), "test premise");
    fs::write(&def, text).unwrap();
    let v = r.json("feeds list");
    let t = r.pipe("feeds list --format human").1;
    for out in [&t, &v.to_string(), &r.pipe("status").1, &r.pipe("status --json").1, &r.pipe("signatures status --format human").1] {
        assert!(!out.contains(marker), "{out}");
    }
    let (used, other) = t.split_once("\nNOT IN USE (").unwrap();
    let all = v["providers"].as_array().unwrap();
    // The rules of the administrator are in use too, and are no provider of the registry. Of the included sources this
    // directory has only one: the others are switched on without rules, and that is not in use.
    let in_use = |p: &Value| p["eligible"] == true && p["id"] == "bartblaze-yara";
    assert!(all.iter().filter(|p| p["eligible"] == true).count() > 1 && other.contains("there are no rules of it"), "{t}");
    assert_eq!(t.lines().nth(2).unwrap(), format!("IN USE ({})", 1 + all.iter().filter(|p| in_use(p)).count()));
    assert!(used.lines().any(|l| l.split_whitespace().take(4).eq(["local", "own", "yes", "1"])), "{t}");
    assert!(!t.to_lowercase().contains("licen"), "no licence is judged here: {t}");
    for p in all {
        let (id, eligible) = (format!("  {} ", p["id"].as_str().unwrap()), in_use(p));
        assert_eq!(
            (used.lines().any(|l| l.starts_with(&id)), other.lines().any(|l| l.starts_with(&id))),
            (eligible, !eligible),
            "{id}: {t}"
        );
    }
}

/// The text of a Rust source file that a user can see: its string literals, without comments and unit tests.
fn literals(source: &str) -> Vec<String> {
    let source = source.split("#[cfg(test)]\nmod ").next().unwrap();
    let c: Vec<char> = source.chars().collect();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < c.len() {
        match c[i] {
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '\'' if c.get(i + 1) == Some(&'"') => i += 3,
            '\'' if c.get(i + 1) == Some(&'\\') => i += 4,
            '"' => {
                let hashes = c[..i].iter().rev().take_while(|x| **x == '#').count();
                let raw = i > hashes && c[i - hashes - 1] == 'r';
                let mut s = String::new();
                i += 1;
                while i < c.len() && !(c[i] == '"' && (!raw || c[i + 1..].iter().take_while(|x| **x == '#').count() >= hashes)) {
                    if c[i] == '\\' && !raw {
                        i += 1;
                    }
                    s.push(c[i]);
                    i += 1;
                }
                out.push(s);
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// The commands in `text` that take a value directly: `{` in a word behind the program.
fn commands_with_a_value(text: &str) -> Vec<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut found = Vec::new();
    for (i, w) in words.iter().enumerate() {
        let program = w.trim_start_matches(['`', '(', '\'']);
        let own = matches!(program, "imvscan" | "imvscan-update");
        if !own && !["mv", "rm", "cp", "chmod", "chown", "systemctl", "kill", "cat"].contains(&program) {
            continue;
        }
        let plain = |w: &&&str| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        let rest = &words[i + 1..];
        let n = rest.iter().take_while(plain).count();
        // "imvscan {version}" is no command.
        if n > 0 && rest.get(n).is_some_and(|w| w.contains('{')) {
            found.push(words[i..=i + 1 + n].join(" "));
        }
    }
    found
}

/// A value gets into a printed command only through `reporting::command`, which lets nothing through that a shell would read.
#[test]
fn no_text_puts_a_value_into_a_command_itself() {
    for bad in
        ["See: imvscan report detections {id}", "`imvscan-update disable {} --delete-data`", "with: mv -n {k} {c}", "imvscan scan {path}"]
    {
        assert!(!commands_with_a_value(bad).is_empty(), "{bad}");
    }
    for good in ["imvscan {}", "To see them: {see}", "the rule set needs imvscan {needs} or newer", "imvscan doctor. {x}"] {
        assert!(commands_with_a_value(good).is_empty(), "{good}");
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut wrong = Vec::new();
    let mut sources = Vec::new();
    files_below(&root.join("src"), &mut sources);
    files_below(&root.join("imvscan-update/src"), &mut sources);
    for f in sources {
        for l in literals(&std::fs::read_to_string(&f).unwrap()) {
            wrong.extend(commands_with_a_value(&l).into_iter().map(|c| format!("{}: {c}", f.display())));
        }
    }
    assert!(wrong.is_empty(), "use reporting::command:\n{}", wrong.join("\n"));
}

/// The sentences that call something clean without a denial before the word. The name of a JSON key, of a metric label or
/// of its value is not a statement.
fn claims(text: &str) -> Vec<String> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut found = Vec::new();
    for sentence in text.split_inclusive(". ") {
        let lower = sentence.to_lowercase();
        for (at, _) in lower.match_indices("clean") {
            let (before, after) = (&lower[..at], &lower[at + 5..]);
            let inside = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
            let name = before.ends_with(['"', '`']) || before.ends_with("security result (") && after.starts_with(": no ");
            let denied = before.split(|c: char| !c.is_alphanumeric()).any(|w| ["not", "never", "no", "cannot"].contains(&w));
            if !inside(before.chars().last()) && !inside(after.chars().next()) && !name && !denied {
                found.push(sentence.trim().to_string());
            }
        }
    }
    found
}

fn files_below(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { files_below(&p, out) } else { out.push(p) }
    }
}

/// "No rule matched" is all that a scan can say. No message, help text or document for users calls a system, a file or
/// a result clean.
#[test]
fn nothing_that_a_user_reads_calls_a_result_clean() {
    for bad in [
        "Result: CLEAN",
        "The system is clean.",
        "Not all files were read. The rest is clean.",
        "CLEAN — no rule matched",
        "(clean: no rule matched)",
    ] {
        assert_eq!(claims(bad).len(), 1, "{bad}");
    }
    for good in [
        "This is NOT a clean result",
        "never shown as clean",
        "the key `clean`",
        "by security result (clean: no malware rule matched; detected)",
        "stops cleanly",
        "the clean-up of files",
    ] {
        assert!(claims(good).is_empty(), "{good}");
    }
    assert_eq!(literals("// \"clean\"\nf(\"a \\\" b\", '\"', r#\"c \" d\"#);"), ["a \" b", "c \" d"]);

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    let mut sources = Vec::new();
    files_below(&repo.join("src"), &mut sources);
    assert!(sources.len() > 50);
    // The state of the source files that the program was built from: a value beside DIRTY, not the result of a scan.
    let build_state = ["\"CLEAN\", \"DIRTY\"", "(c, \"CLEAN\") => format!(\"commit {}\""];
    for p in sources {
        let source = build_state.iter().fold(fs::read_to_string(&p).unwrap(), |t, s| t.replace(s, ""));
        for s in literals(&source).iter().filter(|s| *s != "clean") {
            found.extend(claims(s).into_iter().map(|c| format!("{}: {c}", p.display())));
        }
    }
    let mut texts = vec![repo.join("README.md"), repo.join("packaging/files/imvscan.toml")];
    for d in ["docs/man", "docs/reference", "docs/operations", "docs/feeds"] {
        files_below(&repo.join(d), &mut texts);
    }
    assert!(texts.len() > 40);
    for p in texts {
        found.extend(claims(&fs::read_to_string(&p).unwrap()).into_iter().map(|c| format!("{}: {c}", p.display())));
    }
    assert!(found.is_empty(), "{found:#?}");

    // The same for what the program really prints after a scan without a match.
    let r = Root::new("wording");
    r.w("tree/a.txt", b"nothing");
    let tree = r.p("tree");
    for args in [&format!("scan --format human '{}'", tree.display()), "report latest", "report health", "report stats", "status"] {
        let (_, text) = r.terminal(args);
        assert!(!text.is_empty() && !text.to_lowercase().contains("clean"), "{args}: {text}");
    }
}
