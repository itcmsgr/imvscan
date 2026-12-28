// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The free rule set from its real addresses, served by a loopback server: use, refusal and repair
// Implements: ADR-034, ADR-048
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test cases of the rules command
// =============================================================================
//! The program asks for its real addresses. A proxy on the loopback address, set in its configuration, brings
//! them to the test server, so nothing leaves this machine. The key that signs is made in memory.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use imvscan::config::Config;
use imvscan::generation;
use imvscan::governor::{JobKind, heavy};
use imvscan::platform::paths::Paths;
use imvscan::state::{Db, rules_wait};
use serde_json::json;
use sha2::{Digest, Sha256};

#[path = "../../tests/support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;
#[path = "../../tests/support/rule_set.rs"]
mod rule_set;
use rule_set::{Key, Set, entries, key, noon, stolen, tar};
#[path = "support/server.rs"]
mod server;
use server::{Answer, Server};

const PROVIDER: &str = "signature-base";
const BASE: &str = "20261222.1";
const NEW: &str = "20261223.1";
const ASSET: &str = "file?signature=abc";
const REDIRECT: &str = "Location: https://release-assets.githubusercontent.com/github/file?signature=abc\r\n";

/// The files of one provider in a set: one rule that finds `mark`.
fn files(version: &str, mark: &str) -> [(String, String); 2] {
    let rule = format!("rule R {{ meta: author = \"Test\" strings: $a = \"{mark}\" condition: $a }}\n");
    let id = format!("bundled-{}-0123456789ab-{:08x}", &version[..8], version[9..].parse::<u32>().unwrap());
    let list = json!([{ "name": "a.yar", "format": "yara", "size": rule.len(), "sha256": format!("{:x}", Sha256::digest(&rule)) }]);
    let m = json!({ "provider": PROVIDER, "id": id, "imported_at": "2026-12-22T00:00:00Z", "files": list });
    [(format!("signatures/{PROVIDER}/a.yar"), rule), (format!("signatures/{PROVIDER}/manifest.json"), m.to_string())]
}

fn signed(k: &Key, version: &str, program: &str) -> Set {
    let f = files(version, &format!("MARK-{version}"));
    k.set(version, program, &f.each_ref().map(|(n, d)| (n.as_str(), d.as_str())))
}
fn archive(s: &Set) -> Vec<u8> {
    tar(&entries(s))
}
fn release(tag: &str, draft: bool, pre: bool) -> serde_json::Value {
    json!({ "tag_name": tag, "draft": draft, "prerelease": pre, "assets": [{ "browser_download_url": "https://elsewhere.example/x" }] })
}

struct Host {
    dir: PrivateDir,
    key: Key,
    server: Server,
    targets: Arc<Mutex<Vec<String>>>,
}

struct Run {
    code: Option<i32>,
    text: String,
}

impl Host {
    /// The program package with rules of version BASE, in use.
    fn new() -> Self {
        Self::with(key(1))
    }
    fn with(key: Key) -> Self {
        let server = Server::start(false);
        let (port, targets) = server.proxy();
        let h = Host { dir: PrivateDir::new("updater-rules"), key, server, targets };
        let def = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../data/feeds/{PROVIDER}.toml"));
        h.w(&format!("usr/share/imvscan/feeds/{PROVIDER}.toml"), fs::read_to_string(def).unwrap());
        for (n, d) in files(BASE, "MARK-OLD") {
            h.w(&format!("usr/share/imvscan/{n}"), d);
        }
        h.w("usr/share/imvscan/rule-set.json", json!({ "version": BASE }).to_string());
        h.w("etc/imvscan/imvscan.toml", format!("[update]\nproxy = \"http://127.0.0.1:{port}\"\n"));
        h.w("trusted.pem", server::pem(&h.server.root));
        h.w("key/fingerprint", h.key.pair_fingerprint());
        h.w("key/release-key.asc", &h.key.public);
        let p = h.paths();
        let reg = imvscan::feeds::Registry::load(&p).unwrap();
        generation::provision(&p, &reg, "2026-12-24T00:00:00Z", 0, &heavy::Gate::open()).unwrap();
        assert_eq!(h.active(), ("000001".into(), "MARK-OLD".into()));
        h
    }
    fn paths(&self) -> Paths {
        Paths::resolve(Some(&self.dir), false).unwrap()
    }
    fn w(&self, rel: &str, d: impl AsRef<[u8]>) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, d).unwrap();
    }
    fn command(&self) -> Command {
        self.command_of(&["rules"])
    }
    fn command_of(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan-update"));
        c.arg("--root").arg(&*self.dir).args(args).env_clear().stdin(Stdio::null());
        c.env("SSL_CERT_FILE", self.dir.join("trusted.pem")).env("IMVSCAN_TEST_RELEASE_KEY", self.dir.join("key"));
        c
    }
    fn done(c: &mut Command) -> Run {
        let o = c.output().unwrap();
        Run { code: o.status.code(), text: String::from_utf8([o.stdout, o.stderr].concat()).unwrap() }
    }
    fn run(&self) -> Run {
        Self::done(&mut self.command())
    }
    fn publish(&self, version: &str, archive: Vec<u8>) {
        self.list(json!([release(&format!("rules-{version}"), false, false)]));
        self.file(version, Answer::Status(302, REDIRECT.into()));
        self.server.answer(ASSET, Answer::File(archive, "x"));
    }
    fn list(&self, v: serde_json::Value) {
        self.page(1, v);
    }
    fn page(&self, n: usize, v: serde_json::Value) {
        self.server.answer(&format!("releases?per_page=30&page={n}"), Answer::File(v.to_string().into_bytes(), "l"));
    }
    fn file(&self, version: &str, a: Answer) {
        self.server.answer(&format!("imvscan-rules-{version}.tar.gz"), a);
    }
    /// The active generation and what its rule finds.
    fn active(&self) -> (String, String) {
        let p = self.paths();
        let id = generation::current(&p).unwrap().unwrap();
        let rule = fs::read_to_string(p.signatures.join("generations").join(&id).join(format!("sources/{PROVIDER}/a.yar"))).unwrap();
        (id, rule.split('"').nth(3).unwrap().to_string())
    }
    /// The installed downloads. Beside them only the list of revoked keys may be there.
    fn sets(&self) -> Vec<String> {
        let d = fs::read_dir(self.paths().rule_sets).into_iter().flatten().flatten();
        d.map(|e| e.file_name().into_string().unwrap()).filter(|n| n != "known-keys.json").collect()
    }
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.targets.lock().unwrap())
    }
}

#[test]
fn a_new_set_is_checked_and_put_into_use() {
    let h = Host::new();
    h.publish(NEW, archive(&signed(&h.key, NEW, "0.3.0")));
    let o = h.run();
    assert_eq!(o.code, Some(0), "{}", o.text);
    let steps = ["Checking for updates", "Downloading", "Verifying signature", "Verifying integrity", "Compiling", "Activating"];
    let lines: Vec<&str> = o.text.lines().filter(|l| l.ends_with(" OK")).collect();
    assert_eq!(lines.len(), steps.len(), "{}", o.text);
    assert!(lines.iter().zip(steps).all(|(l, s)| l.starts_with(s)), "{}", o.text);
    assert_eq!((h.active(), h.sets()), (("000002".into(), format!("MARK-{NEW}")), vec![NEW.to_string()]));
    // Exact hosts, and nothing that names this server or its owner.
    assert_eq!(h.asked(), ["api.github.com:443", "github.com:443", "release-assets.githubusercontent.com:443"]);
    let requests = h.server.requests();
    assert!(requests[1].starts_with(&format!("GET /itcmsgr/imvscan/releases/download/rules-{NEW}/imvscan-rules-{NEW}.tar.gz ")));
    for r in requests {
        let r = r.to_lowercase();
        assert!(r.contains("user-agent: imvscan/") && !r.contains("authorization") && !r.contains("cookie"), "{r}");
    }

    // Again: one request, no other generation.
    h.list(json!([release(&format!("rules-{NEW}"), false, false)]));
    let o = h.run();
    assert!(o.code == Some(0) && o.text.contains("Nothing new"), "{}", o.text);
    assert_eq!((h.asked().len(), h.active().0), (1, "000002".to_string()));
}

/// The set stays installed, and the next run uses it without a download.
#[test]
fn a_set_that_a_long_scan_keeps_from_use_is_used_by_the_next_run() {
    let h = Host::new();
    let paths = h.paths();
    drop(Db::open(&paths.db_file()).unwrap());
    h.publish(NEW, archive(&signed(&h.key, NEW, "0.3.0")));
    let busy = |_: &heavy::Gate| Host::done(h.command().env("IMVSCAN_FAULT", "error:short_timeouts"));
    let o = heavy::run((&paths, &Config::default()), JobKind::MalwareScan, &paths.signatures, Duration::ZERO, &mut |_| (), busy).unwrap();
    assert_eq!((o.code, h.active().0.as_str(), h.sets()), (Some(2), "000001", vec![NEW.to_string()]), "{}", o.text);
    let waiting = || rules_wait::rule_set(&paths, &Db::open_read(&paths.db_file()).unwrap()).unwrap().map(|w| w.times);
    assert_eq!(waiting(), Some(1));
    h.asked();
    h.list(json!([release(&format!("rules-{NEW}"), false, false)]));
    let o = h.run();
    assert_eq!((o.code, h.active().1, h.asked().len()), (Some(0), format!("MARK-{NEW}"), 1), "{}", o.text);
    assert_eq!(waiting(), None);
}

#[test]
fn only_a_published_newer_set_is_requested() {
    let h = Host::new();
    h.list(json!([
        release("v0.4.0", false, false),
        release("rules-20270101.1", true, false),
        release("rules-20270102.1", false, true),
        release("rules-20270103.1/../x", false, false),
        release("rules-20270230.1", false, false),
        release("20270104.1", false, false),
        release(&format!("rules-{BASE}"), false, false),
        release("rules-20250101.9", false, false),
        { "name": "no tag" }
    ]));
    let o = h.run();
    assert!(o.code == Some(0) && o.text.contains(&format!("version {BASE}")), "{}", o.text);
    assert_eq!((h.asked().len(), h.active().0, h.sets().len()), (1, "000001".to_string(), 0));
    assert!(o.text.contains(&format!("newest published rule set is {BASE} of 2026-12-22")), "{}", o.text);
}

/// Program and rules are released in one project, so the rules can be behind many releases of the program.
#[test]
fn the_rules_are_found_behind_other_releases_or_it_is_a_failure() {
    let h = Host::new();
    let program = |n: usize| (0..n).map(|i| release(&format!("v0.3.{i}"), false, false)).collect::<Vec<_>>();
    h.page(1, json!(program(30)));
    let mut second = program(2);
    second.push(release(&format!("rules-{NEW}"), false, false));
    h.page(2, json!(second));
    h.file(NEW, Answer::Status(302, REDIRECT.into()));
    h.server.answer(ASSET, Answer::File(archive(&signed(&h.key, NEW, "0.3.0")), "x"));
    let o = h.run();
    assert!(o.code == Some(0) && o.text.contains(&format!("newest published rule set is {NEW} of 2026-12-23")), "{}", o.text);
    assert_eq!(h.active().1, format!("MARK-{NEW}"));

    // None at all: the end of the list, exactly full pages, and the limit.
    for (pages, last, read) in [(1, 0, 0), (1, 29, 29), (2, 0, 30), (10, 30, 300)] {
        h.asked();
        for n in 1..=pages {
            h.page(n, json!(program(if n == pages { last } else { 30 })));
        }
        let o = h.run();
        assert!(o.code == Some(2) && o.text.contains(&format!("no rule set among the {read} newest releases")), "{}", o.text);
        assert!(!o.text.contains("Nothing new") && o.text.contains("were not changed"), "{}", o.text);
        assert_eq!(h.asked().len(), pages);
    }
}

#[test]
fn a_refused_set_is_named_and_the_version_in_use_counts() {
    let h = Host::new();
    h.publish(NEW, archive(&signed(&h.key, NEW, "0.3.0")));
    assert_eq!(h.run().code, Some(0));
    let set = h.paths().rule_sets.join(NEW);
    let rule = set.join(format!("signatures/{PROVIDER}/a.yar"));
    fs::write(&rule, "damaged").unwrap();
    let refused = format!("The installed rule set {NEW} of ");
    let older = "20261222.5";
    h.asked();
    h.list(json!([release(&format!("rules-{older}"), false, false)]));
    let o = h.run();
    assert!(o.code == Some(0) && o.text.contains(&refused) && o.text.contains("damaged"), "{}", o.text);
    assert!(o.text.contains(&format!("the rules in use have version {NEW}")), "{}", o.text);
    assert_eq!((h.asked().len(), h.sets(), h.active().1), (1, vec![NEW.to_string()], format!("MARK-{NEW}")));

    // The same version repairs it.
    h.publish(NEW, archive(&signed(&h.key, NEW, "0.3.0")));
    let o = h.run();
    assert!(o.code == Some(0) && o.text.contains(&refused) && o.text.contains("is installed"), "{}", o.text);
    assert_ne!(fs::read_to_string(&rule).unwrap(), "damaged");
    h.list(json!([release(&format!("rules-{NEW}"), false, false)]));
    let o = h.run();
    assert!(o.code == Some(0) && !o.text.contains("refused"), "{}", o.text);

    // A version whose signature is refused does not keep a good set away.
    fs::write(set.join(imvscan::ruleset::SIGNATURE), h.key.sign(b"something else", noon(NEW))).unwrap();
    h.publish(older, archive(&signed(&h.key, older, "0.3.0")));
    let o = h.run();
    assert!(o.text.contains(&refused) && o.text.contains(&format!("Rule set {older} is installed")), "{}", o.text);
}

#[test]
fn whatever_fails_the_rules_in_use_stay() {
    let h = Host::new();
    let good = signed(&h.key, NEW, "0.3.0");
    let list = || h.list(json!([release(&format!("rules-{NEW}"), false, false)]));
    let fails = |name: &str, expected: &str| {
        let o = h.run();
        assert_eq!(o.code, Some(2), "{name}: {}", o.text);
        assert!(o.text.contains("FAILED") && o.text.contains("were not changed") && o.text.contains(expected), "{name}: {}", o.text);
        assert!(!o.text.contains("signature=abc") && !o.text.contains("subscription"), "{name}: {}", o.text);
        assert_eq!((h.active(), h.sets()), (("000001".into(), "MARK-OLD".into()), Vec::new()), "{name}");
    };

    // The list.
    for (a, expected) in [
        (Answer::Status(403, String::new()), "Try again later"),
        (Answer::Status(429, "Retry-After: 60\r\n".into()), "Try again later"),
        (Answer::Status(500, String::new()), "HTTP 500"),
        (Answer::File(b"<html>".to_vec(), "x"), "does not understand"),
        (Answer::File(b"{}".to_vec(), "x"), "does not understand"),
        (Answer::Announce(5 << 20, Vec::new()), "larger than permitted"),
        // The list has no redirect, not even to a host that has the archives.
        (Answer::Status(302, REDIRECT.into()), "does not know"),
    ] {
        h.server.answer("releases?per_page=30&page=1", a);
        fails(expected, expected);
    }

    // The archive.
    for (a, expected) in [
        (Answer::Status(404, String::new()), "HTTP 404"),
        (Answer::Announce(imvscan::ruleset::MAX_ARCHIVE + 1, Vec::new()), "larger than permitted"),
        (Answer::Announce(1000, vec![1; 10]), "cut before the end"),
        (Answer::Status(302, "Location: http://github.com/x\r\n".into()), "does not know"),
        (Answer::Status(302, "Location: https://elsewhere.example/x\r\n".into()), "does not know"),
        (Answer::Status(302, "Location: https://release-assets.githubusercontent.com.elsewhere.example/x\r\n".into()), "does not know"),
        (Answer::File(b"<html>".to_vec(), "x"), "archive cannot be used"),
    ] {
        list();
        h.file(NEW, a);
        fails(expected, expected);
    }
    assert!(h.asked().iter().all(|t| !t.contains("elsewhere")), "no connection to another host");

    // The set.
    let mut changed = good.clone();
    changed.get_mut(&format!("signatures/{PROVIDER}/a.yar")).unwrap().push(b'\n');
    for (set, expected) in [
        (signed(&key(2), NEW, "0.3.0"), "signature not accepted"),
        (changed, "damaged"),
        (signed(&h.key, NEW, "99.0.0"), "Update iMVScan first"),
        (signed(&h.key, "20261224.1", "0.3.0"), "not 20261223.1"),
        (signed(&h.key, BASE, "0.3.0"), "not 20261223.1"),
    ] {
        h.publish(NEW, archive(&set));
        fails(expected, expected);
    }

    // And then it works.
    h.publish(NEW, archive(&good));
    assert_eq!(h.run().code, Some(0));
    assert_eq!(h.active().1, format!("MARK-{NEW}"));
}

#[test]
fn a_killed_run_is_repaired_by_the_next() {
    for (point, installed) in [("rule_set_before_publish", false), ("compile_before_publish", true)] {
        let h = Host::new();
        let set = archive(&signed(&h.key, NEW, "0.3.0"));
        h.publish(NEW, set.clone());
        assert_eq!(Host::done(h.command().env("IMVSCAN_FAULT", format!("kill:{point}"))).code, None, "{point}");
        assert_eq!((h.active().0, h.sets().contains(&NEW.to_string())), ("000001".to_string(), installed), "{point}");
        h.publish(NEW, set);
        let o = h.run();
        assert_eq!((o.code, h.active().1), (Some(0), format!("MARK-{NEW}")), "{point}: {}", o.text);
    }
}

/// After a set of the project revoked the stolen key, a newer set of the thief is refused. The other way round: once
/// the revocation is known, the rules of the thief go, and their high version keeps no good set away.
#[test]
fn a_stolen_key_does_not_come_back() {
    let (_, owner) = stolen(3);
    let h = Host::with(stolen(3).0);
    let later = "20261224.1";
    h.publish(NEW, archive(&signed(&owner, NEW, "0.3.0")));
    assert_eq!(h.run().code, Some(0));
    h.publish(later, archive(&signed(&h.key, later, "0.3.0")));
    let o = h.run();
    assert!(o.code == Some(2) && o.text.contains("REVOKED: the signing key"), "{}", o.text);
    assert_eq!((h.active().1, h.sets()), (format!("MARK-{NEW}"), vec![NEW.to_string()]));

    for (offered, active) in [(NEW, format!("MARK-{NEW}")), (BASE, "MARK-OLD".to_string())] {
        let h = Host::with(stolen(3).0);
        h.publish(later, archive(&signed(&h.key, later, "0.3.0")));
        assert_eq!((h.run().code, h.active().1), (Some(0), format!("MARK-{later}")));
        // A new program with the revocation in it.
        h.w("key/release-key.asc", &owner.public);
        h.publish(offered, archive(&signed(&owner, offered, "0.3.0")));
        let o = h.run();
        assert!(o.code == Some(0) && o.text.contains("REVOKED"), "{}", o.text);
        assert_eq!(h.active().1, active, "{}", o.text);
        let r = generation::included::included_rules(&h.paths(), "2026-12-24");
        assert!(r.in_use.is_some_and(|u| u.signature != "revoked"));
    }
}

/// The rules in use are signed with a stolen key, and the program learns it. An update of another provider
/// does not keep them, also not when a free provider was only in the stolen set and has no rules any more.
#[test]
fn an_update_of_a_provider_does_not_keep_revoked_rules() {
    const OTHER: &str = "securiteinfo";
    const FREE: &str = "eset-malware-ioc";
    let (thief, owner) = stolen(3);
    let h = Host::with(thief);
    for p in [OTHER, FREE] {
        let def = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../data/feeds/{p}.toml"));
        h.w(&format!("usr/share/imvscan/feeds/{p}.toml"), fs::read_to_string(def).unwrap());
    }
    let mine = files(NEW, "MARK-STOLEN");
    let free = files(NEW, "MARK-FREE").map(|(n, d)| (n.replace(PROVIDER, FREE), d.replace(PROVIDER, FREE)));
    let all: Vec<(&str, &str)> = mine.iter().chain(&free).map(|(n, d)| (n.as_str(), d.as_str())).collect();
    h.publish(NEW, archive(&h.key.set(NEW, "0.3.0", &all)));
    assert_eq!((h.run().code, h.active().1), (Some(0), "MARK-STOLEN".into()));

    let permitted = "[authorization]\nstatus = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true\n";
    let dir = h.dir.join("in");
    h.w(&format!("etc/imvscan/feeds.d/{OTHER}.toml"), format!("[feed]\nenabled = true\nimport_dir = \"{}\"\n{permitted}", dir.display()));
    // One update of the provider: the text, what the free rules find, how many FREE has, and their state.
    let update = |n: usize| {
        h.w("in/a.ndb", (0..n).map(|i| format!("N{i}:0:*:6d61726b65722d{i:02}\n")).collect::<String>());
        let o = Host::done(h.command_of(&["update", OTHER]).env("IMVSCAN_FAULT", "error:short_timeouts"));
        let p = h.paths();
        let m = generation::read_manifest(&p, &generation::current(&p).unwrap().unwrap()).unwrap();
        assert_eq!((o.code, m.rules_of(OTHER).0), (Some(0), n as u64), "{}", o.text);
        let r = generation::included::included_rules(&p, "2026-12-24").in_use.unwrap();
        (o.text, h.active().1, m.rules_of(FREE).0, r.signature == "revoked")
    };
    // Not known yet: the rules in use stay.
    let (text, mark, free, revoked) = update(2);
    assert_eq!((mark.as_str(), free, revoked, text.contains("REVOKED")), ("MARK-STOLEN", 1, false, false), "{text}");
    // A new program with the revocation in it.
    h.w("key/release-key.asc", &owner.public);
    let (text, mark, free, revoked) = update(3);
    assert_eq!((mark.as_str(), free, revoked), ("MARK-OLD", 0, false), "{text}");
    assert!(text.contains("the included rules in use before are REVOKED and were replaced"), "{text}");
}

#[test]
fn a_rollback_ends_with_the_next_newer_set() {
    let h = Host::new();
    h.publish(NEW, archive(&signed(&h.key, NEW, "0.3.0")));
    assert_eq!(h.run().code, Some(0));
    generation::rollback(&h.paths(), 0, &heavy::Gate::open()).unwrap();
    // The same version again does not undo the choice.
    h.list(json!([release(&format!("rules-{NEW}"), false, false)]));
    let o = h.run();
    assert!(o.code == Some(0) && h.active().1 == "MARK-OLD", "{}", o.text);
    h.publish("20261224.1", archive(&signed(&h.key, "20261224.1", "0.3.0")));
    let o = h.run();
    assert!(o.code == Some(0) && h.active().1 == "MARK-20261224.1", "{}", o.text);
}

#[test]
fn without_a_release_key_or_a_network_nothing_happens() {
    let h = Host::new();
    let o = Host::done(h.command().env_remove("IMVSCAN_TEST_RELEASE_KEY"));
    assert!(o.code == Some(3) && o.text.contains("signed rule updates are not available in this version"), "{}", o.text);
    assert!(h.asked().is_empty(), "nothing was requested");
    // The help says the same. A build with a key describes the command.
    for (key, yes, no) in [(false, "Not available in this version", "GitHub"), (true, "GitHub", "Not available")] {
        let mut c = h.command();
        if !key {
            c.env_remove("IMVSCAN_TEST_RELEASE_KEY");
        }
        let t = Host::done(c.arg("--help")).text;
        assert!(t.contains(yes) && !t.contains(no), "{t}");
    }
    h.w("etc/imvscan/imvscan.toml", "[update]\nproxy = \"http://127.0.0.1:1\"\n");
    let o = h.run();
    assert!(o.code == Some(2) && o.text.contains("were not changed"), "{}", o.text);
    assert_eq!(h.active().0, "000001");
}
