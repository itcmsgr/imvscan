// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The updater from end to end against a server on the loopback address, with invented keys and rules
// Implements: ADR-034, ADR-037
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — end-to-end tests of the updater
// =============================================================================
//! No provider is contacted and no rule is real. The definitions are the shipped ones of both providers, with
//! the address of the test server and its permission. After every run the whole root and all output are
//! searched for the key: only the key file may contain it.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use imvscan::feeds::{Registry, view};
use imvscan::generation;
use imvscan::platform::paths::Paths;
use imvscan::state::{Db, updates::UpdateHistory};

#[path = "../../tests/support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;
#[path = "support/server.rs"]
mod server;
use server::{Answer, Server};

const KEY: &str = "INVENTEDkey0123456789abcdef";
/// Provider, a file with patterns, a file with hashes.
const PROVIDERS: [(&str, &str, &str); 2] =
    [("securiteinfo", "javascript.ndb", "securiteinfo.hdb"), ("malwareexpert", "malware.expert.ndb", "malware.expert.hdb")];

fn patterns(tag: &str, n: usize) -> Vec<u8> {
    let hex = |s: String| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    (0..n).map(|i| format!("{tag}{i}:0:*:{}\n", hex(format!("marker-{tag}-{i}")))).collect::<String>().into_bytes()
}
fn hashes(n: usize) -> Vec<u8> {
    (0..n).map(|i| format!("{i:032x}:{}:H{i}\n", 100 + i)).collect::<String>().into_bytes()
}

struct Run {
    code: Option<i32>,
    text: String,
}

struct Root {
    dir: PrivateDir,
    provider: &'static str,
    files: [&'static str; 2],
    trusted: PathBuf,
}

impl Root {
    /// The shipped definition with the address of `s`, and everything set up but not downloaded.
    fn new((provider, a, b): (&'static str, &'static str, &'static str), s: &Server) -> Self {
        let r = Self::empty((provider, a, b), s);
        r.w(
            &format!("etc/imvscan/feeds.d/{provider}.toml"),
            format!(
                "[feed]\nenabled = true\n[authorization]\nstatus = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true\n[databases]\nenabled = [\"{a}\", \"{b}\"]\n"
            ),
        );
        let o = r.input(&["key", "set", provider, "--key-stdin"], KEY);
        assert_eq!(o.code, Some(0), "{}", o.text);
        r
    }

    fn empty((provider, a, b): (&'static str, &'static str, &'static str), s: &Server) -> Self {
        let dir = PrivateDir::new("updater");
        let r = Root { trusted: dir.join("trusted.pem"), dir, provider, files: [a, b] };
        let shipped = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../data/feeds/{provider}.toml"))).unwrap();
        let mut skip = false;
        let mut def = String::new();
        for l in shipped.lines().filter(|l| !l.starts_with("address = ")) {
            // The refusal becomes a permission.
            if l.starts_with("way = \"native-https\"") {
                skip = true;
            } else if l.is_empty() {
                skip = false;
            }
            if skip && l.starts_with("reason") {
                continue;
            }
            def += if skip && l == "allowed = false" { "allowed = true" } else { l };
            def += "\n";
            if l.starts_with("provider_tool") {
                def += &format!("address = \"https://localhost:{}/get/{{key}}/{{file}}\"\n", s.port);
            }
        }
        r.w(&format!("usr/share/imvscan/feeds/{provider}.toml"), def);
        r.w("trusted.pem", server::pem(&s.root));
        r
    }

    fn w(&self, rel: &str, text: impl AsRef<[u8]>) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan-update"));
        c.arg("--root").arg(&*self.dir).args(args).env_clear().env("SSL_CERT_FILE", &self.trusted);
        // Must be ignored: nothing listens there.
        c.env("HTTPS_PROXY", "http://127.0.0.1:1").env("ALL_PROXY", "http://127.0.0.1:1");
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }

    fn done(&self, o: std::process::Output) -> Run {
        let text = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned();
        self.no_key(&text);
        Run { code: o.status.code(), text }
    }
    fn run(&self, args: &[&str]) -> Run {
        self.done(self.command(args).output().unwrap())
    }
    fn input(&self, args: &[&str], input: &str) -> Run {
        let mut c = self.command(args).stdin(Stdio::piped()).spawn().unwrap();
        // It may refuse before it reads.
        let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
        self.done(c.wait_with_output().unwrap())
    }
    /// One update of the provider.
    fn update(&self) -> Run {
        self.run(&["update", self.provider])
    }
    fn fault(&self, fault: &str) -> Run {
        self.done(self.command(&["update", self.provider]).env("IMVSCAN_FAULT", fault).output().unwrap())
    }

    /// The key is nowhere but in its file.
    fn no_key(&self, text: &str) {
        assert!(!text.contains(KEY), "the key is in the output: {text}");
        let mut dirs = vec![self.dir.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for e in fs::read_dir(d).unwrap().flatten() {
                let p = e.path();
                let t = e.file_type().unwrap();
                if t.is_dir() {
                    dirs.push(p);
                } else if t.is_file() && !p.starts_with(self.dir.join("etc/imvscan/secrets.d")) && !p.ends_with("freshclam.conf") {
                    let b = fs::read(&p).unwrap();
                    assert!(!b.windows(KEY.len()).any(|w| w == KEY.as_bytes()), "the key is in {}", p.display());
                }
            }
        }
    }

    fn paths(&self) -> Paths {
        Paths::resolve(Some(&self.dir), false).unwrap()
    }
    fn history(&self) -> UpdateHistory {
        Db::open_read(&self.paths().db_file()).unwrap().feed_update_history(self.provider).unwrap()
    }
    /// The provider in `imvscan feeds status --json`.
    fn view(&self) -> serde_json::Value {
        let (p, now) = (self.paths(), imvscan::state::now());
        let unix = imvscan::state::jobs::unix_now();
        view::status(&p, &Registry::load(&p).unwrap(), Some(self.provider), &now[..10], unix).unwrap()["providers"][0].clone()
    }
    /// The active generation and the number of active rules of the provider.
    fn active(&self) -> (String, u64) {
        let p = self.paths();
        let id = generation::current(&p).unwrap().unwrap();
        let n = generation::read_manifest(&p, &id).unwrap().rules_of(self.provider).0;
        (id, n)
    }
    /// The last attempt began this much earlier.
    fn earlier(&self, seconds: i64) {
        let db = rusqlite::Connection::open(self.paths().db_file()).unwrap();
        db.execute("UPDATE feed_updates SET started_unix = started_unix - ?1", [seconds]).unwrap();
    }
    fn both(&self, s: &Server, a: Answer, b: Answer) {
        s.answer(self.files[0], a);
        s.answer(self.files[1], b);
    }
    /// Files in use: ten patterns and two hashes. The waiting time is over.
    fn with_rules(&self, s: &Server) -> (String, u64) {
        self.both(s, Answer::File(patterns("A", 10), "a1"), Answer::File(hashes(2), "b1"));
        let o = self.update();
        assert_eq!((o.code, self.active().1), (Some(0), 12), "{}", o.text);
        self.earlier(3601);
        self.active()
    }
}

fn each(test: impl Fn(Root, Server)) {
    for p in PROVIDERS {
        let s = Server::start(false);
        test(Root::new(p, &s), s);
    }
}

#[test]
fn first_download_unchanged_and_new_files() {
    each(|r, s| {
        let first = r.with_rules(&s);
        let asked = s.requests();
        assert_eq!(asked.len(), 2);
        assert!(asked[0].starts_with(&format!("GET /get/{KEY}/{} HTTP/1.1\r\n", r.files[0])), "{}", asked[0]);
        let agent = format!("user-agent: iMVScan/{}\r\n", env!("CARGO_PKG_VERSION"));
        assert!(
            asked[0].to_ascii_lowercase().contains(&agent.to_ascii_lowercase()) && !asked[0].to_ascii_lowercase().contains("if-none-match")
        );

        // Not changed: asked with a condition, nothing is compiled.
        r.both(&s, Answer::Status(304, String::new()), Answer::Status(304, String::new()));
        let o = r.update();
        assert!(o.code == Some(0) && o.text.contains("nothing new"), "{}", o.text);
        assert!(s.requests()[2].to_ascii_lowercase().contains("if-none-match: \"a1\""));
        assert_eq!((r.active(), r.history().last_success.unwrap().outcome.as_str()), (first.clone(), "unchanged"));

        // One file is new.
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::Status(304, String::new()));
        let o = r.update();
        assert!(o.code == Some(0) && o.text.contains("13 active rules, 12 before"), "{}", o.text);
        let h = r.history().last_success.unwrap();
        assert_eq!((h.mode.as_str(), h.outcome.as_str(), h.rules_after), ("native-https", "updated", Some(13)));
        assert!(!r.paths().feeds_state.join(r.provider).join("incoming").exists());
    });
}

#[test]
fn no_second_download_within_the_hour() {
    each(|r, s| {
        r.with_rules(&s);
        r.earlier(-3601);
        let o = r.update();
        assert!(o.code == Some(0) && o.text.contains("no download before"), "{}", o.text);
        assert_eq!(s.requests().len(), 2);
        r.earlier(3601);
        r.both(&s, Answer::Status(304, String::new()), Answer::Status(304, String::new()));
        assert!(r.update().text.contains("nothing new"));
        assert_eq!(s.requests().len(), 4);
    });
}

#[test]
fn with_little_free_space_nothing_is_requested_and_the_next_run_need_not_wait() {
    each(|r, s| {
        let first = r.with_rules(&s);
        let o = r.fault("space:40:1000");
        assert!(o.code == Some(2) && o.text.contains("postponed") && o.text.contains("less than 5 % free in "), "{}", o.text);
        assert_eq!((s.requests().len(), r.active()), (2, first));
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::Status(304, String::new()));
        let o = r.update();
        assert!(o.code == Some(0) && o.text.contains("13 active rules, 12 before"), "{}", o.text);
    });
}

/// Every failure: what is shown, and that the rules stay.
#[test]
fn a_failed_download_is_named_and_changes_nothing() {
    let see = |more: &str| Answer::Status(302, format!("Location: {more}\r\n"));
    let cases: Vec<(&str, Answer, &str, &str)> = vec![
        ("denied", Answer::Status(403, String::new()), "HTTP 403 - Access denied", "Check subscription or credentials"),
        ("not_found", Answer::Status(404, String::new()), "HTTP 404 - ", "Check the selected files"),
        ("server_error", Answer::Status(500, String::new()), "HTTP 500 - ", "Try again later"),
        ("rate_limited", Answer::Status(429, "Retry-After: 7200\r\n".into()), "HTTP 429 - Too many requests", "Wait"),
        ("cut_off", Answer::Announce(5000, patterns("C", 20)), "cut before the end", "Try again later"),
        ("too_large", Answer::Announce(3 << 30, vec![]), "larger than permitted", "Leave the file out"),
        ("web_page", Answer::File(b" <!DOCTYPE html><html>log in</html>".to_vec(), "p"), "A web page came", "Check subscription"),
        ("redirect_to_http", see("http://localhost/x"), "without encryption", "Replace the key"),
        ("redirect_refused", see("https://example.com/x"), "another address", "Ask the provider"),
        ("unexpected_answer", Answer::Status(206, String::new()), "not permitted", "Ask the provider"),
        ("timeout", Answer::Silence, "No answer in time", "Check the network"),
    ];
    each(|r, s| {
        let before = r.with_rules(&s);
        for (code, answer, text, action) in &cases {
            let asked = s.requests().len();
            r.both(&s, answer.clone(), answer.clone());
            let o = r.fault("error:short_timeouts");
            assert_eq!(o.code, Some(2), "{code}: {}", o.text);
            assert!(o.text.contains(text) && o.text.contains(action) && o.text.contains("were not changed"), "{code}: {}", o.text);
            assert_eq!(r.active(), before, "{code}");
            let h = r.history().last_failure.unwrap();
            assert_eq!((h.outcome.as_str(), h.reason.as_deref()), ("failed", Some("download_failed")), "{code}");
            assert_eq!(h.databases.unwrap()[0]["result"], *code);
            let v = r.view();
            let d = v["databases"].as_array().unwrap().iter().find(|d| d["file"] == r.files[0]).unwrap();
            assert_eq!(
                (v["download"].as_str(), d["error"]["code"].as_str(), d["active"].as_bool()),
                (Some("FAILED"), Some(*code), Some(true))
            );
            let shown = view::detail_text(&v);
            assert!(shown.contains(text) && shown.contains(action) && !d["last_update"].is_null(), "{code}: {shown}");
            assert!(s.requests().len() - asked <= 2, "{code}: a request was repeated");
            // What the server did not use up.
            while s.requests().len() - asked < 2 && s.skip(r.files[1]) {}
            r.earlier(100_000);
        }
        // The same data comes again after all this.
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(3), "b2"));
        assert_eq!((r.update().code, r.active().1), (Some(0), 14));
    });
}

#[test]
fn the_waiting_time_of_the_server_counts() {
    each(|r, s| {
        r.with_rules(&s);
        s.answer(r.files[0], Answer::Status(429, "Retry-After: 7200\r\n".into()));
        assert_eq!(r.update().code, Some(2));
        assert_eq!(s.requests().len(), 3, "the other file is not requested");
        r.earlier(3601);
        let o = r.update();
        assert!(o.text.contains("no download before"), "{}", o.text);
        assert_eq!(s.requests().len(), 3);
        r.earlier(3600);
        r.both(&s, Answer::Status(304, String::new()), Answer::Status(304, String::new()));
        assert_eq!((r.update().code, s.requests().len()), (Some(0), 5));
    });
}

#[test]
fn a_file_that_is_missing_makes_the_run_a_failure_but_the_others_are_used() {
    each(|r, s| {
        r.with_rules(&s);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::Status(404, String::new()));
        let o = r.update();
        assert_eq!(o.code, Some(2));
        assert!(o.text.contains("FAILED in part") && o.text.contains(r.files[1]), "{}", o.text);
        assert_eq!(r.active().1, 13, "the last good file stays for the one that is missing");
        let h = r.history();
        assert_eq!(h.last_failure.unwrap().reason.as_deref(), Some("some_files_failed"));
        assert_eq!(h.last_success.unwrap().rules_after, Some(12));
    });
}

/// Files that iMVScan refuses are asked for again, without the condition of the refused ones.
#[test]
fn refused_files_are_requested_again() {
    each(|r, s| {
        let before = r.with_rules(&s);
        r.both(&s, Answer::File(b"no rule at all\n".to_vec(), "bad"), Answer::Status(304, String::new()));
        let o = r.update();
        assert!(o.code == Some(2) && o.text.contains("were not changed"), "{}", o.text);
        assert_eq!(r.active(), before);
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::Status(304, String::new()));
        assert_eq!((r.update().code, r.active().1), (Some(0), 13));
        assert!(!s.requests().iter().any(|q| q.contains("\"bad\"")));
    });
}

#[test]
fn a_killed_download_changes_nothing() {
    each(|r, s| {
        let before = r.with_rules(&s);
        s.answer(r.files[0], Answer::Silence);
        let mut c = r.command(&["update", r.provider]).spawn().unwrap();
        while s.requests().len() < 3 {
            std::thread::sleep(Duration::from_millis(20));
        }
        // No core dump, and no other process of this user may read its memory.
        let limits = fs::read_to_string(format!("/proc/{}/limits", c.id())).unwrap_or_default();
        assert!(
            limits.is_empty() || limits.lines().any(|l| l.starts_with("Max core file size") && l.split_whitespace().nth(4) == Some("0")),
            "{limits}"
        );
        let line = fs::read(format!("/proc/{}/cmdline", c.id())).unwrap();
        assert!(!String::from_utf8_lossy(&line).contains(KEY));
        c.kill().unwrap();
        r.done(c.wait_with_output().unwrap());
        assert_eq!((r.active(), r.history().last_attempt.unwrap().outcome.as_str()), (before, "killed"));
        assert!(r.update().text.contains("no download before"), "it may have asked");
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(3), "b2"));
        assert_eq!((r.update().code, r.active().1), (Some(0), 14));
    });
}

/// Killed between the two steps: the files wait, and the next run uses them without another request.
#[test]
fn downloaded_files_wait_for_the_second_step() {
    each(|r, s| {
        r.with_rules(&s);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(3), "b2"));
        assert_eq!(r.fault("kill:feed_update_downloaded").code, None);
        assert_eq!((r.active().1, r.history().last_attempt.unwrap().outcome.as_str()), (12, "downloaded"));
        let o = r.run(&["apply"]);
        assert_eq!((o.code, r.active().1, s.requests().len()), (Some(0), 14, 4), "{}", o.text);
        assert_eq!(r.run(&["apply"]).code, Some(0));
        // The two steps of the timer.
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("C", 12), "a3"), Answer::Status(304, String::new()));
        assert_eq!((r.run(&["download"]).code, r.active().1), (Some(0), 14));
        assert_eq!((r.run(&["apply"]).code, r.active().1), (Some(0), 15));
    });
}

#[test]
fn a_wrong_certificate_ends_it_before_the_request() {
    for p in PROVIDERS {
        let (other, expired) = (Server::start(false), Server::start(true));
        let s = Server::start(false);
        let r = Root::new(p, &s);
        r.w("trusted.pem", server::pem(&other.root));
        let o = r.update();
        assert!(o.code == Some(2) && o.text.contains("The certificate is not valid"), "{}", o.text);
        assert!(s.requests().is_empty());
        let r = Root::new(p, &expired);
        let o = r.update();
        assert!(o.code == Some(2) && o.text.contains("The certificate is not valid"), "{}", o.text);
        assert!(expired.requests().is_empty());
        // No certificates at all: a clear text, no way around.
        r.w("trusted.pem", "");
        let o = r.update();
        assert!(o.code == Some(3) && o.text.contains("ca-certificates"), "{}", o.text);
    }
}

#[test]
fn without_a_network_the_rules_stay() {
    each(|r, s| {
        let before = r.with_rules(&s);
        let def = r.dir.join(format!("usr/share/imvscan/feeds/{}.toml", r.provider));
        let text = fs::read_to_string(&def).unwrap();
        fs::write(&def, text.replace(&format!("localhost:{}", s.port), "localhost:1")).unwrap();
        let o = r.update();
        assert!(o.code == Some(2) && o.text.contains("No connection"), "{}", o.text);
        assert_eq!(r.active(), before);
        // Nothing was asked, so there is no waiting time.
        fs::write(&def, text).unwrap();
        r.both(&s, Answer::Status(304, String::new()), Answer::Status(304, String::new()));
        assert_eq!(r.update().code, Some(0));
    });
}

#[test]
fn after_the_end_of_a_licence_nothing_is_requested_until_it_is_renewed() {
    each(|r, s| {
        r.with_rules(&s);
        let f = r.dir.join(format!("etc/imvscan/feeds.d/{}.toml", r.provider));
        let text = fs::read_to_string(&f).unwrap();
        let until = |d: &str| fs::write(&f, text.replace("local_compilation", &format!("expires = \"{d}\"\nlocal_compilation"))).unwrap();
        until("2020-01-01");
        let o = r.update();
        assert!(o.code == Some(3) && o.text.contains("expired on 2020-01-01"), "{}", o.text);
        assert_eq!(s.requests().len(), 2);
        until("2999-01-01");
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(3), "b2"));
        assert_eq!((r.update().code, r.active().1), (Some(0), 14));
    });
}

/// A generation that the administrator went back to stays, and the new files are ready.
#[test]
fn a_rollback_is_respected() {
    each(|r, s| {
        r.with_rules(&s);
        r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(2), "b1"));
        assert_eq!(r.update().code, Some(0));
        let (_, to, _) = generation::rollback(&r.paths(), 0).unwrap();
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("C", 12), "a3"), Answer::Status(304, String::new()));
        let o = r.update();
        assert!(o.code == Some(0) && o.text.contains("you chose a generation"), "{}", o.text);
        assert_eq!(r.active(), (to, 12));
    });
}

/// The shipped definitions do not permit a download, whatever key there is.
#[test]
fn the_shipped_definitions_permit_no_download() {
    for p in PROVIDERS {
        let s = Server::start(false);
        let r = Root::new(p, &s);
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../data/feeds/{}.toml", r.provider));
        fs::copy(shipped, r.dir.join(format!("usr/share/imvscan/feeds/{}.toml", r.provider))).unwrap();
        for args in [vec!["update", r.provider], vec!["setup", r.provider, "--yes", "--key-stdin"]] {
            let o = r.input(&args, KEY);
            assert!(o.code == Some(3) && o.text.contains("may not be downloaded by iMVScan"), "{args:?}: {}", o.text);
        }
        assert!(!r.paths().db_file().exists() && s.requests().is_empty());
    }
}

/// Files that FreshClam already has: only read, no key, no request, nothing changed there.
#[test]
fn local_files_of_freshclam_are_proposed_and_only_read() {
    for p in PROVIDERS {
        let s = Server::start(false);
        let r = Root::empty(p, &s);
        let conf = format!("DatabaseCustomURL https://example.com/{KEY}/x.ndb\nDatabaseDirectory {}\n", r.dir.join("av").display());
        r.w("etc/freshclam.conf", &conf);
        r.w(&format!("av/{}", r.files[0]), patterns("A", 10));
        r.w(&format!("av/{}", r.files[1]), hashes(2));
        r.w("av/other-provider.ndb", patterns("OTHER", 5));
        let stamp = |f: &str| (fs::read(r.dir.join(f)).unwrap(), fs::metadata(r.dir.join(f)).unwrap().modified().unwrap());
        let before = (stamp("etc/freshclam.conf"), stamp(&format!("av/{}", r.files[0])));
        let files = r.files.join(",");
        let o = r.run(&["setup", r.provider, "--yes", "--no-update", "--databases", &files]);
        assert!(o.code == Some(0) && o.text.contains("ClamAV or FreshClam of this server already has files"), "{}", o.text);
        assert!(!r.dir.join("etc/imvscan/secrets.d").exists(), "no key is needed");
        // The fault takes away the minute for which files have to be quiet.
        let o = r.fault("error:short_timeouts");
        assert_eq!((o.code, r.active().1), (Some(0), 12), "{}", o.text);
        assert_eq!(r.history().last_success.unwrap().mode, "vendor-managed");
        assert_eq!(before, (stamp("etc/freshclam.conf"), stamp(&format!("av/{}", r.files[0]))));
        assert!(s.requests().is_empty());
        assert!(r.run(&["test", r.provider]).text.contains("OK  Local directory"));
    }
}

/// Before the last question the setup names the files whose matches are not malware, as scans report them.
#[test]
fn setup_names_files_that_are_not_for_malware() {
    let p = PROVIDERS.iter().find(|p| p.0 == "securiteinfo").copied().unwrap();
    let s = Server::start(false);
    let r = Root::empty(p, &s);
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../data/feeds/securiteinfo.toml");
    fs::copy(shipped, r.dir.join("usr/share/imvscan/feeds/securiteinfo.toml")).unwrap();
    let pua = "securiteinfo-pua-app-and-vulnerabilities.ndb";
    for f in ["javascript.ndb", pua] {
        r.w(&format!("av/{f}"), patterns("A", 1));
    }
    let from = r.dir.join("av").display().to_string();
    let setup = |files: &str| r.run(&["setup", "securiteinfo", "--yes", "--no-update", "--from", &from, "--databases", files]);
    let o = setup(&format!("javascript.ndb,{pua}"));
    let want = format!("Not malware, listed as other findings: {pua} (possibly unwanted program or vulnerable version)\n");
    assert!(o.code == Some(0) && o.text.contains(&want), "{}", o.text);
    let o = setup("javascript.ndb");
    assert!(o.code == Some(0) && !o.text.contains("other findings"), "{}", o.text);
}

/// What the files need is shown before anything is stored, and only what was measured has a number.
#[test]
fn setup_shows_what_the_selected_files_need() {
    for p in PROVIDERS {
        let s = Server::start(false);
        let r = Root::empty(p, &s);
        let [a, b] = r.files;
        r.w(&format!("av/{a}"), patterns("A", 10));
        r.w(&format!("av/{b}"), hashes(2000));
        let (from, files) = (r.dir.join("av").display().to_string(), r.files.join(","));
        let args = ["setup", r.provider, "--yes", "--no-update", "--from", &from, "--databases", &files];

        // Killed while it measures: no trace.
        let mut c = r.command(&args);
        assert_eq!(c.env("IMVSCAN_FAULT", "kill:database_measured").status().unwrap().code(), None);
        assert!(!r.dir.join("etc/imvscan").exists() && !r.dir.join("var").exists());

        let shown = |lang: &str| {
            let o = r.done(r.command(&args).env("LC_ALL", lang).env("LANG", lang).output().unwrap());
            assert_eq!(o.code, Some(0), "{}", o.text);
            o.text
        };
        let t = shown("C");
        let at = |x: &str| t.find(x).unwrap_or_else(|| panic!("{x}: {t}"));
        assert!(at("signatures 10, usable 10; size ") < at("\nReady:"), "before the last question");
        for x in ["signatures 2000, usable 2000; size ", "The 2 measured files together\n      signatures 2010, usable 2010"] {
            at(x);
        }
        assert_eq!(t.matches("memory at most ").count(), 3, "{t}");
        at("Not selected: ");
        at("Not supported by iMVScan: ");
        // Nothing but the measured memory and time can differ.
        let stable = |t: &str| t.lines().map(|l| l.split("; memory").next().unwrap().to_string()).collect::<Vec<_>>();
        for lang in ["el_GR.UTF-8", "de_DE.UTF-8", "tr_TR.UTF-8"] {
            assert_eq!(stable(&shown(lang)), stable(&t), "{lang}");
        }

        // A file that is not there has a reason and no number.
        fs::remove_file(r.dir.join(format!("av/{b}"))).unwrap();
        let t = shown("C");
        assert!(t.contains(&format!("{b}\n      not measured: the file is not in ")) && !t.contains("together"), "{t}");
        // A limit that is too small is named before the last question.
        r.w("etc/imvscan/imvscan.toml", "schema_version = 1\n[limits]\nmemory_budget_mib = 1\n");
        r.w(&format!("av/{b}"), hashes(200_000));
        assert!(shown("C").contains("Your limit limits.memory_budget_mib is 1 MiB."));
        assert!(s.requests().is_empty());
    }
}

/// Before the first download nothing can be measured, and nothing is downloaded for it.
#[test]
fn setup_without_files_says_not_measured() {
    for p in PROVIDERS {
        let s = Server::start(false);
        let r = Root::empty(p, &s);
        let files = r.files.join(",");
        let args = ["setup", r.provider, "--databases", &files, "--key-stdin", "--yes"];
        let o = r.input(&[&args[..], &["--no-update"]].concat(), KEY);
        assert_eq!(o.text.matches("not measured: the file has not been downloaded yet").count(), 2, "{}", o.text);
        assert!(o.code == Some(0) && !o.text.contains("; size ") && s.requests().is_empty(), "{}", o.text);
        // After an update the stored copies are measured.
        r.both(&s, Answer::File(patterns("A", 10), "a1"), Answer::File(hashes(2), "b1"));
        assert_eq!(r.update().code, Some(0));
        let n = s.requests().len();
        let o = r.input(&[&args[..], &["--no-update"]].concat(), KEY);
        assert!(o.text.contains("signatures 10, usable 10") && s.requests().len() == n, "{}", o.text);
    }
}

#[test]
fn setup_stores_everything_and_downloads_or_changes_nothing() {
    for p in PROVIDERS {
        let s = Server::start(false);
        let r = Root::empty(p, &s);
        let files = r.files.join(",");
        let args = ["setup", r.provider, "--databases", &files, "--key-stdin"];
        // Without a terminal nobody can answer the last question.
        let o = r.input(&args, KEY);
        assert!(o.code == Some(3) && o.text.contains("needs a terminal"), "{}", o.text);
        // A wrong key ends it before anything is stored.
        let o = r.input(&[&args[..], &["--yes"]].concat(), "https://example.com/INVENTEDwrong/x");
        assert!(o.code == Some(3) && o.text.contains("looks like an address") && !o.text.contains("INVENTEDwrong"), "{}", o.text);
        assert!(!r.dir.join("etc/imvscan").exists());

        r.both(&s, Answer::File(patterns("A", 10), "a1"), Answer::File(hashes(2), "b1"));
        let o = r.input(&[&args[..], &["--yes"]].concat(), &format!("{KEY}\n"));
        assert_eq!((o.code, r.active().1), (Some(0), 12), "{}", o.text);
        assert!(o.text.contains("systemctl enable --now imvscan-update.timer"));
        let secret = r.dir.join(format!("etc/imvscan/secrets.d/{}", r.provider));
        assert_eq!(fs::metadata(&secret).unwrap().permissions().mode() & 0o777, 0o600);
        let settings = fs::read_to_string(r.dir.join(format!("etc/imvscan/feeds.d/{}.toml", r.provider))).unwrap();
        assert!(settings.contains("declared by the administrator on "), "{settings}");
        assert!(!settings.contains("verified") && !o.text.to_ascii_lowercase().contains("verified"));

        let o = r.run(&["key", "status", r.provider]);
        assert!(o.text.contains("present") && o.text.contains("does not show whether a subscription is valid"), "{}", o.text);
        let o = r.run(&["test", r.provider]);
        assert!(o.code == Some(0) && o.text.contains("Nothing was sent") && s.requests().len() == 2, "{}", o.text);
        // A key that others may read is not used.
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        r.earlier(3601);
        assert!(r.update().text.contains("permissions too open"));
        assert_eq!(s.requests().len(), 2);
    }
}

#[test]
fn a_provider_can_be_switched_off_and_its_data_removed() {
    each(|r, s| {
        r.w("etc/imvscan/rules.d/own.ndb", patterns("OWN", 1));
        r.with_rules(&s);
        let o = r.run(&["disable", r.provider]);
        assert!(o.code == Some(0) && o.text.contains("--delete-data"), "{}", o.text);
        assert!(r.paths().feeds_state.join(r.provider).exists());
        let o = r.run(&["disable", r.provider, "--delete-data"]);
        assert!(o.code == Some(0) && o.text.contains("removed old copies"), "{}", o.text);
        assert!(!r.paths().feeds_state.join(r.provider).exists());
        for g in generation::list(&r.paths()).unwrap() {
            assert!(generation::read_manifest(&r.paths(), &g).unwrap().snapshot_of(r.provider).is_none());
        }
        assert_eq!(r.active().1, 0);
        assert_eq!(r.run(&["key", "remove", r.provider]).code, Some(0));
        assert!(!r.dir.join(format!("etc/imvscan/secrets.d/{}", r.provider)).exists());
        assert_eq!(r.run(&["enable", r.provider]).code, Some(0));
        assert!(r.update().text.contains("there is no key"));
    });
}

/// Settings of a provider whose definition is gone: the others are updated, and it can be switched off.
#[test]
fn a_provider_without_a_definition_blocks_no_command() {
    each(|r, s| {
        r.w("etc/imvscan/feeds.d/ghost.toml", "# my note\n[feed]\nenabled = true\n");
        let file = r.dir.join("etc/imvscan/feeds.d/ghost.toml");
        let name = file.display().to_string();
        r.with_rules(&s);
        assert!(r.run(&["test", r.provider]).code == Some(0));
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("A", 11), "a2"), Answer::File(hashes(2), "b1"));
        let o = r.run(&["update"]);
        assert!(o.code == Some(0) && o.text.contains("ghost is left out") && o.text.contains(&name), "{}", o.text);
        assert_eq!(r.active().1, 13);
        // It cannot be used, and the reason names the file. An unknown name gets no settings file.
        for args in [["enable", "ghost"], ["update", "ghost"], ["test", "ghost"]] {
            let o = r.run(&args);
            assert!(o.code == Some(3) && o.text.contains(&name), "{args:?}: {}", o.text);
        }
        let o = r.run(&["disable", "nosuch"]);
        assert!(o.code == Some(3) && o.text.contains("there is no provider 'nosuch'"), "{}", o.text);
        assert!(!r.dir.join("etc/imvscan/feeds.d/nosuch.toml").exists());

        assert_eq!(r.run(&["disable", r.provider]).code, Some(0));
        let o = r.run(&["disable", "ghost"]);
        assert!(o.code == Some(0) && o.text.contains("ghost is switched off"), "{}", o.text);
        assert_eq!(fs::read_to_string(&file).unwrap(), "# my note\n[feed]\nenabled = false\n");
        assert_eq!(r.run(&["disable", "ghost", "--delete-data"]).code, Some(0));
        assert!(!r.run(&["update"]).text.contains("ghost"));
    });
}

/// A directory that the service of the timer does not have: usable by hand, with a warning, and no advice to use the timer.
#[test]
fn setup_names_a_directory_that_the_timer_cannot_see() {
    let s = Server::start(false);
    let r = Root::empty(PROVIDERS[0], &s);
    let files = r.files.join(",");
    let timer = "systemctl enable --now imvscan-update.timer";
    let hidden = PrivateDir::new_in(Path::new("/var/tmp"), "from").unwrap();
    let visible = PrivateDir::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), "from").unwrap();
    for (d, seen) in [(hidden, false), (visible, true)] {
        fs::write(d.join(r.files[0]), patterns("A", 10)).unwrap();
        fs::write(d.join(r.files[1]), hashes(2)).unwrap();
        let from = d.display().to_string();
        let o = r.run(&["setup", r.provider, "--yes", "--no-update", "--from", &from, "--databases", &files]);
        assert_eq!(o.code, Some(0), "{}", o.text);
        assert_eq!((o.text.contains("cannot see"), o.text.contains(timer)), (!seen, seen), "{from}: {}", o.text);
        let t = r.run(&["test", r.provider]);
        assert_eq!((t.code, t.text.contains("cannot see")), (Some(0), !seen), "{from}: {}", t.text);
        let o = r.fault("error:short_timeouts");
        assert_eq!((o.code, r.active().1), (Some(0), 12), "by hand it works: {}", o.text);
    }
    assert!(s.requests().is_empty());
}

/// A killed `key set` leaves a second file with the key. Both `key set` and `key remove` delete it, and nothing else.
#[test]
fn no_copy_of_a_key_stays_behind() {
    each(|r, _| {
        let dir = r.dir.join("etc/imvscan/secrets.d");
        let names = || {
            let mut v: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            v.sort();
            v
        };
        let p = r.provider;
        let mut others =
            [format!("{p}.new-"), format!("{p}.new-12x"), format!("{p}.old-12"), format!("{p}2.new-12"), format!("x{p}.new-12")];
        others.sort();
        for o in &others {
            r.w(&format!("etc/imvscan/secrets.d/{o}"), "another file");
        }
        r.w(&format!("etc/imvscan/{p}.new-12"), "another file");
        let killed = || {
            let mut c = r.command(&["key", "set", p, "--key-stdin"]);
            let mut c = c.env("IMVSCAN_FAULT", "kill:key_before_publish").stdin(Stdio::piped()).spawn().unwrap();
            c.stdin.take().unwrap().write_all(KEY.as_bytes()).unwrap();
            assert_eq!(c.wait().unwrap().code(), None);
            let left = names().into_iter().find(|n| n.starts_with(&format!("{p}.new-")) && !others.contains(n)).expect("a copy");
            assert!(fs::read_to_string(dir.join(left)).unwrap().contains(KEY));
        };
        killed();
        assert_eq!(r.input(&["key", "set", p, "--key-stdin"], KEY).code, Some(0));
        let mut with_key = others.to_vec();
        with_key.push(p.into());
        with_key.sort();
        assert_eq!(names(), with_key);
        killed();
        assert!(r.run(&["key", "remove", p]).text.contains("The key is removed"));
        assert_eq!(names(), others);
        assert!(r.dir.join(format!("etc/imvscan/{p}.new-12")).exists());
        assert!(r.run(&["key", "remove", p]).text.contains("There was no key"));
    });
}

/// The provider knows the key and could send it back. Such a text is not stored; every run looks for the key in all files.
#[test]
fn a_mark_of_the_server_that_contains_the_key_is_not_stored() {
    each(|r, s| {
        // The second mark has a Last-Modified with a part of the address.
        let (a, b) = ("x-INVENTEDkey0123456789abcdef", "b1\"\r\nLast-Modified: \"/INVENTEDkey0123456789abcdef/a");
        r.both(&s, Answer::File(patterns("A", 10), a), Answer::File(hashes(2), b));
        let o = r.update();
        assert_eq!((o.code, r.active().1), (Some(0), 12), "{}", o.text);
        r.earlier(3601);
        r.both(&s, Answer::File(patterns("A", 10), "KEY0123456789"), Answer::Status(304, String::new()));
        let o = r.update();
        assert_eq!((o.code, r.active().1), (Some(0), 12), "{}", o.text);
        let asked = s.requests();
        let header = |i: usize, h: &str| asked[i].to_ascii_lowercase().contains(h);
        assert!(!header(2, "if-none-match") && header(3, "if-none-match: \"b1\"") && !header(3, "if-modified-since"), "{asked:?}");
        let kept = fs::read_to_string(r.paths().feeds_state.join(r.provider).join("validators.json")).unwrap();
        assert!(kept.contains("b1") && !kept.contains("KEY012345"), "a piece of the key is stored: {kept}");
    });
}

/// On a terminal the key is not shown, and the terminal is as before afterwards.
#[test]
fn a_typed_key_is_not_shown() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, tcgetattr};
    let s = Server::start(false);
    let r = Root::empty(PROVIDERS[0], &s);
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let slave = fs::OpenOptions::new().read(true).write(true).open(name).unwrap();
    let echo = || tcgetattr(&slave).unwrap().local_modes.contains(LocalModes::ECHO);
    assert!(echo());
    for (typed, code) in [(format!("{KEY}X\x7f\r"), 0), ("INVENTED\x03".to_string(), 3)] {
        let mut c = r.command(&["key", "set", r.provider]).stdin(slave.try_clone().unwrap()).spawn().unwrap();
        while echo() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut m = fs::File::from(master.try_clone().unwrap());
        m.write_all(typed.as_bytes()).unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(code));
        assert!(echo(), "the terminal is set back");
        r.done(c.wait_with_output().unwrap());
    }
    assert_eq!(fs::read_to_string(r.dir.join("etc/imvscan/secrets.d/securiteinfo")).unwrap(), format!("{KEY}\n"));
    // Whatever the terminal showed of it is in the master now.
    drop(slave);
    let mut shown = Vec::new();
    let _ = fs::File::from(master).read_to_end(&mut shown);
    assert!(!String::from_utf8_lossy(&shown).contains("INVENTED"));
}

#[test]
fn the_manual_pages_match_the_command_tree() {
    let run = |a: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan-update")).arg("__generate").args(a).output().unwrap();
        assert!(o.status.success(), "{a:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs");
    let mut listed: Vec<String> = run(&[]).lines().map(String::from).collect();
    for page in &listed {
        assert!(fs::read_to_string(docs.join(page)).unwrap() == run(&[page]), "{page} is old (run make docs)");
    }
    let names = fs::read_dir(docs.join("man")).unwrap().map(|e| format!("man/{}", e.unwrap().file_name().to_string_lossy()));
    let mut there: Vec<String> = names.filter(|n| n.starts_with("man/imvscan-update")).collect();
    listed.sort();
    there.sort();
    assert_eq!(listed, there);
}

#[test]
fn a_compile_that_dies_changes_nothing() {
    each(|r, s| {
        for point in ["compile_before_parse", "compile_before_publish"] {
            let before = r.with_rules(&s);
            r.both(&s, Answer::File(patterns("B", 11), "a2"), Answer::File(hashes(3), "b2"));
            assert_eq!(r.fault(&format!("kill:{point}")).code, None, "{point}");
            assert_eq!(r.active(), before, "{point}");
            // The files are here already: the next step needs no request.
            let asked = s.requests().len();
            let o = r.run(&["apply"]);
            assert_eq!((o.code, r.active().1, s.requests().len()), (Some(0), 14, asked), "{point}: {}", o.text);
            r.earlier(3601);
            // Back to the first files for the next round.
            r.both(&s, Answer::File(patterns("A", 10), "a1"), Answer::File(hashes(2), "b1"));
            assert_eq!(r.update().code, Some(0));
            r.earlier(3601);
        }
    });
}

/// Setup stores the settings and then cannot record an update: one message with the next command, no success, no advice for the timer.
#[test]
fn setup_without_rights_says_what_is_stored_and_what_did_not_run() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let s = Server::start(false);
    let r = Root::empty(PROVIDERS[1], &s);
    r.w(&format!("av/{}", r.files[0]), patterns("A", 10));
    let db = r.paths().db_file().parent().unwrap().to_path_buf();
    fs::create_dir_all(&db).unwrap();
    let mode = |m| fs::set_permissions(&db, fs::Permissions::from_mode(m)).unwrap();
    let from = r.dir.join("av").display().to_string();
    let setup = ["setup", r.provider, "--from", &from, "--databases", r.files[0], "--yes"];
    mode(0o000);
    let (set, update) = (r.command(&setup).output().unwrap(), r.command(&["update", r.provider]).output().unwrap());
    mode(0o755);
    let (set, update) = (r.done(set), r.done(update));
    assert_eq!((set.code, update.code), (Some(2), Some(2)), "{}", set.text);
    // Which of the two texts comes depends on the temporary directory of the test.
    let daily = |t: &str| t.contains("systemctl enable") || t.contains("To update by hand");
    let next = format!("Run: sudo imvscan-update update {}\n", r.provider);
    let text = "The settings are stored, but the update did not run: Permission denied: ";
    assert!(set.text.contains(text) && set.text.contains(&next), "{}", set.text);
    assert!(!set.text.contains("is set up") && !daily(&set.text), "{}", set.text);
    assert!(r.dir.join(format!("etc/imvscan/feeds.d/{}.toml", r.provider)).exists());
    // The same fault in an update.
    let path = db.display().to_string();
    assert!(update.text.contains(&format!("Permission denied: {path}")), "{}", update.text);
    assert!(update.text.trim_end().ends_with("Run the same command with sudo."), "{}", update.text);
    for t in [&set.text, &update.text] {
        assert!(!t.contains("os error") && !t.contains("\"/"), "{t}");
    }
    // With the rights it runs, and says so.
    let o = r.done(r.command(&setup).env("IMVSCAN_FAULT", "error:short_timeouts").output().unwrap());
    assert!(o.code == Some(0) && o.text.contains("is set up.") && daily(&o.text), "{}", o.text);
}

/// Before a setup nothing is said about downloads that are not permitted, or about files that are not there.
#[test]
fn before_a_setup_nothing_untrue_is_said() {
    let s = Server::start(false);
    let r = Root::empty(PROVIDERS[1], &s);
    let p = r.provider;
    let def = r.dir.join(format!("usr/share/imvscan/feeds/{p}.toml"));
    let permitted = fs::read(&def).unwrap();
    fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../data/feeds/{p}.toml")), &def).unwrap();
    let o = r.run(&["test", p]);
    assert!(o.code == Some(3) && o.text.contains("NO  Download by iMVScan"), "{}", o.text);
    assert!(!o.text.contains("Next download") && !o.text.contains("accepts the key"), "{}", o.text);
    assert!(o.text.ends_with("Nothing was sent.\n"), "{}", o.text);
    for args in [&["disable", p][..], &["disable", p, "--delete-data"], &["key", "remove", p]] {
        let o = r.run(args);
        assert_eq!(o.code, Some(0), "{args:?}: {}", o.text);
        for wrong in ["still here", "stay in use", "is not possible any more"] {
            assert!(!o.text.contains(wrong), "{args:?}: {}", o.text);
        }
    }
    // Where it is true it is said.
    fs::write(&def, permitted).unwrap();
    let r = Root::new(PROVIDERS[1], &s);
    r.with_rules(&s);
    assert!(r.run(&["test", p]).text.contains("Next download possible: "));
    assert!(r.run(&["key", "remove", p]).text.contains("stay in use"));
    assert!(r.run(&["disable", p]).text.contains("still here"));
}

/// Without a command: the short help on standard output, exit code 3. No text names the internal command.
#[test]
fn without_a_command_the_short_help_comes() {
    let run = |a: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan-update")).args(a).output().unwrap();
        (o.status.code(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
    };
    let help = run(&["-h"]).1;
    for a in [&[][..], &["--root", "/nowhere"]] {
        assert_eq!(run(a), (Some(3), help.clone(), String::new()), "{a:?}");
    }
    let key = run(&["key", "-h"]).1;
    for a in [&["key"][..], &["--root", "/nowhere", "key"], &["key", "--root", "/nowhere"]] {
        assert_eq!(run(a), (Some(3), key.clone(), String::new()), "{a:?}");
    }
    for a in [&["generate"][..], &["__generat"], &["-h"], &["--help"], &[]] {
        let (_, out, err) = run(a);
        assert!(!format!("{out}{err}").contains("__generate"), "{a:?}: {out}{err}");
    }
    assert!(run(&["updat"]).2.contains("update"), "other names are still proposed");
}
