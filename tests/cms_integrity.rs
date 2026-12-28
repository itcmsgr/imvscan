// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: CMS integrity tests: differences, PHP files outside the comparison, languages, user files, damaged and hostile references, links, limits, stops and an unchanged scan result
// Implements: ADR-014, SEC-009, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — end-to-end tests with invented applications
// =============================================================================
//! `imvscan scan --cms-reference` end to end, on small invented applications in a portable root.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use imvscan::config::Config;
use imvscan::engine::{ScanOptions, scan};
use imvscan::governor::{JobBudget, StopReason};
use imvscan::intel::cms;
use imvscan::platform::CancelToken;
use md5::{Digest, Md5};
use serde_json::{Value, json};
use sha2::Sha256;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;
#[path = "support/cms_job.rs"]
mod cms_job;

const CODE: &[u8] = b"<?php echo 1;";
/// What the text says only if there are PHP files outside the comparison.
const OUTSIDE: [&str; 7] =
    ["WEB ROOT", "DIRECTORY", "WP-CONTENT", "MU-PLUGIN", "PHP files outside", "not part of the comparison", "Not listed:"];

const MARK: &[u8] = b"cms-integrity-test-marker";

type Release = Vec<(&'static str, String)>;

fn wordpress(version: &str) -> Release {
    vec![
        ("index.php", "<?php // front".into()),
        ("license.txt", "licence".into()),
        ("wp-admin/about.php", "<?php // about".into()),
        ("wp-content/index.php", "<?php // Silence is golden.".into()),
        ("wp-content/themes/t/style.css", "/*\nTheme Name: T\nVersion: 1.0\n*/".into()),
        ("wp-includes/a/b.php", "<?php // b".into()),
        ("wp-includes/version.php", format!("<?php\n$wp_version = '{version}';\n")),
    ]
}

fn joomla(version: &str) -> Release {
    vec![
        ("administrator/components/com_users/users.php", "<?php // users".into()),
        (
            "administrator/manifests/files/joomla.xml",
            format!("<extension><name>files_joomla</name><version>{version}</version></extension>"),
        ),
        ("components/com_content/content.php", "<?php // content".into()),
        ("images/logo.png", "logo".into()),
        ("includes/app.php", "<?php // app".into()),
        ("index.php", "<?php // front".into()),
        ("installation/index.php", "<?php // install".into()),
        ("libraries/src/Version.php", "<?php // version".into()),
        ("plugins/system/cache/cache.php", "<?php // cache".into()),
        ("templates/cassiopeia/index.php", "<?php // template".into()),
    ]
}

fn drupal(version: &str) -> Release {
    vec![
        ("core/lib/Drupal.php", format!("<?php\nclass Drupal {{\n  const VERSION = '{version}';\n}}\n")),
        ("core/modules/node/node.module", "<?php // node".into()),
        ("index.php", "<?php // front".into()),
        ("modules/README.txt", "your modules".into()),
        ("robots.txt", "User-agent: *".into()),
        ("sites/default/default.settings.php", "<?php // settings".into()),
    ]
}

fn drupal7(version: &str) -> Release {
    vec![
        ("cron.php", "<?php // cron".into()),
        ("includes/bootstrap.inc", format!("<?php\ndefine('VERSION', '{version}');\n")),
        ("misc/drupal.js", "//".into()),
        ("modules/node/node.module", "<?php // node".into()),
        ("sites/default/default.settings.php", "<?php // settings".into()),
    ]
}

fn prestashop(version: &str) -> Release {
    vec![
        ("admin/autoupgrade/index.php", "<?php // autoupgrade".into()),
        ("admin/index.php", "<?php // admin".into()),
        ("admin/init.php", "<?php // init".into()),
        ("admin/themes/a.css", "a".into()),
        ("app/metadata.json", format!("{{\"version\":\"{version}\",\"distribution\":\"classic\",\"distributionVersion\":\"7.0\"}}")),
        ("classes/Configuration.php", "<?php // configuration".into()),
        ("index.php", "<?php // front".into()),
        ("install/index.php", "<?php // install".into()),
        ("mails/index.php", "<?php // mails".into()),
        ("modules/m/m.js", "m".into()),
        ("modules/m/m.php", "<?php // m".into()),
        ("src/Core/Version.php", format!("<?php\nfinal class Version\n{{\n    public const VERSION = '{version}';\n}}\n")),
        ("themes/classic/index.php", "<?php // theme".into()),
    ]
}

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        fs::create_dir_all(r.join("tree")).unwrap();
        let r = Root(r);
        let hex: String = MARK.iter().map(|x| format!("{x:02x}")).collect();
        for dir in ["rules", "etc/imvscan/rules.d"] {
            r.w(&format!("{dir}/local.ndb"), format!("Test.Marker:0:*:{hex}\n").as_bytes());
        }
        r
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        // A reference that others can write is refused, whatever the umask of the test is.
        for d in p.ancestors().skip(1).take_while(|d| *d != &*self.0) {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        p
    }
    fn p(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_string()
    }
    fn unpack(&self, dir: &str, release: &Release) -> String {
        for (p, d) in release {
            self.w(&format!("{dir}/{p}"), d.as_bytes());
        }
        self.p(dir)
    }
    /// A checksum list of the release, as the documentation describes it.
    fn list(&self, name: &str, application: &str, version: &str, release: &Release, md5: bool) -> String {
        let hex = |d: &str| -> String {
            let bytes = if md5 { Md5::digest(d).to_vec() } else { Sha256::digest(d).to_vec() };
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        };
        let lines: String = release.iter().map(|(p, d)| format!("{}  {p}\n", hex(d))).collect();
        self.w(name, format!("# application: {application}\n# version: {version}\n{lines}").as_bytes());
        self.p(name)
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
        c
    }
    fn scan_path(&self, path: &str, extra: &[&str]) -> (i32, Value) {
        if extra.contains(&"--cms-reference") {
            return cms_job::run(&self.0, &[&["--rules", &self.p("rules")], extra, &[path]].concat()).unwrap();
        }
        report(self.cmd(&["scan", "--format", "json", "--rules", &self.p("rules")]).args(extra).arg(path).output().unwrap())
    }
    /// Scan the tree with these references.
    fn scan(&self, references: &[&str]) -> (i32, Value) {
        let args: Vec<&str> = references.iter().flat_map(|r| ["--cms-reference", r]).collect();
        self.scan_path(&self.p("tree"), &args)
    }
    /// The CMS section of the text report of a scan of the tree.
    fn text(&self, references: &[&str]) -> String {
        let text = imvscan::reporting::cms_integrity::text(&self.scan(references).1["cms_integrity"]);
        text.split_once("CMS INTEGRITY").unwrap_or_else(|| panic!("{text}")).1.to_string()
    }
    /// The one application of a scan of the tree.
    fn one(&self, references: &[&str]) -> Value {
        let (code, v) = self.scan(references);
        assert_eq!((code, v["result"].as_str()), (0, Some("COMPLETE_NO_MATCH")), "{v:#}");
        let a = v["cms_integrity"]["applications"].as_array().unwrap();
        assert_eq!(a.len(), 1, "{a:#?}");
        a[0].clone()
    }
}

fn report(o: Output) -> (i32, Value) {
    let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&o.stderr)));
    (o.status.code().unwrap_or(-1), v)
}

/// The integrity status of an application, or why it is UNVERIFIABLE.
fn state(a: &Value) -> Option<&str> {
    let (integrity, gap) = (a["integrity"].as_str(), a["integrity_gap"].as_str());
    assert_eq!(integrity == Some("UNVERIFIABLE"), gap.is_some(), "{a:#}");
    gap.or(integrity)
}

/// Both statements about a listed file.
fn both(f: &Value) -> (&str, &str) {
    (f["integrity"].as_str().unwrap(), f["detection"].as_str().unwrap_or("none"))
}

/// The paths of one list, relative to the application.
fn paths(a: &Value, key: &str) -> Vec<String> {
    let base = format!("{}/", a["path"].as_str().unwrap());
    a[key].as_array().unwrap().iter().map(|p| p["path"].as_str().unwrap().strip_prefix(&base).unwrap().to_string()).collect()
}

fn numbers(a: &Value) -> [u64; 5] {
    ["files_verified", "files_modified", "files_missing", "files_unexpected", "files_unverifiable"].map(|k| a[k].as_u64().unwrap())
}

/// Name, version, release and how many of its files are compared.
fn all() -> Vec<(&'static str, &'static str, Release, u64)> {
    vec![
        ("wordpress", "6.5.2", wordpress("6.5.2"), 5),
        ("joomla", "5.1.0", joomla("5.1.0"), 8),
        ("drupal", "10.2.3", drupal("10.2.3"), 3),
        ("drupal", "7.103", drupal7("7.103"), 4),
        ("prestashop", "9.2.2", prestashop("9.2.2"), 8),
    ]
}

#[test]
fn a_clean_installation_is_equal_to_every_kind_of_reference() {
    for (name, version, files, n) in all() {
        let r = Root::new("clean");
        r.unpack("tree/site", &files);
        let dir = r.unpack("ref/release", &files);
        r.unpack("archive/release/web", &files);
        let references =
            [dir, r.p("ref"), r.p("archive"), r.list("md5", name, version, &files, true), r.list("sha", name, version, &files, false)];
        for (reference, hash) in references.iter().zip(["sha256", "sha256", "sha256", "md5", "sha256"]) {
            let a = r.one(&[reference]);
            assert_eq!(
                (a["application"].as_str(), a["version"].as_str(), state(&a), a["hash"].as_str(), numbers(&a)),
                (Some(name), Some(version), Some("VERIFIED"), Some(hash), [n, 0, 0, 0, 0]),
                "{reference}: {a:#}"
            );
        }
        // Nothing outside the comparison, so the text has no line about it.
        let a = r.one(&[&references[0]]);
        assert_eq!((a["unassigned_php"]["php_files"].as_u64(), a["unassigned_php"]["complete"].as_bool()), (Some(0), Some(true)), "{a:#}");
        let text = r.text(&[&references[0]]);
        assert!(!OUTSIDE.iter().any(|l| text.contains(l)), "{text}");
        let (_, v) = r.scan(&[&references[3], &references[4]]);
        let i = &v["cms_integrity"];
        assert_eq!((i["complete"].as_bool(), i["applications_verified"].as_u64()), (Some(true), Some(1)));
        assert_eq!(i["applications"][0]["hash"], "sha256", "the stronger reference is taken");
        assert_eq!((i["references"][0]["status"].as_str(), i["references"][1]["status"].as_str()), (Some("not_needed"), Some("used")));
        assert!(i["references"][0]["note"].as_str().unwrap().contains("no proof of security") && i["references"][1]["note"].is_null());
    }
}

#[test]
fn changed_missing_and_additional_files_are_named_and_user_files_are_not() {
    let r = Root::new("diff");
    let s = |rel: &str, d: &[u8]| r.w(&format!("tree/{rel}"), d);
    let rm = |rel: &str| fs::remove_file(r.0.join("tree").join(rel)).unwrap();
    let mut references = Vec::new();
    for (name, version, files, _) in all() {
        r.unpack(&format!("tree/{name}-{version}"), &files);
        references.push(r.unpack(&format!("ref-{name}-{version}"), &files));
    }
    s("wordpress-6.5.2/wp-admin/about.php", b"<?php // About");
    rm("wordpress-6.5.2/license.txt");
    s("wordpress-6.5.2/wp-includes/a/new.php", b"<?php // new");
    for user in ["wp-config.php", ".htaccess", "own.php", "wp-content/index.php", "wp-content/uploads/x.php", "wp-content/plugins/p/p.php"]
    {
        s(&format!("wordpress-6.5.2/{user}"), b"user");
    }
    s("joomla-5.1.0/templates/cassiopeia/index.php", b"<?php // mine");
    rm("joomla-5.1.0/includes/app.php");
    fs::remove_dir_all(r.0.join("tree/joomla-5.1.0/installation")).unwrap();
    s("joomla-5.1.0/plugins/system/cache/x.php", b"x");
    s("joomla-5.1.0/libraries/src/x.php", b"x");
    for user in [
        "configuration.php",
        "images/logo.png",
        "images/x.php",
        "components/com_mine/mine.php",
        "administrator/components/com_mine/mine.php",
        "plugins/system/mine/mine.php",
        "plugins/mine/mine/mine.php",
        "libraries/mine/mine.php",
        "templates/mine/index.php",
        "language/el-GR/x.ini",
        "administrator/cache/x.php",
    ] {
        s(&format!("joomla-5.1.0/{user}"), b"user");
    }
    s("drupal-10.2.3/index.php", b"<?php // other");
    rm("drupal-10.2.3/core/modules/node/node.module");
    s("drupal-10.2.3/core/x.php", b"x");
    for user in [
        "sites/default/settings.php",
        "sites/default/files/x.php",
        "modules/mine/mine.module",
        "themes/t/t.theme",
        "robots.txt",
        "vendor/a/b.php",
    ] {
        s(&format!("drupal-10.2.3/{user}"), b"user");
    }
    s("drupal-7.103/modules/node/node.module", b"<?php // other");
    rm("drupal-7.103/misc/drupal.js");
    s("drupal-7.103/misc/drupal.js", b"// other");
    s("drupal-7.103/modules/node/x.inc", b"x");
    s("drupal-7.103/modules/mine/mine.module", b"user");
    s("drupal-7.103/sites/all/modules/m/m.module", b"user");

    let references: Vec<&str> = references.iter().map(String::as_str).collect();
    let (code, v) = r.scan(&references);
    assert_eq!((code, v["counts"]["findings"].as_u64()), (0, Some(0)), "a difference is not a detection");
    let i = &v["cms_integrity"];
    let get = |name: &str| i["applications"].as_array().unwrap().iter().find(|a| a["path"] == json!(r.p(&format!("tree/{name}")))).unwrap();
    let lists = |name: &str| ["modified", "missing", "unexpected", "unverifiable"].map(|k| paths(get(name), k));
    let want = |l: [&[&str]; 4]| l.map(|x| x.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(lists("wordpress-6.5.2"), want([&["wp-admin/about.php"], &["license.txt"], &["wp-includes/a/new.php"], &[]]));
    assert_eq!(
        lists("joomla-5.1.0"),
        want([&["templates/cassiopeia/index.php"], &["includes/app.php"], &["libraries/src/x.php", "plugins/system/cache/x.php"], &[]])
    );
    assert_eq!(lists("drupal-10.2.3"), want([&["index.php"], &["core/modules/node/node.module"], &["core/x.php"], &[]]));
    assert_eq!(lists("drupal-7.103"), want([&["misc/drupal.js", "modules/node/node.module"], &[], &["modules/node/x.inc"], &[]]));
    // Not complete: nothing can be said about the plugin of the user.
    assert_eq!((i["applications_modified"].as_u64(), i["complete"].as_bool()), (Some(4), Some(false)));
    assert_eq!((i["packages_verified"].as_u64(), i["packages_unverifiable"].as_u64()), (Some(1), Some(1)));
    assert_eq!(numbers(i), [20, 5, 3, 5, 0]);
}

#[test]
fn without_a_reference_for_the_version_there_is_no_statement() {
    let r = Root::new("noref");
    r.unpack("tree/site", &wordpress("6.5.3"));
    r.w("tree/site/wp-admin/new.php", b"x");
    let old = r.unpack("ref", &wordpress("6.5.2"));
    let a = r.one(&[&old]);
    assert_eq!((state(&a), a["version"].as_str(), numbers(&a)), (Some("no_reference"), Some("6.5.3"), [0; 5]));
    assert!(a["reason"].as_str().unwrap().contains("no usable reference for WordPress 6.5.3"), "{a}");
    let (_, v) = r.scan(&[&old]);
    assert_eq!(
        (v["cms_integrity"]["references"][0]["status"].as_str(), v["cms_integrity"]["complete"].as_bool()),
        (Some("not_needed"), Some(false))
    );

    // The version cannot be read.
    r.w("tree/site/wp-includes/version.php", b"<?php $x = 1;");
    let a = r.one(&[&old]);
    assert_eq!((state(&a), a["version"].is_null()), (Some("not_compared"), true), "{a}");

    // Only a part of the application was scanned.
    r.unpack("tree/site", &wordpress("6.5.2"));
    let (_, v) = r.scan_path(&r.p("tree/site/wp-includes"), &["--cms-reference", &old]);
    assert_eq!(state(&v["cms_integrity"]["applications"][0]), Some("not_compared"), "{v:#}");

    // The reference is not compared with itself.
    let (_, v) = r.scan_path(&old, &["--cms-reference", &old]);
    assert!(v["cms_integrity"]["applications"][0]["reason"].as_str().unwrap().contains("reference itself"));

    // No application at all.
    let (code, v) = r.scan_path(&r.p("rules"), &["--cms-reference", &old]);
    assert_eq!(
        (code, v["cms_integrity"]["applications_found"].as_u64(), v["cms_integrity"]["complete"].as_bool()),
        (0, Some(0), Some(true))
    );
}

/// Scan the tree with each reference: exit 3, a message with the expected text, no report and no new scan record.
fn refused(r: &Root, cases: &[(&str, &str)]) {
    assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    assert_eq!(r.cmd(&["scan", &r.p("tree")]).output().unwrap().status.code(), Some(0));
    let db = r.0.join("var/lib/imvscan/db/state.sqlite");
    let records = || -> i64 {
        let c = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        c.query_row("SELECT COUNT(*) FROM scans", [], |x| x.get(0)).unwrap()
    };
    assert_eq!(records(), 1, "a scan that runs has a record");
    let (tree, valid) = (r.p("tree"), r.p("valid"));
    for (reference, why) in cases {
        // A valid reference next to it does not help.
        for extra in [&[][..], &["--cms-reference", &valid]] {
            let e = cms_job::run(&r.0, &[extra, &["--cms-reference", reference, &tree]].concat()).unwrap_err();
            assert!(!e.operational && e.deferred.is_none() && records() == 1, "exit code 3, {reference}: {e}");
            let e = e.to_string();
            assert!(e.contains(&format!("--cms-reference {reference}: ")) && e.contains(why), "{reference}: {e}");
            assert!(!e.contains("passwd") && !e.contains('\u{1b}'), "the content of a list is not repeated: {e}");
        }
    }
}

#[test]
fn a_reference_that_does_not_exist_is_refused_before_the_scan() {
    let r = Root::new("missing");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    r.unpack("valid", &files);
    symlink(r.p("nowhere"), r.0.join("dangling")).unwrap();
    refused(&r, &[(&r.p("does-not-exist"), "No such file"), (&r.p("dangling"), "No such file")]);
}

#[test]
fn a_reference_that_cannot_be_read_is_refused_before_the_scan() {
    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }
    let r = Root::new("unreadable");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    r.unpack("valid", &files);
    let lock = |p: &str| fs::set_permissions(r.0.join(p), fs::Permissions::from_mode(0o000)).unwrap();
    let list = r.list("list", "wordpress", "6.5.2", &files, true);
    let directory = r.unpack("directory", &files);
    let one_file = r.unpack("one-file", &files);
    let below = r.unpack("below", &files);
    ["list", "directory", "one-file/index.php", "below/wp-includes/a"].into_iter().for_each(lock);
    let part = "could not be read completely";
    refused(&r, &[(&list, "ermission denied"), (&directory, "ermission denied"), (&one_file, part), (&below, "ermission denied")]);
}

#[test]
fn a_damaged_reference_is_refused_before_the_scan() {
    let r = Root::new("damaged");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    r.unpack("valid", &files);
    let good = fs::read_to_string(r.list("good", "wordpress", "6.5.2", &files, true)).unwrap();
    let line = good.lines().nth(2).unwrap();
    let some = |lines: &mut dyn Iterator<Item = &str>| lines.map(|l| format!("{l}\n")).collect::<String>();
    r.w("cut", good.trim_end().as_bytes());
    r.w("half", some(&mut good.lines().take(4)).as_bytes());
    r.w("nohead", some(&mut good.lines().skip(2)).as_bytes());
    r.w("binary", b"\x00\xff\x01\n");
    r.w("empty", b"");
    for (name, path) in [("up", "../../../etc/passwd"), ("abs", "/etc/passwd"), ("mid", "wp-admin/../../x"), ("esc", "wp-admin/\u{1b}[2Jx")]
    {
        r.w(name, format!("{good}{}  {path}\n", &line[..32]).as_bytes());
    }
    r.w("emptydir/x", b"");
    fs::remove_file(r.0.join("emptydir/x")).unwrap();
    r.unpack("two/a", &files);
    r.unpack("two/b", &wordpress("6.5.1"));
    r.unpack("noversion", &files);
    r.w("noversion/wp-includes/version.php", b"<?php");
    let path = "this path is not allowed";
    let cases = [
        ("cut", "may be cut off"),
        ("half", "not complete"),
        ("nohead", "is missing"),
        ("binary", "not a text file"),
        ("empty", "cut off"),
        ("up", path),
        ("abs", path),
        ("mid", path),
        ("esc", path),
        ("emptydir", "no WordPress, Joomla, Drupal or PrestaShop"),
        ("two", "more than one application"),
        ("noversion", "could not be read from"),
    ];
    let cases = cases.map(|(name, why)| (r.p(name), why));
    refused(&r, &cases.each_ref().map(|(p, why)| (p.as_str(), *why)));
}

#[test]
fn a_valid_reference_for_another_application_or_version_is_no_error() {
    let r = Root::new("other");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let (version, other) = (wordpress("6.5.1"), joomla("5.1.0"));
    let references = [r.unpack("v", &version), r.list("vl", "wordpress", "6.5.1", &version, true), r.unpack("j", &other)];
    let (code, v) = r.scan(&references.each_ref().map(String::as_str));
    let i = &v["cms_integrity"];
    assert_eq!((code, state(&i["applications"][0]), numbers(i)), (0, Some("no_reference"), [0; 5]), "{i:#}");
    assert!(i["references"].as_array().unwrap().iter().all(|x| x["status"] == "not_needed"), "{i:#}");
}

#[test]
fn symbolic_links_are_never_followed() {
    let r = Root::new("links");
    let files = joomla("5.1.0");
    let site = PathBuf::from(r.unpack("tree/site", &files));
    let reference = r.unpack("ref", &files);
    let outside = r.w("outside/users.php", b"<?php // users");
    // Equal content behind a link is still not the file of the program.
    let users = site.join("administrator/components/com_users/users.php");
    fs::remove_file(&users).unwrap();
    symlink(&outside, &users).unwrap();
    fs::remove_dir_all(site.join("libraries/src")).unwrap();
    symlink(Path::new(&reference).join("libraries/src"), site.join("libraries/src")).unwrap();
    symlink(r.p("outside"), site.join("includes/extra")).unwrap();
    symlink(r.p("outside"), site.join("components/com_linked")).unwrap();
    symlink(".", site.join("includes/loop")).unwrap();
    let a = r.one(&[&reference]);
    assert_eq!(paths(&a, "unverifiable"), ["administrator/components/com_users/users.php", "libraries/src/Version.php"]);
    assert!(a["unverifiable"].as_array().unwrap().iter().all(|x| x["reason"] == "symbolic_link"), "{a:#}");
    assert_eq!(paths(&a, "unexpected"), ["includes/extra", "includes/loop"]);
    assert_eq!((a["files_missing"].as_u64(), a["files_modified"].as_u64()), (Some(0), Some(0)));

    // Without a difference the result is "incomplete", never "verified".
    fs::remove_file(site.join("includes/extra")).unwrap();
    fs::remove_file(site.join("includes/loop")).unwrap();
    assert_eq!(state(&r.one(&[&reference])), Some("incomplete"));

    // A version file behind a link is not read.
    let version = site.join("administrator/manifests/files/joomla.xml");
    fs::remove_file(&version).unwrap();
    symlink(Path::new(&reference).join("administrator/manifests/files/joomla.xml"), &version).unwrap();
    assert_eq!(state(&r.one(&[&reference])), Some("not_compared"));
}

#[test]
fn what_cannot_be_read_is_not_called_missing_or_changed() {
    if rustix::process::geteuid().as_raw() == 0 {
        return; // root reads everything
    }
    let r = Root::new("locked");
    let files = wordpress("6.5.2");
    let site = PathBuf::from(r.unpack("tree/site", &files));
    let reference = r.unpack("ref", &files);
    fs::set_permissions(site.join("index.php"), fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(site.join("wp-admin"), fs::Permissions::from_mode(0o000)).unwrap();
    let (code, v) = r.scan(&[&reference]);
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((code, state(a), numbers(a)), (2, Some("incomplete"), [3, 0, 0, 0, 2]), "{a:#}");
    assert!(a["unverifiable"].as_array().unwrap().iter().all(|x| x["reason"] == "permission_denied"));
}

#[test]
fn lists_are_bounded_and_totals_are_exact() {
    let r = Root::new("large");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    for i in 0..250 {
        r.w(&format!("tree/site/wp-admin/extra-{i}.php"), b"x");
    }
    let mut list = fs::read_to_string(r.list("list", "wordpress", "6.5.2", &files, true)).unwrap();
    for i in 0..60_000 {
        list += &format!("{i:032x}  wp-includes/large/file-{i}.php\n");
    }
    r.w("list", list.as_bytes());
    let a = r.one(&[&r.p("list")]);
    assert_eq!(numbers(&a), [5, 0, 60_000, 250, 0]);
    assert_eq!((paths(&a, "missing").len(), paths(&a, "unexpected").len()), (cms::LISTED_PATHS, cms::LISTED_PATHS));

    let r = Root::new("many");
    for i in 0..cms::LISTED_APPLICATIONS + 5 {
        r.unpack(&format!("tree/{i:04}"), &files);
    }
    r.w("tree/0104/index.php", b"changed");
    let (_, v) = r.scan(&[&r.unpack("ref", &files)]);
    let i = &v["cms_integrity"];
    assert_eq!((i["applications"].as_array().unwrap().len(), i["applications_omitted"].as_u64()), (cms::LISTED_APPLICATIONS, Some(5)));
    assert_eq!((i["applications_found"].as_u64(), numbers(i)), (Some(105), [105 * 5 - 1, 1, 0, 0, 0]));
    assert_eq!(state(&i["applications"][0]), Some("MODIFIED"), "an application with differences is listed first");
}

/// Everything of a report except its times, its identity and what it says about the comparison: the
/// block, the one statement about it and the lines about differences and gaps. The other four statements stay.
fn rest(mut v: Value) -> Value {
    let o = v.as_object_mut().unwrap();
    for k in ["scan_id", "started_at", "completed_at", "metrics", "resources", "cms_integrity"] {
        o.remove(k);
    }
    let statements = o["overview"]["statements"].as_array_mut().unwrap();
    statements.retain(|x| x["code"] != "cms_integrity");
    assert_eq!(statements.len(), 4);
    for (k, own) in [("attention", ["cms_differs", "cms_incomplete"]), ("next_steps", ["review_cms", "complete_cms"])] {
        // "none" is there only if there is nothing else.
        o["overview"][k].as_array_mut().unwrap().retain(|x| x["code"] != "none" && own.iter().all(|c| x["code"] != *c));
    }
    o["rules"].as_object_mut().unwrap().remove("load");
    for p in o["rules"]["by_provider"].as_object_mut().unwrap().values_mut() {
        p.as_object_mut().unwrap().remove("parse_ms");
    }
    v
}

#[test]
fn verdict_exit_code_and_coverage_are_the_same_with_and_without_the_comparison() {
    let r = Root::new("same");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let good = r.unpack("ref", &files);
    let other = r.unpack("other", &wordpress("6.5.1"));
    let compare = |r: &Root, code: i32, state: &str| {
        for reference in [&good, &other] {
            for all in [&[][..], &["--all"]] {
                let (c0, plain) = r.scan_path(&r.p("tree"), all);
                let (c1, with) = r.scan_path(&r.p("tree"), &[all, &["--cms-reference", reference]].concat());
                assert_eq!((c0, c1), (code, code), "{state}");
                assert!(plain.get("cms_integrity").is_none() && with["cms_integrity"].is_object(), "off by default");
                let said = |v: &Value| v["overview"]["statements"][3]["state"].as_str().unwrap().to_string();
                assert!(said(&plain) == "not_requested" && said(&with) != "not_requested", "{state}");
                for k in ["bytes_read", "bytes_inspected_hash", "bytes_inspected_pattern", "corpus_bytes"] {
                    assert_eq!(plain["metrics"][k], with["metrics"][k], "{state}: {k}");
                }
                assert_eq!(plain["resources"]["limits"], with["resources"]["limits"]);
                assert_eq!(rest(plain), rest(with), "{state}");
            }
        }
    };
    compare(&r, 0, "clean");
    r.w("tree/site/wp-admin/about.php", b"<?php // changed");
    r.w("tree/site/wp-includes/extra.php", b"x");
    for p in ["shell.php", "cgi-bin/log.php", "wp-content/db.php", "wp-content/mu-plugins/m.php"] {
        r.w(&format!("tree/site/{p}"), CODE);
    }
    compare(&r, 0, "modified");
    if rustix::process::geteuid().as_raw() != 0 {
        fs::set_permissions(r.0.join("tree/site/index.php"), fs::Permissions::from_mode(0o000)).unwrap();
        compare(&r, 2, "incomplete");
    }
    r.w("tree/site/shell.php", MARK);
    compare(&r, 1, "detected");
}

#[test]
fn a_file_equal_to_its_reference_is_still_scanned() {
    let r = Root::new("equal-detected");
    let mut files = wordpress("6.5.2");
    files.push(("wp-admin/marked.php", String::from_utf8(MARK.to_vec()).unwrap()));
    r.unpack("tree/site", &files);
    let (code, v) = r.scan(&[&r.unpack("ref", &files)]);
    assert_eq!((code, v["result"].as_str(), v["counts"]["files_detected"].as_u64()), (1, Some("DETECTED"), Some(1)));
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((state(a), a["verified_to_review_total"].as_u64()), (Some("VERIFIED"), Some(1)));
    assert_eq!(both(&a["verified_to_review"][0]), ("VERIFIED", "DETECTED"));
    let text = r.text(&[&r.p("ref")]);
    assert!(
        text.contains("VERIFIED     detection: DETECTED: ") && text.contains("it is scanned like any other file and can be detected"),
        "{text}"
    );
}

/// The EICAR test file is a statement of its own: it is neither detected nor suspicious, so an equal one is not
/// listed for a review, and what the comparison says about it does not change.
#[test]
fn the_eicar_test_file_is_neither_detected_nor_suspicious_in_the_comparison() {
    let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    let r = Root::new("eicar");
    let mut files = wordpress("6.5.2");
    files.push(("wp-admin/equal.txt", eicar.clone()));
    let reference = r.unpack("ref", &files);
    r.unpack("tree/site", &files);
    let (code, v) = r.scan(&[&reference]);
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((code, v["result"].as_str()), (1, Some("TEST_FILE")));
    assert_eq!((state(a), a["verified_to_review_total"].as_u64()), (Some("VERIFIED"), Some(0)));

    r.w("tree/site/wp-admin/about.php", eicar.as_bytes());
    r.w("tree/site/new.php", eicar.as_bytes());
    let (code, v) = r.scan(&[&reference]);
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((code, v["result"].as_str(), v["counts"]["files_test"].as_u64()), (1, Some("TEST_FILE"), Some(3)));
    assert_eq!(both(&a["modified"][0]), ("MODIFIED", "TEST_FILE"));
    let u = &a["unassigned_php"];
    assert_eq!((u["detected"].as_u64(), u["suspicious"].as_u64()), (Some(0), Some(0)));
    let text = r.text(&[&reference]);
    assert!(text.contains("MODIFIED     detection: TEST FILE: "), "{text}");
}

/// Suspicious code in a file that equals the release is listed like a rule match in one, and the
/// statement of the summary has the numbers of the block.
#[test]
fn a_file_equal_to_its_reference_can_be_suspicious() {
    let r = Root::new("equal-suspicious");
    let mut files = wordpress("6.5.2");
    files.push(("wp-admin/runs.php", "<?php eval($_POST['x']);".to_string()));
    r.unpack("tree/site", &files);
    r.w("tree/site/other.php", b"<?php eval($_POST['x']);");
    let reference = r.unpack("ref", &files);
    let (code, v) = r.scan(&[&reference]);
    assert_eq!((code, v["result"].as_str(), v["counts"]["files_suspicious"].as_u64()), (1, Some("SUSPICIOUS"), Some(2)));
    let block = &v["cms_integrity"];
    let a = &block["applications"][0];
    assert_eq!((state(a), a["verified_to_review_total"].as_u64()), (Some("VERIFIED"), Some(1)));
    assert_eq!(both(&a["verified_to_review"][0]), ("VERIFIED", "SUSPICIOUS"));
    let u = &a["unassigned_php"];
    assert_eq!((u["detected"].as_u64(), u["suspicious"].as_u64()), (Some(0), Some(1)));
    for k in [
        "applications_found",
        "applications_modified",
        "applications_unverifiable",
        "packages_modified",
        "packages_unverifiable",
        "unassigned_php_files",
    ] {
        assert!(block[k].is_u64(), "the summary reads {k}");
    }
    let said = &v["overview"]["statements"][3];
    assert_eq!(said["state"], "verified");
    assert_eq!(said["text"], "CMS integrity: 1 application VERIFIED, equal to the named reference; 1 PHP file outside the comparison");
    assert!(r.text(&[&reference]).contains("VERIFIED     detection: SUSPICIOUS: "));
}

#[test]
fn a_file_from_the_cache_is_compared_too_and_the_stored_report_shows_it() {
    // A file that changed in the last minute is always read again. The scans below run in this process, so the process itself
    // starts once more with its clock ahead.
    const CLOCK: &str = "IMVSCAN_TEST_CLOCK_AHEAD";
    if std::env::var_os(CLOCK).is_none() {
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", "a_file_from_the_cache_is_compared_too_and_the_stored_report_shows_it", "--nocapture"]);
        let o = again.env(CLOCK, "3600").output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(o.status.success() && out.contains("1 passed"), "{out}{}", String::from_utf8_lossy(&o.stderr));
        return;
    }
    let r = Root::new("cache");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    r.w("tree/site/wp-admin/\u{1b}[31mred.php", b"x");
    r.w("tree/site/wp-admin/<b>.php", b"x");
    let list = r.list("list", "wordpress", "6.5.2", &files, true);
    let run = |args: &[&str]| r.cmd(args).output().unwrap();
    assert!(run(&["signatures", "compile"]).status.success());
    let again = || cms_job::run(&r.0, &["--cms-reference", &list, &r.p("tree")]).unwrap();
    again();
    let (code, v) = again();
    assert!(v["counts"]["files_cache_hit"].as_u64().unwrap() > 0, "{v:#}");
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((code, numbers(a)), (0, [5, 0, 0, 2, 0]), "{a:#}");
    let text = |args: &[&str]| String::from_utf8(run(args).stdout).unwrap();
    let human = imvscan::reporting::cms_integrity::text(&again().1["cms_integrity"]);
    for part in [
        "CMS INTEGRITY: 1 found; program files compared with the references below: 0 VERIFIED, 1 MODIFIED",
        "Integrity is not detection",
        "no proof of security",
        "WordPress 6.5.2",
        "UNEXPECTED   detection: NO DETECTION: ",
    ] {
        assert!(human.contains(part), "{part}: {human}");
    }
    let html = text(&["report", "html"]);
    assert!(html.contains("CMS integrity, not detections") && html.contains("no proof of security"), "{html}");
    assert!(!human.contains('\u{1b}') && !html.contains('\u{1b}') && !html.contains("<b>.php"));
}

/// The day of every comparison in these tests: 2026-12-23.
fn now() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(20_810 * 86_400)
}

fn given(references: Vec<PathBuf>) -> cms::Options {
    cms::Options { references, ..cms::Options::default() }
}

/// During a pause the comparison reads nothing. When the pause is over it says the same as without one.
#[test]
fn a_comparison_waits_during_a_pause_and_then_says_the_same() {
    let r = Root::new("pause");
    let files = wordpress("6.5.2");
    let tree = PathBuf::from(r.unpack("tree/site", &files));
    let reference = PathBuf::from(r.unpack("ref", &files));
    r.w("tree/site/wp-admin/about.php", b"<?php // changed");
    let rules = imvscan::signatures::load_dir(&r.0.join("rules")).unwrap();
    let found = entries(&scan(std::slice::from_ref(&tree), &rules, &ScanOptions::default()));
    let options = cms::Options { same_owner: true, ..given(vec![reference]) };
    let check = |job: &JobBudget| cms::check(&found, std::slice::from_ref(&tree), &options, now(), job, false);
    let job = || JobBudget::manual(&Config::default(), CancelToken::new());
    let want = check(&job());
    assert_eq!((want.complete, want.totals.files_modified), (true, 1));
    let paused = job();
    paused.set_paused(true);
    let got = std::thread::scope(|s| {
        let c = s.spawn(|| check(&paused));
        std::thread::sleep(std::time::Duration::from_millis(200));
        let waits = !c.is_finished() && paused.usage().bytes_reread == 0;
        // Before the assertion: a thread that waits would keep a failed test from ending.
        paused.set_paused(false);
        let got = c.join().unwrap();
        assert!(waits, "the comparison went on during the pause");
        got
    });
    assert_eq!(serde_json::to_value(&got).unwrap(), serde_json::to_value(&want).unwrap());
}

#[test]
fn a_stopped_job_makes_no_statement() {
    let r = Root::new("stop");
    let files = wordpress("6.5.2");
    let tree = PathBuf::from(r.unpack("tree/site", &files));
    let reference = PathBuf::from(r.unpack("ref", &files));
    let rules = imvscan::signatures::load_dir(&r.0.join("rules")).unwrap();
    let results = scan(std::slice::from_ref(&tree), &rules, &ScanOptions::default());
    let options = cms::Options { same_owner: true, ..given(vec![reference.clone()]) };
    let check = |stop: Option<StopReason>, interrupted| {
        let job = JobBudget::manual(&Config::default(), CancelToken::new());
        if let Some(s) = stop {
            job.stop(s);
        }
        cms::check(&entries(&results), std::slice::from_ref(&tree), &options, now(), &job, interrupted)
    };
    let r = check(None, false);
    assert_eq!((r.applications_verified, r.complete, r.totals.files_verified), (1, true, 5));
    for (stop, interrupted) in [(Some(StopReason::Deadline), false), (Some(StopReason::Caller(15)), false), (None, true)] {
        let r = check(stop, interrupted);
        assert_eq!((r.applications_not_compared, r.complete, r.totals.files_verified), (1, false, 0), "{r:?}");
        assert_eq!((r.totals.files_missing, r.totals.files_modified, r.totals.files_unexpected), (0, 0, 0));
        assert!(r.unassigned_php_files == 0 && r.applications[0].unassigned_php.is_none(), "no statement: {r:?}");
        assert!(r.packages_verified + r.packages_modified == 0 && r.applications[0].php_not_compared.is_none(), "{r:?}");
    }
    // A scan that was stopped before it reached the application does not know that there is none.
    let job = JobBudget::manual(&Config::default(), CancelToken::new());
    let none = |interrupted| cms::check(&[], std::slice::from_ref(&tree), &given(vec![reference.clone()]), now(), &job, interrupted);
    assert_eq!((none(true).applications_found, none(true).complete, none(false).complete), (0, false, true));
    // Nor does it call a reference damaged that it did not reach.
    let missing = given(vec![tree.join("does-not-exist")]);
    let job = JobBudget::manual(&Config::default(), CancelToken::new());
    assert!(cms::verify(&missing, &[], now(), &job).is_err());
    assert!(
        cms::verify(&given(vec![reference.clone(); cms::REFERENCES_MAX + 1]), &[], now(), &job).is_err_and(|e| e.contains("more than 100"))
    );
    job.stop(StopReason::Deadline);
    assert!(cms::verify(&missing, &[], now(), &job).is_ok());
}

/// The totals of the block `unassigned_php`: web root, wp-content, mu-plugins, directories, without code, observed,
/// in packages, equal to the release.
fn outside(a: &Value) -> [u64; 8] {
    [
        "web_root_total",
        "wp_content_total",
        "must_use_plugins_total",
        "directories_total",
        "php_without_code",
        "php_in_observed_places",
        "php_in_packages",
        "php_verified",
    ]
    .map(|k| a["unassigned_php"][k].as_u64().unwrap())
}

/// Path, files, PHP files and named PHP files of each directory.
fn directories(a: &Value) -> Vec<(String, u64, u64, usize)> {
    let base = format!("{}/", a["path"].as_str().unwrap());
    let d = a["unassigned_php"]["directories"].as_array().unwrap();
    let n = |x: &Value, k: &str| x[k].as_u64().unwrap();
    d.iter()
        .map(|x| {
            let path = x["path"].as_str().unwrap().strip_prefix(&base).unwrap().to_string();
            (path, n(x, "files"), n(x, "php_files"), x["examples"].as_array().unwrap().len())
        })
        .collect()
}

/// The paths of a list of the block `unassigned_php`, relative to the application.
fn unassigned(a: &Value, key: &str) -> Vec<String> {
    let mut u = a["unassigned_php"].clone();
    u["path"] = a["path"].clone();
    paths(&u, key)
}

#[test]
fn php_files_that_wordpress_does_not_know_are_listed_by_place() {
    let r = Root::new("unassigned");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    let s = |rel: &str, d: &[u8]| r.w(&format!("tree/site/{rel}"), d);
    // Every one of these is named, whatever its name says.
    for p in ["aaa.php", "wordfence-waf.php", "wp-config.php", "z.PHTML", "wp-content/object-cache.php", "wp-content/x.php"] {
        s(p, CODE);
    }
    s("wp-content/index.php", b"<?php system('x');");
    s("wp-content/mu-plugins/loader.php", CODE);
    for i in 0..4 {
        s(&format!("wp-content/mu-plugins/pack/{i}.php"), CODE);
    }
    s("cgi-bin/log.php", CODE);
    s("robots.txt/deep/er.php", CODE);
    s("robots.txt/note.txt", b"x");
    // No code, or not PHP by name.
    s("empty/index.php", b"<?php // Silence is golden.");
    s("static/app.js", b"x");
    s("google1234.html", b"x");
    s("stub.php", b"<?php exit;");
    // Already an observation, or in a place for own programs.
    s("wp-content/uploads/2026/x.php", CODE);
    s("images/x.php", CODE);
    s("wp-content/plugins/p/p.php", CODE);
    // Already additional.
    s("wp-includes/new.php", CODE);
    let a = r.one(&[&reference]);
    assert_eq!(unassigned(&a, "web_root"), ["aaa.php", "wordfence-waf.php", "wp-config.php", "z.PHTML"]);
    assert_eq!(unassigned(&a, "wp_content"), ["wp-content/index.php", "wp-content/object-cache.php", "wp-content/x.php"]);
    assert_eq!(unassigned(&a, "must_use_plugins"), ["wp-content/mu-plugins/loader.php"]);
    let d = |p: &str, files, php, named| (p.to_string(), files, php, named);
    assert_eq!(directories(&a), [d("cgi-bin", 1, 1, 1), d("robots.txt", 2, 1, 1), d("wp-content/mu-plugins/pack", 4, 4, 3)]);
    assert_eq!((outside(&a), a["unassigned_php"]["php_files"].as_u64()), ([4, 3, 1, 3, 2, 2, 1, 0], Some(14)), "{a:#}");
    assert_eq!(paths(&a, "unexpected"), ["wp-includes/new.php"]);
    let remark = |list: &str, i: usize| a["unassigned_php"][list][i]["remark"].as_str().map(str::to_string);
    assert_eq!((remark("web_root", 1), remark("web_root", 2).as_deref()), (None, Some("settings_file")));
    assert_eq!((remark("wp_content", 0), remark("wp_content", 1).as_deref(), remark("wp_content", 2)), (None, Some("drop_in"), None));

    let text = r.text(&[&reference]);
    for part in [
        "PHP files outside the comparison: 14",
        "WEB ROOT     UNEXPECTED, detection: NO DETECTION: ",
        "WEB ROOT     UNVERIFIABLE, detection: NO DETECTION: ",
        "/wp-config.php (settings file, no publisher reference exists)",
        "WP-CONTENT   MODIFIED, detection: NO DETECTION: ",
        "(drop-in: WordPress loads",
        "/cgi-bin: 1 PHP file with code, 0 DETECTED, 1 file in all: UNEXPECTED, detection: NO DETECTION: ",
        "/pack: 4 PHP files with code, 0 DETECTED, 4 files in all: ",
        "1 PHP file in plugins and themes, see the packages",
        "scan --observations",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    for word in ["original", "clean", "safe", "fake"] {
        assert!(!text.replace(&r.p(""), "").contains(word), "{word}: {text}");
    }

    // Without differences the application stays equal, and the text says that there is more.
    fs::remove_file(r.0.join("tree/site/wp-includes/new.php")).unwrap();
    assert_eq!(state(&r.one(&[&reference])), Some("VERIFIED"));
    assert!(r.text(&[&reference]).contains(&format!(
        "program files VERIFIED: all 5 are equal to the reference {reference} (SHA-256). Besides, 14 PHP files outside the comparison"
    )));
}

#[test]
fn integrity_and_detection_are_two_statements_about_a_file() {
    let r = Root::new("both");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    r.w("tree/site/a.php", &[b"<?php echo 1; //", MARK].concat());
    r.w("tree/site/b.php", CODE);
    r.w("tree/site/x/a.php", &[b"<?php echo 1; //", MARK].concat());
    r.w("tree/site/x/b.php", CODE);
    r.w("tree/site/wp-content/index.php", CODE);
    r.w("tree/site/wp-admin/about.php", MARK);
    r.w("tree/site/wp-includes/a/b.php", b"<?php // other");
    fs::remove_file(r.0.join("tree/site/license.txt")).unwrap();
    symlink("b.php", r.0.join("tree/site/c.php")).unwrap();
    let (code, v) = r.scan(&[&reference]);
    let a = &v["cms_integrity"]["applications"][0];
    let all = |l: &Value| l.as_array().unwrap().iter().map(|f| both(f).0.to_string() + "/" + both(f).1).collect::<Vec<_>>();
    let u = &a["unassigned_php"];
    assert_eq!((code, a["reference"]["path"].as_str()), (1, Some(reference.as_str())));
    assert_eq!(all(&a["modified"]), ["MODIFIED/DETECTED", "MODIFIED/NO_DETECTION"]);
    assert_eq!(all(&a["missing"]), ["MISSING/none"]);
    assert_eq!(all(&u["web_root"]), ["UNEXPECTED/DETECTED", "UNEXPECTED/NO_DETECTION", "UNEXPECTED/NOT_SCANNED"]);
    assert_eq!(all(&u["directories"][0]["examples"]), ["UNEXPECTED/DETECTED", "UNEXPECTED/NO_DETECTION"]);
    // The release has a file of this name in wp-content, but with other content.
    assert_eq!(all(&u["wp_content"]), ["MODIFIED/NO_DETECTION"]);
    assert_eq!((u["detected"].as_u64(), u["directories"][0]["detected"].as_u64()), (Some(2), Some(1)));
    let text = r.text(&[&reference]);
    for part in
        ["MODIFIED     detection: DETECTED: ", "WEB ROOT     UNEXPECTED, detection: DETECTED: ", "/x: 2 PHP files with code, 1 DETECTED, "]
    {
        assert!(text.contains(part), "{part}: {text}");
    }
}

#[test]
fn php_files_that_joomla_and_drupal_do_not_know_are_listed() {
    let r = Root::new("unassigned-other");
    let files = joomla("5.1.0");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    let s = |rel: &str, d: &[u8]| r.w(&format!("tree/site/{rel}"), d);
    for p in ["configuration.php", "x.php", "tmp/x.php", "logs/x.php", "cache/x.php", "shop/x.php", "shop/y.php"] {
        s(p, CODE);
    }
    // Joomla writes such files itself.
    s("logs/error.php", b"#\n#<?php die('Forbidden.'); ?>\n");
    // In the templates of the program only PHP is additional: styles and images belong there.
    s("templates/cassiopeia/error2.php", CODE);
    s("templates/cassiopeia/html/x/default.php", CODE);
    s("templates/cassiopeia/css/user.css", b"x");
    s("templates/mine/index.php", CODE);
    s("components/com_mine/mine.php", CODE);
    let a = r.one(&[&reference]);
    assert_eq!(paths(&a, "unexpected"), ["templates/cassiopeia/error2.php", "templates/cassiopeia/html/x/default.php"]);
    assert_eq!(unassigned(&a, "web_root"), ["configuration.php", "x.php"]);
    let d: Vec<_> = directories(&a).into_iter().map(|(p, files, php, _)| (p, files, php)).collect();
    let want = [("cache", 1, 1), ("components", 1, 1), ("logs", 2, 1), ("shop", 2, 2), ("templates", 2, 1), ("tmp", 1, 1)];
    assert_eq!(d, want.map(|(p, f, n)| (p.to_string(), f, n)));
    // The installer is equal to that of the release.
    assert_eq!(outside(&a), [2, 0, 0, 6, 1, 0, 0, 1]);

    for (version, files) in [("10.2.3", drupal("10.2.3")), ("7.103", drupal7("7.103"))] {
        let r = Root::new("unassigned-drupal");
        r.unpack("tree/site", &files);
        let reference = r.unpack("ref", &files);
        for p in ["x.php", "old/x.php", "sites/default/settings.php", "sites/default/files/x.php"] {
            r.w(&format!("tree/site/{p}"), CODE);
        }
        let a = r.one(&[&reference]);
        assert_eq!((unassigned(&a, "web_root"), directories(&a)[0].0.as_str()), (vec!["x.php".to_string()], "old"), "{version}");
        // The settings; their template is equal to that of the release.
        assert_eq!(outside(&a), [1, 0, 0, 2, 0, 1, 0, 1], "{version}: {a:#}");
        let settings = &a["unassigned_php"]["directories"][1]["examples"][0];
        assert_eq!((both(settings), settings["remark"].as_str()), (("UNVERIFIABLE", "NO_DETECTION"), Some("settings_file")));
    }
}

#[test]
fn only_the_settings_file_in_its_place_is_called_one() {
    let cases = [
        (wordpress("6.5.2"), "wp-config.php", &["wp-config-old.php", "wp-config.bak.php", "WP-config.php", "x/wp-config.php"][..]),
        (joomla("5.1.0"), "configuration.php", &["configuration-old.php", "x/configuration.php", "administrator/configuration.php"]),
        (drupal("10.2.3"), "sites/default/settings.php", &["settings.php", "sites/default/settings2.php", "sites/x/settings.php"]),
    ];
    for (files, settings, others) in cases {
        let r = Root::new("settings");
        r.unpack("tree/site", &files);
        let reference = r.unpack("ref", &files);
        for p in others.iter().chain([&settings]) {
            r.w(&format!("tree/site/{p}"), CODE);
        }
        // A rule matches in it: the settings file is scanned and reported like any other.
        r.w(&format!("tree/site/{settings}"), &[b"<?php echo 1; //", MARK].concat());
        let (code, v) = r.scan(&[&reference]);
        let u = &v["cms_integrity"]["applications"][0]["unassigned_php"];
        let mut all: Vec<&Value> = u["web_root"].as_array().unwrap().iter().collect();
        all.extend(u["directories"].as_array().unwrap().iter().flat_map(|d| d["examples"].as_array().unwrap()));
        assert_eq!((code, all.len()), (1, others.len() + 1), "{u:#}");
        for f in all {
            let own = f["path"] == json!(r.p(&format!("tree/site/{settings}")));
            let want = if own { (("UNVERIFIABLE", "DETECTED"), Some("settings_file")) } else { (("UNEXPECTED", "NO_DETECTION"), None) };
            assert_eq!((both(f), f["remark"].as_str()), want, "{f}");
        }
    }
}

#[test]
fn php_files_in_known_directories_are_listed_in_groups() {
    let find = |a: &Value, p: &str| {
        let base = a["path"].as_str().unwrap().to_string();
        let d = a["unassigned_php"]["directories"].as_array().unwrap().clone();
        d.into_iter().find(|d| d["path"] == json!(format!("{base}/{p}"))).unwrap_or_else(|| panic!("{p}: {a:#}"))
    };
    let r = Root::new("known-wordpress");
    let mut files = wordpress("6.5.2");
    files.push(("wp-content/languages/el.l10n.php", "<?php return ['a'];".into()));
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    let clean = r.one(&[&reference]);
    assert_eq!((directories(&clean).len(), outside(&clean)[7]), (0, 2), "the same as in the release: {clean:#}");
    // One is changed, others are new. Files of a directory do not have to follow each other.
    for p in
        ["languages/a.php", "languages/el.l10n.php", "languages/plugins/x-el.l10n.php", "languages/z.php", "plugins/x.php", "wflogs/y.php"]
    {
        r.w(&format!("tree/site/wp-content/{p}"), CODE);
    }
    let a = r.one(&[&reference]);
    let d: Vec<_> = directories(&a).into_iter().map(|d| (d.0, d.2)).collect();
    let want = [("languages", 3), ("languages/plugins", 1), ("plugins", 1), ("wflogs", 1)];
    assert_eq!(d, want.map(|(p, n)| (format!("wp-content/{p}"), n)));
    let named = find(&a, "wp-content/languages")["examples"].as_array().unwrap().iter().map(|f| both(f).0.to_string()).collect::<Vec<_>>();
    assert_eq!(named, ["UNEXPECTED", "MODIFIED", "UNEXPECTED"]);

    let r = Root::new("known-joomla");
    let mut files = joomla("5.1.0");
    for p in ["media/system/js/core.js", "language/en-GB/localise.php", "cli/joomla.php", "administrator/index.php"] {
        files.push((p, "<?php echo 2;".into()));
    }
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    assert_eq!(directories(&r.one(&[&reference])).len(), 0);
    let new = ["media/x.php", "media/system/js/x.php", "language/el-GR/x.php", "cli/x.php", "administrator/x.php", "installation/x.php"];
    let own = [
        "components/com_a/a.php",
        "components/com_a/b.php",
        "components/com_b/x/b.php",
        "administrator/modules/mod_a/a.php",
        "plugins/system/mine/m.php",
    ];
    for p in new.iter().chain(&own) {
        r.w(&format!("tree/site/{p}"), CODE);
    }
    let a = r.one(&[&reference]);
    assert_eq!((outside(&a)[3], a["unassigned_php"]["php_files"].as_u64()), (9, Some(11)), "every file is in one group: {a:#}");
    for p in new {
        assert_eq!(find(&a, Path::new(p).parent().unwrap().to_str().unwrap())["php_files"], 1);
    }
    // One line for all own components, with the first file of each.
    let c = find(&a, "components");
    assert_eq!((c["php_files"].as_u64(), c["packages"].as_u64(), c["examples"].as_array().unwrap().len()), (Some(3), Some(2), 2));
    assert!(r.text(&[&reference]).contains("/components: 3 PHP files in 2 packages with code, 0 DETECTED, 3 files in all: "));

    let r = Root::new("known-drupal");
    let files = drupal("10.2.3");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    for p in ["sites/x.php", "sites/default/x.php", "modules/contrib/m/m.php", "modules/custom/c.php", "vendor/a/b/c.php"] {
        r.w(&format!("tree/site/{p}"), CODE);
    }
    let a = r.one(&[&reference]);
    let d: Vec<_> = directories(&a).into_iter().map(|d| (d.0, d.2)).collect();
    assert_eq!(d, [("modules", 2), ("sites", 1), ("sites/default", 1), ("vendor", 1)].map(|(p, n)| (p.to_string(), n)));
}

#[test]
fn a_directory_that_only_looks_like_an_application_hides_nothing() {
    let r = Root::new("lookalike");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    // One file with a version that nobody has a reference for, or without any version.
    for (dir, version) in [("x", "<?php\n$wp_version = '99.9';\n"), ("y", "<?php echo 1;")] {
        r.w(&format!("tree/site/{dir}/wp-includes/version.php"), version.as_bytes());
        r.w(&format!("tree/site/{dir}/deep/shell.php"), &[b"<?php echo 1; //", MARK].concat());
        r.w(&format!("tree/site/{dir}/wp-config.php"), CODE);
    }
    let (code, v) = r.scan(&[&reference]);
    let i = &v["cms_integrity"];
    assert_eq!((code, i["php_files_not_compared"].as_u64(), i["complete"].as_bool()), (1, Some(6), Some(false)), "{i:#}");
    let get = |p: &str| i["applications"].as_array().unwrap().iter().find(|a| a["path"] == json!(r.p(p))).unwrap();
    assert_eq!(get("tree/site")["unassigned_php"]["other_applications"], 2);
    for (p, gap) in [("tree/site/x", "no_reference"), ("tree/site/y", "not_compared")] {
        let (a, u) = (get(p), &get(p)["php_not_compared"]);
        assert_eq!((state(a), a["unassigned_php"].is_null()), (Some(gap), true));
        let n = |k: &str| u[k].as_u64().unwrap();
        assert_eq!((n("php_files"), n("detected"), n("typical_files_found"), n("typical_files")), (3, 1, 0, 8), "{u:#}");
        assert_eq!(u["few_typical_files"], true);
        let named: Vec<_> = u["examples"].as_array().unwrap().iter().map(|f| (both(f), f["remark"].as_str())).collect();
        let unverifiable = |d| ("UNVERIFIABLE", d);
        assert_eq!(
            named,
            [(unverifiable("DETECTED"), None), (unverifiable("NO_DETECTION"), Some("settings_file")), (unverifiable("NO_DETECTION"), None)]
        );
    }
    let text = r.text(&[&reference]);
    assert!(text.contains("NOT COMPARED 3 PHP files here, 1 DETECTED. Only 0 of 8 files that every complete installation has"), "{text}");
    assert!(text.contains("/x/deep/shell.php"), "{text}");
}

#[test]
fn many_broken_copies_are_counted_and_only_some_are_listed() {
    let r = Root::new("broken");
    let files = wordpress("6.5.2");
    let mut list = fs::read_to_string(r.list("list", "wordpress", "6.5.2", &files, true)).unwrap();
    for i in 0..200 {
        list += &format!("{i:032x}  wp-includes/large/file-{i}.php\n");
    }
    r.w("list", list.as_bytes());
    // Every copy has only its version file and one PHP file; the last ones have more.
    let n = 1500;
    for i in 0..n {
        r.w(&format!("tree/{i:04}/wp-includes/version.php"), files[6].1.as_bytes());
        for x in 0..if i >= n - 50 { 3 } else { 1 } {
            r.w(&format!("tree/{i:04}/x{x}.php"), CODE);
        }
    }
    let (_, v) = r.scan(&[&r.p("list")]);
    let i = &v["cms_integrity"];
    let n = n as u64;
    assert_eq!((i["applications_found"].as_u64(), i["applications_modified"].as_u64()), (Some(n), Some(n)));
    assert_eq!((numbers(i), i["unassigned_php_files"].as_u64()), ([n, 0, n * 204, 0, 0], Some(n + 100)), "every total is exact");
    let apps = i["applications"].as_array().unwrap();
    assert_eq!((apps.len(), i["applications_omitted"].as_u64()), (cms::LISTED_APPLICATIONS, Some(n - 100)));
    // Those with most PHP files are listed first, although they were compared last, and all have their lists.
    assert_eq!((paths(&apps[0], "missing").len(), outside(&apps[0])[0], unassigned(&apps[0], "web_root").len()), (100, 3, 3));
    assert!(apps.iter().all(|a| paths(a, "missing").len() == 100 && !unassigned(a, "web_root").is_empty()));
}

#[test]
fn many_php_files_hide_nothing_and_the_report_stays_bounded() {
    let r = Root::new("flood");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    for i in 0..10_000 {
        r.w(&format!("tree/site/{i:05}.php"), CODE);
    }
    for i in 0..60 {
        r.w(&format!("tree/site/d{i:02}/x.php"), CODE);
    }
    r.w("tree/site/wp-content/db.php", CODE);
    r.w("tree/site/wp-content/mu-plugins/m.php", CODE);
    let a = r.one(&[&reference]);
    assert_eq!((outside(&a), a["unassigned_php"]["php_files"].as_u64()), ([10_000, 1, 1, 60, 0, 0, 0, 1], Some(10_062)));
    let n = |k: &str| a["unassigned_php"][k].as_array().unwrap().len();
    // 100 single files; the few in the other places are among them.
    assert_eq!((n("web_root"), n("wp_content"), n("must_use_plugins"), n("directories")), (98, 1, 1, 50));
    let text = r.text(&[&reference]);
    let lines = |label: &str| text.lines().filter(|l| l.trim_start().starts_with(label)).count();
    assert_eq!((lines("WEB ROOT"), lines("DIRECTORY"), lines("WP-CONTENT"), lines("MU-PLUGIN")), (21, 21, 1, 1), "{text}");
    assert!(text.contains("... and 9980 more") && text.contains("... and 40 more"), "{text}");
}

#[test]
fn the_paths_of_a_report_are_shared_by_its_applications() {
    let r = Root::new("shared");
    let files = wordpress("6.5.2");
    for site in 0..70 {
        let dir = format!("tree/{site:03}");
        r.unpack(&dir, &files);
        for i in 0..if site < 60 { 120 } else { 1 } {
            r.w(&format!("{dir}/{i:03}.php"), CODE);
        }
        r.w(&format!("{dir}/d/x.php"), CODE);
    }
    let (_, v) = r.scan(&[&r.unpack("ref", &files)]);
    let i = &v["cms_integrity"];
    assert_eq!(i["unassigned_php_files"].as_u64(), Some(60 * 121 + 10 * 2), "every total is exact");
    let apps = i["applications"].as_array().unwrap();
    let paths = |a: &Value| {
        let d = a["unassigned_php"]["directories"].as_array().unwrap();
        let below: usize = d.iter().map(|d| 1 + d["examples"].as_array().unwrap().len()).sum();
        a["unassigned_php"]["web_root"].as_array().unwrap().len() + below
    };
    let all: Vec<usize> = apps.iter().map(paths).collect();
    assert!(all.iter().sum::<usize>() <= cms::unassigned::REPORT_PATHS, "{all:?}");
    assert!(all.iter().all(|n| *n >= 3) && all[..60].iter().all(|n| *n >= 50), "no application is left without its paths: {all:?}");
    assert_eq!(apps[0]["unassigned_php"]["web_root_total"], 120, "those with more files come first");
}

#[test]
fn hostile_names_are_escaped_and_never_end_a_line() {
    let r = Root::new("names");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    for p in ["\u{1b}[31mred.php", "a\nWEB ROOT /x.php", "<b>.php", "\u{202e}php.php", "e\u{1b}[2J\n/x.php", "<i>/<u>.php"] {
        r.w(&format!("tree/site/{p}"), CODE);
    }
    let raw = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"tree/site/\xff.php");
    fs::write(r.0.join(raw), CODE).unwrap();
    let a = r.one(&[&reference]);
    assert_eq!((outside(&a)[0], outside(&a)[3]), (4, 3), "{a:#}");
    assert!(a["unassigned_php"]["web_root"].as_array().unwrap().iter().any(|f| f["path_hex"].is_string()));
    let text = r.text(&[&reference]);
    assert_eq!(text.lines().filter(|l| l.trim_start().starts_with("WEB ROOT")).count(), 4, "{text}");
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text}");
    assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    cms_job::run(&r.0, &["--cms-reference", &reference, &r.p("tree")]).unwrap();
    let html = String::from_utf8(r.cmd(&["report", "html"]).output().unwrap().stdout).unwrap();
    assert!(html.contains("WEB ROOT") && html.contains("DIRECTORY"), "{html}");
    assert!(!html.contains("<b>.php") && !html.contains("<u>.php") && !html.contains(['\u{1b}', '\u{202e}']), "{html}");
}

#[test]
fn an_application_inside_another_is_reported_as_itself() {
    let r = Root::new("nested");
    let files = wordpress("6.5.2");
    let reference = r.unpack("ref", &files);
    for dir in ["tree/site", "tree/site/blog", "tree/site/old/copy"] {
        r.unpack(dir, &files);
        r.w(&format!("{dir}/x.php"), CODE);
    }
    r.unpack("tree/site/other", &wordpress("6.5.1"));
    r.w("tree/site/other/x.php", CODE);
    r.w("tree/site/old/y.php", CODE);
    let (code, v) = r.scan(&[&reference]);
    let i = &v["cms_integrity"];
    assert_eq!((code, i["applications_found"].as_u64(), i["applications_verified"].as_u64()), (0, Some(4), Some(3)), "{i:#}");
    let get = |p: &str| i["applications"].as_array().unwrap().iter().find(|a| a["path"] == json!(r.p(p))).unwrap();
    let a = get("tree/site");
    assert_eq!((unassigned(a, "web_root"), a["unassigned_php"]["other_applications"].as_u64()), (vec!["x.php".to_string()], Some(3)));
    // The directory next to the inner application is still named.
    assert_eq!(directories(a), [("old".to_string(), 1, 1, 1)]);
    for inner in ["tree/site/blog", "tree/site/old/copy"] {
        assert_eq!(unassigned(get(inner), "web_root"), ["x.php"]);
    }
    // Without a reference there is no statement about it, and it is counted as such, with its PHP files.
    let rest = &get("tree/site/other")["php_not_compared"];
    assert_eq!((rest["php_files"].as_u64(), rest["examples"].as_array().unwrap().len()), (Some(6), 6), "{rest:#}");
    assert!(get("tree/site/other")["unassigned_php"].is_null() && state(get("tree/site/other")) == Some("no_reference"));
    assert_eq!((i["applications_without_reference"].as_u64(), i["complete"].as_bool()), (Some(1), Some(false)));
}

#[test]
fn links_are_not_followed_and_closed_directories_are_said() {
    let r = Root::new("unassigned-links");
    let files = wordpress("6.5.2");
    let site = PathBuf::from(r.unpack("tree/site", &files));
    let reference = r.unpack("ref", &files);
    r.w("outside/hidden.php", CODE);
    symlink(r.p("outside"), site.join("linked")).unwrap();
    symlink(r.p("outside/hidden.php"), site.join("linked.php")).unwrap();
    symlink(".", site.join("loop")).unwrap();
    let a = r.one(&[&reference]);
    let u = &a["unassigned_php"];
    assert_eq!((unassigned(&a, "web_root"), u["web_root"][0]["reason"].as_str()), (vec!["linked.php".to_string()], Some("symbolic_link")));
    assert_eq!((outside(&a)[3], u["not_examined"].as_u64(), u["complete"].as_bool()), (0, Some(3), Some(false)), "{a:#}");
    assert!(!a.to_string().contains("hidden.php"));
    assert_eq!(r.scan(&[&reference]).1["cms_integrity"]["complete"], false);
    assert!(r.text(&[&reference]).contains("3 links, directories or files not entered or read"));

    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }
    let r = Root::new("unassigned-locked");
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    r.w("tree/site/x.php", CODE);
    r.w("tree/site/notes.txt", b"x");
    r.w("tree/site/closed/y.php", CODE);
    let lock = |p: &str, mode| fs::set_permissions(r.0.join("tree/site").join(p), fs::Permissions::from_mode(mode)).unwrap();
    ["x.php", "notes.txt", "closed"].into_iter().for_each(|p| lock(p, 0o000));
    let (code, v) = r.scan(&[&reference]);
    lock("closed", 0o700);
    let u = &v["cms_integrity"]["applications"][0]["unassigned_php"];
    assert_eq!((code, u["web_root"][0]["reason"].as_str()), (2, Some("permission_denied")), "{u:#}");
    // The text file is of no interest; the closed directory is.
    assert_eq!(
        (u["web_root_total"].as_u64(), u["not_examined"].as_u64(), u["complete"].as_bool()),
        (Some(1), Some(2), Some(false)),
        "{u:#}"
    );
}

/// The release in another language: one more line in the version file, a translated sample, translations.
fn translated(version: &str, language: &str) -> Release {
    let mut files = wordpress(version);
    files.last_mut().unwrap().1 += &format!("\n$wp_local_package = '{language}';\n");
    files.push(("wp-config-sample.php", format!("<?php // {language}")));
    files.push(("wp-content/languages/admin-xx.mo", "x".into()));
    files.push((if language == "el" { "wp-content/languages/el.mo" } else { "wp-content/languages/de_DE.mo" }, "x".into()));
    files
}

#[test]
fn a_reference_in_another_language_is_named_as_the_cause() {
    let r = Root::new("language");
    let mut english = wordpress("6.5.2");
    english.push(("wp-config-sample.php", "<?php // sample".into()));
    let greek = translated("6.5.2", "el");
    let german = translated("6.5.2", "de_DE");
    let references =
        |name: &str, f: &Release| [r.unpack(&format!("ref-{name}"), f), r.list(&format!("md5-{name}"), "wordpress", "6.5.2", f, true)];
    let (en, el, de) = (references("en", &english), references("el", &greek), references("de", &german));
    for (site, wrong, right) in [(&greek, [&en, &de], &el), (&english, [&el, &de], &en)] {
        let _ = fs::remove_dir_all(r.0.join("tree"));
        r.unpack("tree/site", site);
        for reference in wrong.into_iter().flatten() {
            let a = r.one(&[reference]);
            let cause = a["probable_cause"].as_str().unwrap_or_default();
            assert!(
                cause.contains("another language") && cause.contains("differs only in the line with the language"),
                "{reference}: {a:#}"
            );
            // The files are listed all the same.
            assert_eq!(
                (state(&a), paths(&a, "modified")),
                (Some("MODIFIED"), vec!["wp-config-sample.php".into(), "wp-includes/version.php".into()])
            );
            assert!(r.text(&[reference]).contains("Probable cause: the reference is for another language"));
            // The reference in the right language is taken, in any order and with any hash.
            for right in right {
                for both in [[reference, right], [right, reference]] {
                    let a = r.one(&both.map(String::as_str));
                    assert_eq!((state(&a), a["probable_cause"].is_null()), (Some("VERIFIED"), true), "{both:?}: {a:#}");
                }
            }
        }
    }

    // A changed version file is not explained away by its language.
    let _ = fs::remove_dir_all(r.0.join("tree"));
    r.unpack("tree/site", &greek);
    let version = greek.iter().find(|f| f.0 == "wp-includes/version.php").unwrap().1.replace("<?php\n", "<?php\nsystem('x');\n");
    r.w("tree/site/wp-includes/version.php", version.as_bytes());
    let a = r.one(&[&en[0]]);
    assert!(a["probable_cause"].as_str().unwrap().contains("has other differences too"), "{a:#}");
    // In the right language the change has no such cause.
    let a = r.one(&[&el[0]]);
    assert_eq!((a["probable_cause"].is_null(), paths(&a, "modified")), (true, vec!["wp-includes/version.php".to_string()]), "{a:#}");
    // Text of the site that is no language is not repeated.
    r.w("tree/site/wp-includes/version.php", b"<?php\n$wp_version = '6.5.2';\n$wp_local_package = '<b>x</b>';\n");
    let a = r.one(&[&en[0]]);
    assert!(a["language"].is_null() && a["probable_cause"].is_null() && !a.to_string().contains("<b>"), "{a:#}");
}

#[test]
fn a_version_that_could_be_a_path_or_an_option_is_no_version() {
    let r = Root::new("version");
    let reference = r.unpack("ref", &wordpress("6.5.2"));
    for bad in ["..", ".", ".x", "-x", "../x", &"1".repeat(65)] {
        r.unpack("tree/site", &wordpress(bad));
        let a = r.one(&[&reference]);
        assert_eq!((state(&a), a["version"].is_null()), (Some("not_compared"), true), "{bad}: {a:#}");
    }
}

const AKISMET: &str = "<?php\n/*\nPlugin Name: Akismet\nVersion: 5.3\n*/\necho 1;";
const THEME: &str = "/*\nTheme Name: Twenty\nVersion: 1.9\n*/\nbody{}";

/// WordPress with a plugin of two files, a plugin of one file and a theme.
fn with_packages() -> Release {
    let mut files = wordpress("6.5.2");
    files.retain(|f| f.0 != "wp-content/themes/t/style.css");
    for (p, d) in [
        ("wp-content/plugins/akismet/akismet.php", AKISMET),
        ("wp-content/plugins/akismet/inc/a.js", "js"),
        ("wp-content/plugins/akismet/inc/a.php", "<?php echo 2;"),
        ("wp-content/plugins/hello.php", "<?php\n/*\nPlugin Name: Hello\nVersion: 1.7.2\n*/\necho 1;"),
        ("wp-content/plugins/index.php", "<?php // Silence is golden."),
        ("wp-content/themes/index.php", "<?php // Silence is golden."),
        ("wp-content/themes/twenty/functions.php", "<?php echo 3;"),
        ("wp-content/themes/twenty/style.css", THEME),
    ] {
        files.push((p, d.into()));
    }
    files
}

fn package<'v>(a: &'v Value, name: &str) -> &'v Value {
    let l = a["packages"]["listed"].as_array().unwrap();
    l.iter().find(|p| p["path"].as_str().unwrap().ends_with(&format!("/{name}"))).unwrap_or_else(|| panic!("{name}: {a:#}"))
}

/// Found, verified, modified and unverifiable packages.
fn packages(a: &Value) -> [u64; 4] {
    ["found", "verified", "modified", "unverifiable"].map(|k| a["packages"][k].as_u64().unwrap())
}

#[test]
fn packages_of_the_release_are_compared_with_it() {
    let r = Root::new("bundled");
    let files = with_packages();
    r.unpack("tree/site", &files);
    let references = [r.unpack("ref", &files), r.list("list", "wordpress", "6.5.2", &files, true)];
    for reference in &references {
        let a = r.one(&[reference]);
        assert_eq!((state(&a), packages(&a), directories(&a).len()), (Some("VERIFIED"), [3, 3, 0, 0], 0), "{a:#}");
        let p = package(&a, "akismet");
        assert_eq!((p["title"].as_str(), p["version"].as_str(), p["kind"].as_str()), (Some("Akismet"), Some("5.3"), Some("plugin")));
        assert_eq!((numbers(p), p["reference"]["path"].as_str()), ([3, 0, 0, 0, 0], Some(reference.as_str())));
        assert_eq!(
            (p["reference"]["source"].as_str(), package(&a, "twenty")["kind"].as_str()),
            (Some("application_release"), Some("theme"))
        );
        let text = r.text(&[reference]);
        assert!(text.contains("Plugins and themes: 3: 3 VERIFIED, 0 MODIFIED, 0 UNVERIFIABLE"), "{text}");
        assert!(text.contains(&format!(
            "PACKAGES     VERIFIED: 3 packages, every file equal to the copy in the release of the application ({reference}, "
        )));
        assert!(text.contains("plugin akismet 5.3, plugin hello.php 1.7.2, theme twenty 1.9"), "{text}");
    }
    // One file changed, one new, one gone.
    r.w("tree/site/wp-content/plugins/akismet/inc/a.php", CODE);
    let (code, v) = r.scan(&[&references[0]]);
    let codes = |k: &str| v["overview"][k].as_array().unwrap().iter().map(|n| n["code"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!((code, codes("attention"), codes("next_steps")), (0, vec!["cms_differs"], vec!["review_cms"]), "no rule knows it");
    let text = {
        use imvscan::reporting::operator::{Added, Facts, Head, overview, summary_text};
        summary_text(&Head::from_report(&v), &overview(&Facts::from_report(&v)), &Added::default())
    };
    assert!(text.contains("CMS integrity: 1 plugin or theme with changed, missing or unexpected files (no detection)"), "{text}");
    assert!(!text.contains("Nothing to do"), "{text}");
    r.w("tree/site/wp-content/plugins/akismet/inc/a.php", MARK);
    r.w("tree/site/wp-content/plugins/akismet/inc/a.txt", b"x");
    r.w("tree/site/wp-content/plugins/akismet/inc/z.php", CODE);
    fs::remove_file(r.0.join("tree/site/wp-content/plugins/akismet/inc/a.js")).unwrap();
    for reference in &references {
        let (code, v) = r.scan(&[reference]);
        let a = &v["cms_integrity"]["applications"][0];
        assert_eq!((code, state(a), packages(a)), (1, Some("VERIFIED"), [3, 2, 1, 0]), "{a:#}");
        let p = package(a, "akismet");
        assert_eq!((state(p), numbers(p), p["detected"].as_u64()), (Some("MODIFIED"), [1, 1, 1, 2, 0], Some(1)));
        assert_eq!(both(&p["modified"][0]), ("MODIFIED", "DETECTED"));
        assert_eq!(paths(p, "unexpected"), ["inc/z.php", "inc/a.txt"], "PHP files first");
        assert_eq!(a["packages"]["listed"][0]["path"], p["path"], "differences first");
        assert!(r.text(&[reference]).contains("PACKAGE      MODIFIED: plugin akismet 5.3, compared with "));
    }
    // Another version than that of the release: no statement, and never equal.
    r.unpack("tree/site", &files);
    r.w("tree/site/wp-content/plugins/akismet/akismet.php", AKISMET.replace("5.3", "5.4").as_bytes());
    for reference in &references {
        let a = r.one(&[reference]);
        assert_eq!((packages(&a), state(package(&a, "akismet"))), ([3, 2, 0, 1], Some("no_reference")), "{a:#}");
        assert_eq!(r.scan(&[reference]).1["cms_integrity"]["complete"], false);
    }
    // The main file is changed, its version is not: an unpacked release still has the reference.
    r.unpack("tree/site", &files);
    r.w("tree/site/wp-content/plugins/akismet/akismet.php", format!("{AKISMET}echo 5;").as_bytes());
    assert_eq!(paths(package(&r.one(&[&references[0]]), "akismet"), "modified"), ["akismet.php"]);
    assert_eq!(state(package(&r.one(&[&references[1]]), "akismet")), Some("no_reference"), "a list does not state the version");
    // A second file with a header does not hide the comparison.
    fs::remove_dir_all(r.0.join("tree/site")).unwrap();
    r.unpack("tree/site", &files);
    r.w("tree/site/wp-content/plugins/akismet/aaa.php", AKISMET.as_bytes());
    assert_eq!(paths(package(&r.one(&[&references[0]]), "akismet"), "unexpected"), ["aaa.php"]);
}

#[test]
fn packages_without_a_reference_are_listed_with_what_they_state() {
    let r = Root::new("packages");
    r.unpack("tree/site", &with_packages());
    let s = |rel: &str, d: &str| r.w(&format!("tree/site/wp-content/{rel}"), d.as_bytes());
    let plugin = |name: &str, version: &str| format!("<?php\n/*\nPlugin Name: {name}\nVersion: {version}\n*/\necho 1;");
    s("plugins/toolkit/toolkit.php", &plugin("Site Toolkit", "1.3.2"));
    s("plugins/toolkit/a/b.php", std::str::from_utf8(MARK).unwrap());
    s("plugins/none/x.php", "<?php echo 1;");
    s("plugins/late/late.php", &format!("<?php /*{}\nPlugin Name: Late\nVersion: 1\n*/", "x".repeat(8192)));
    s("plugins/two/a.php", &plugin("Two", "1.0"));
    s("plugins/two/b.php", &plugin("Two", "2.0"));
    s("plugins/html/a.php", &plugin("<b>bold</b>\u{1b}[31m", "1.0"));
    s("plugins/path/a.php", &plugin("Path", "../../x"));
    s("plugins/empty/readme.txt", "x");
    s("plugins/single.php", &plugin("Single", "3"));
    s("plugins/plain.php", "<?php echo 1;");
    s("themes/noheader/index.php", "<?php echo 1;");
    s("themes/blocks/style.css", "/*\nTheme Name: Blocks\nVersion: 2\n*/");
    s("mu-plugins/m.php", &plugin("Must", "4.5"));
    s("object-cache.php", &plugin("Cache", "6"));
    symlink(r.p("rules"), r.0.join("tree/site/wp-content/plugins/linked")).unwrap();
    // A version file in a plugin takes nothing out of it.
    s("plugins/toolkit/wp-includes/version.php", "<?php\n$wp_version = '1.0';");

    let (code, v) = r.scan_path(&r.p("tree"), &["--cms-integrity"]);
    let i = &v["cms_integrity"];
    let a = &i["applications"][0];
    assert_eq!((code, state(a), packages(a)), (1, Some("no_reference"), [13, 0, 0, 13]), "{a:#}");
    assert_eq!((i["packages_found"].as_u64(), i["complete"].as_bool()), (Some(13), Some(false)));
    let get = |n: &str| {
        let p = package(a, n);
        (p["version"].as_str(), state(p).unwrap(), p["php_files"].as_u64().unwrap(), p["reason"].as_str().unwrap())
    };
    assert_eq!(get("toolkit"), (Some("1.3.2"), "no_reference", 3, "there is no reference for version 1.3.2 of it"));
    assert_eq!((package(a, "toolkit")["detected"].as_u64(), get("single.php").0, get("blocks").0), (Some(1), Some("3"), Some("2")));
    for (name, why) in [
        ("none", "first 8 KiB"),
        ("late", "first 8 KiB"),
        ("two", "one and the same version"),
        ("path", "characters that no version has"),
        ("noheader", "no style.css"),
        ("linked", "symbolic link"),
    ] {
        let p = get(name);
        assert!(p.0.is_none() && p.1 == "not_compared" && p.3.contains(why), "{name}: {p:?}");
    }
    assert_eq!(package(a, "html")["title"], "<b>bold</b>\u{1b}[31m");
    let text = |args: &[&str]| String::from_utf8(r.cmd(args).output().unwrap().stdout).unwrap();
    let human = text(&["scan", "--format", "human", "--rules", &r.p("rules"), "--cms-integrity", &r.p("tree")]);
    assert!(
        human.contains("PACKAGE      UNVERIFIABLE: plugin toolkit 1.3.2, no statement: ") && human.contains("3 PHP files, 1 DETECTED"),
        "{human}"
    );
    assert!(human.contains("without a reference, so nothing can be said about them: ") && !human.contains('\u{1b}'), "{human}");
    text(&["signatures", "compile"]);
    text(&["scan", "--cms-integrity", &r.p("tree")]);
    let html = text(&["report", "html"]);
    assert!(html.contains("plugin toolkit 1.3.2") && !html.contains("<b>bold") && !html.contains('\u{1b}'), "{html}");

    // With a reference, must-use plugins and drop-ins say what they are; the plugin of one file is not listed twice.
    let a = r.scan(&[&r.unpack("ref", &with_packages())]).1["cms_integrity"]["applications"][0].clone();
    let u = &a["unassigned_php"];
    assert_eq!((u["must_use_plugins"][0]["title"].as_str(), u["must_use_plugins"][0]["version"].as_str()), (Some("Must"), Some("4.5")));
    assert_eq!((u["wp_content"][0]["title"].as_str(), packages(&a)), (Some("Cache"), [13, 3, 0, 10]));
    assert_eq!(directories(&a), [("wp-content/plugins".to_string(), 1, 1, 1)], "only plain.php");
}

#[test]
fn many_packages_are_counted_and_only_some_are_listed() {
    let r = Root::new("many-packages");
    let files = with_packages();
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    for i in 0..1200 {
        r.w(&format!("tree/site/wp-content/plugins/p{i:04}/p.php"), b"<?php\n/* Plugin Name: P\nVersion: 1 */");
    }
    r.w("tree/site/wp-content/themes/twenty/functions.php", CODE);
    let a = r.one(&[&reference]);
    assert_eq!((packages(&a), a["packages"]["listed"].as_array().unwrap().len()), ([1203, 2, 1, 1200], 100));
    assert!(a["packages"]["listed"][0]["path"].as_str().unwrap().ends_with("/themes/twenty"), "differences first");
    let text = r.text(&[&reference]);
    assert!(text.contains("1103 more are counted, but not listed") && text.contains("and 79 more"), "{text}");
    assert!(text.split("DETAILS").next().unwrap().lines().count() < 12, "{text}");
}

/// Files of an invented plugin of WordPress.org.
fn akismet() -> Vec<(&'static str, String)> {
    vec![("akismet.php", AKISMET.into()), ("inc/a.js", "js".into()), ("inc/a.php", "<?php echo 2;".into()), ("readme.txt", "new".into())]
}

/// A list as WordPress.org publishes it. The file readme.txt has two more permitted values.
fn published(plugin: &str, version: &str, files: &[(&str, String)]) -> String {
    let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let sums = |d: &str| json!({"md5": hex(&Md5::digest(d)), "sha256": hex(&Sha256::digest(d))});
    let mut all = serde_json::Map::new();
    for (p, d) in files {
        let v = if *p == "readme.txt" {
            let values = ["old", d.as_str(), "older"].map(|d| sums(d)["sha256"].clone());
            json!({"md5": [], "sha256": values})
        } else {
            sums(d)
        };
        all.insert(p.to_string(), v);
    }
    json!({"plugin": plugin, "version": version, "source": "https://example.org/", "files": all}).to_string()
}

/// Nobody but the owner can write below "dir".
fn protect(dir: &Path) {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        match e.file_type().unwrap() {
            t if t.is_dir() => protect(&e.path()),
            t if t.is_file() => fs::set_permissions(e.path(), fs::Permissions::from_mode(0o644)).unwrap(),
            _ => {}
        }
    }
}

/// What a scan keeps of its results for the comparison.
fn entries(results: &[imvscan::model::FileResult]) -> Vec<imvscan::model::FileEntry> {
    results.iter().map(imvscan::model::FileEntry::of).collect()
}

impl Root {
    /// The block and its text for a scan of the tree with the store. A test can only make files of one
    /// owner, so the rule about the owner of the site is off if "same_owner".
    fn with_store(&self, references: &[&str], same_owner: bool) -> (Value, String) {
        let tree = [self.0.join("tree")];
        let rules = imvscan::signatures::load_dir(&self.0.join("rules")).unwrap();
        let results = scan(&tree, &rules, &ScanOptions::default());
        let job = JobBudget::manual(&Config::default(), CancelToken::new());
        let references = references.iter().map(PathBuf::from).collect();
        let options = cms::Options { references, store: Some(self.0.join("store")), same_owner, ..cms::Options::default() };
        let v = serde_json::to_value(cms::check(&entries(&results), &tree, &options, now(), &job, false)).unwrap();
        let text = imvscan::reporting::cms_integrity::text(&v);
        (v, text)
    }
    /// The one application of such a scan.
    fn stored(&self) -> Value {
        self.with_store(&[], true).0["applications"][0].clone()
    }
}

#[test]
fn packages_are_compared_with_the_store() {
    let r = Root::new("store");
    r.unpack("tree/site", &wordpress("6.5.2"));
    let site = |rel: &str| format!("tree/site/wp-content/{rel}");
    let install = || {
        let _ = fs::remove_dir_all(r.0.join(site("plugins")));
        r.unpack(&site("plugins/akismet"), &akismet());
        for p in ["plugins/hello.php", "plugins/hello-dolly/hello.php"] {
            r.w(&site(p), b"<?php\n/* Plugin Name: Hello\nVersion: 1.7.2 */");
        }
        r.w(&site("plugins/hello-dolly/readme.txt"), b"older");
        r.w(&site("plugins/shop/shop.php"), b"<?php\n/* Plugin Name: Shop\nVersion: 2.0 */");
        r.w(&site("themes/twenty/style.css"), THEME.as_bytes());
    };
    install();
    r.w("store/plugins/akismet/5.3.json", published("akismet", "5.3", &akismet()).as_bytes());
    let hello = [("hello.php", "<?php\n/* Plugin Name: Hello\nVersion: 1.7.2 */".to_string()), ("readme.txt", "x".to_string())];
    r.w("store/plugins/hello-dolly/1.7.2.json", published("hello-dolly", "1.7.2", &hello).as_bytes());
    // An archive has the directory of the package in it; without it is good too.
    r.w("store/plugins/shop/2.0/shop/shop.php", b"<?php\n/* Plugin Name: Shop\nVersion: 2.0 */");
    r.w("store/themes/twenty/1.9/style.css", THEME.as_bytes());
    protect(&r.0.join("store"));

    // The theme "t" of the invented release and its hello.php have no reference here.
    let (v, text) = r.with_store(&[], true);
    let a = &v["applications"][0];
    assert_eq!(packages(a), [6, 4, 0, 2], "{a:#}");
    let of = |n: &str| {
        let p = package(a, n);
        (state(p).unwrap(), p["reference"]["source"].as_str().unwrap(), p["hash"].as_str().unwrap(), numbers(p)[0])
    };
    assert_eq!(of("akismet"), ("VERIFIED", "publisher_list", "sha256", 4));
    assert_eq!(of("hello-dolly"), ("VERIFIED", "publisher_list", "sha256", 2));
    assert_eq!((of("shop"), of("twenty")), (("VERIFIED", "own_copy", "sha256", 1), ("VERIFIED", "own_copy", "sha256", 1)));
    let store = r.p("store");
    for part in [
        format!(
            "VERIFIED: 2 packages, every file equal to the list of WordPress.org ({store}, SHA-256): plugin akismet 5.3, plugin hello-dolly 1.7.2"
        ),
        format!(
            "VERIFIED: 2 packages, every file equal to the copy given by the administrator, whose origin was not checked ({store}, SHA-256): "
        ),
        "UNVERIFIABLE: 2 packages without a reference".into(),
    ] {
        assert!(text.contains(&part), "{part}: {text}");
    }
    // Every permitted readme.txt is equal, any other is not.
    for (content, want) in [("old", "VERIFIED"), ("older", "VERIFIED"), ("mine", "MODIFIED")] {
        r.w(&site("plugins/akismet/readme.txt"), content.as_bytes());
        assert_eq!(state(package(&r.stored(), "akismet")), Some(want), "{content}");
    }
    // One changed byte, one new PHP file, one missing file.
    install();
    r.w(&site("plugins/akismet/inc/a.php"), b"<?php echo 3;");
    r.w(&site("plugins/akismet/inc/new.php"), CODE);
    fs::remove_file(r.0.join(site("plugins/akismet/inc/a.js"))).unwrap();
    let a = r.stored();
    let p = package(&a, "akismet");
    let lists = ["modified", "unexpected", "missing"].map(|k| paths(p, k));
    assert_eq!((state(p), lists), (Some("MODIFIED"), [["inc/a.php"], ["inc/new.php"], ["inc/a.js"]].map(|l| l.map(String::from).to_vec())));
    let text = r.with_store(&[], true).1;
    assert!(text.contains("PACKAGE      MODIFIED: plugin akismet 5.3, compared with the list of WordPress.org ("), "{text}");
    assert!(text.contains("plugins/akismet/5.3.json, SHA-256): 2 VERIFIED, 1 MODIFIED, 1 MISSING, 1 UNEXPECTED, 0 UNVERIFIABLE"), "{text}");
}

#[test]
fn a_version_that_the_site_invents_is_never_verified() {
    let r = Root::new("store-version");
    r.unpack("tree/site", &wordpress("6.5.2"));
    r.w("store/plugins/akismet/5.3.json", published("akismet", "5.3", &akismet()).as_bytes());
    r.w("store/plugins/akismet/5.5.none", b"2026-12-01\n");
    r.w("store/plugins/akismet/5.6.none", b"never\n");
    r.w("store/secret.json", b"x");
    protect(&r.0.join("store"));
    let main = "tree/site/wp-content/plugins/akismet/akismet.php";
    r.unpack("tree/site/wp-content/plugins/akismet", &akismet());
    for (version, gap, why) in [
        ("5.4", "no_reference", "no reference for version 5.4"),
        ("5.5", "no_reference", "the publisher had no reference for version 5.5 of it on 2026-12-01"),
        ("5.6", "not_compared", "has no date"),
        ("../../secret", "not_compared", "characters that no version has"),
        ("..", "not_compared", "characters that no version has"),
        ("5.3\nVersion: 5.4", "not_compared", "one and the same version"),
    ] {
        r.w(main, AKISMET.replace("5.3", version).as_bytes());
        let a = r.stored();
        let p = package(&a, "akismet");
        assert_eq!((state(p), numbers(p)), (Some(gap), [0; 5]), "{version}: {p:#}");
        assert!(p["reason"].as_str().unwrap().contains(why), "{version}: {p:#}");
    }
    // Another plugin that calls itself 5.3 has no reference; its directory is its name, not its title.
    r.w("tree/site/wp-content/plugins/other/akismet.php", AKISMET.as_bytes());
    assert_eq!(state(package(&r.stored(), "other")), Some("no_reference"));
}

#[test]
fn a_reference_in_the_store_that_cannot_be_used_makes_no_statement() {
    let r = Root::new("store-damaged");
    r.unpack("tree/site", &wordpress("6.5.2"));
    r.unpack("tree/site/wp-content/plugins/akismet", &akismet());
    let good = published("akismet", "5.3", &akismet());
    let list = "store/plugins/akismet/5.3.json";
    let large = format!("{good}{}", " ".repeat(cms::store::PACKAGE_LIST_MAX));
    for (content, why) in [
        (published("other", "5.3", &akismet()), "another plugin or version"),
        (published("akismet", "5.4", &akismet()), "another plugin or version"),
        (good[..good.len() - 1].to_string(), "it is cut off"),
        (good.replace("inc/a.js", "../a.js"), "a path that is not allowed"),
        (good.replace("inc/a.js", "inc/a.php"), "a path twice"),
        (String::new(), "it is cut off"),
        (large, "larger than"),
    ] {
        r.w(list, content.as_bytes());
        protect(&r.0.join("store"));
        let a = r.stored();
        let p = package(&a, "akismet");
        assert_eq!((state(p), numbers(p)), (Some("not_compared"), [0; 5]), "{why}: {p:#}");
        assert!(p["reason"].as_str().unwrap().contains(why), "{why}: {p:#}");
    }
    // A list that others can write since the check before the scan, and one behind a link.
    r.w(list, good.as_bytes());
    fs::set_permissions(r.0.join(list), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(package(&r.stored(), "akismet")["reason"].as_str().unwrap().contains("group or others can write it"));
    fs::rename(r.0.join(list), r.0.join("elsewhere.json")).unwrap();
    symlink(r.p("elsewhere.json"), r.0.join(list)).unwrap();
    assert!(package(&r.stored(), "akismet")["reason"].as_str().unwrap().contains("links are not followed"));
    // An unpacked package that states another version.
    fs::remove_file(r.0.join(list)).unwrap();
    r.w("store/plugins/akismet/5.3/akismet.php", AKISMET.replace("5.3", "5.2").as_bytes());
    protect(&r.0.join("store"));
    assert!(package(&r.stored(), "akismet")["reason"].as_str().unwrap().contains("states another version"));
}

#[test]
fn a_store_that_the_site_could_change_is_refused_before_the_scan() {
    let r = Root::new("store-trust");
    r.unpack("tree/site", &wordpress("6.5.2"));
    let root = rustix::process::geteuid().as_raw() == 0;
    assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    let run = |store: &str| r.cmd(&["scan", "--format", "json", "--cms-store", store, &r.p("tree")]).output().unwrap();
    let make = |name: &str| {
        r.w(&format!("{name}/s/plugins/a/1.json"), b"{}");
        protect(&r.0.join(name));
        r.p(&format!("{name}/s"))
    };
    let mode = |p: &str, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let mut cases = vec![(r.p("nowhere"), "No such file"), (r.w("file", b"x").to_str().unwrap().to_string(), "not a directory")];
    let s = make("group");
    mode(&s, 0o775);
    cases.push((s, "group or others can write it (mode 0775)"));
    let s = make("others");
    mode(&format!("{s}/plugins/a/1.json"), 0o646);
    cases.push((s, "group or others can write it (mode 0646)"));
    let s = make("above");
    mode(&r.p("above"), 0o777);
    cases.push((s, "group or others can write it (mode 0777)"));
    let s = make("link");
    symlink("1.json", format!("{s}/plugins/a/2.json")).unwrap();
    cases.push((s, "links are not followed"));
    let good = make("good");
    if !root {
        cases.push((good.clone(), "the store belongs to uid"));
    }
    for (store, why) in &cases {
        let o = run(store);
        let e = String::from_utf8(o.stderr).unwrap();
        assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0), "{why}: {e}");
        assert!(e.contains("--cms-store ") && e.contains(why), "{why}: {e}");
    }
    if root {
        assert_eq!(run(&good).status.code(), Some(0));
    }
    // A site of the same owner below a path of another one is found only after the scan.
    r.unpack("tree/site/wp-content/plugins/akismet", &akismet());
    r.w("store/plugins/akismet/5.3.json", published("akismet", "5.3", &akismet()).as_bytes());
    protect(&r.0.join("store"));
    let (v, _) = r.with_store(&[], false);
    let p = package(&v["applications"][0], "akismet");
    if root {
        assert_eq!(state(p), Some("VERIFIED"));
    } else {
        assert!(state(p) == Some("not_compared") && p["reason"].as_str().unwrap().contains("as the scanned site does"), "{p:#}");
    }
}

#[test]
fn a_reference_that_the_site_could_change_is_refused_before_the_scan() {
    let r = Root::new("reference-trust");
    let files = wordpress("6.5.2");
    r.unpack("tree/site", &files);
    let root = rustix::process::geteuid().as_raw() == 0;
    let run = |reference: &str| {
        let args = ["scan", "--format", "json", "--rules", &r.p("rules"), "--cms-reference", reference, &r.p("tree")];
        r.cmd(&args).output().unwrap()
    };
    let mode = |p: &str, m| fs::set_permissions(r.0.join(p), fs::Permissions::from_mode(m)).unwrap();
    let mut cases = Vec::new();
    for (name, below, m) in [("group", "", 0o775), ("others", "/wp-admin", 0o757), ("file", "/wp-admin/about.php", 0o646)] {
        let reference = r.unpack(name, &files);
        mode(&format!("{name}{below}"), m);
        cases.push((reference, format!("group or others can write it (mode {m:04o})")));
    }
    let above = r.unpack("above/ref", &files);
    mode("above", 0o777);
    cases.push((above, "group or others can write it (mode 0777)".into()));
    let list = r.list("open.md5", "wordpress", "6.5.2", &files, true);
    mode("open.md5", 0o664);
    cases.push((list, "group or others can write it (mode 0664)".into()));
    let inside = r.unpack("inside", &files);
    symlink("index.php", r.0.join("inside/link.php")).unwrap();
    cases.push((inside, "links are not followed".into()));
    let good = [r.unpack("good", &files), r.list("good.md5", "wordpress", "6.5.2", &files, true)];
    // The link could lead somewhere else after the check. The message names the path without it.
    symlink("good", r.0.join("link")).unwrap();
    cases.push((r.p("link"), format!("this is a link; give the path without links: {}", good[0])));
    symlink(".", r.0.join("up")).unwrap();
    cases.push((r.p("up/good"), format!("this is a link; give the path without links: {}", good[0])));
    if !root {
        cases.extend(good.iter().map(|g| (g.clone(), "the reference belongs to uid".into())));
    }
    for (reference, why) in &cases {
        let o = run(reference);
        let e = String::from_utf8(o.stderr).unwrap();
        assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0), "{why}: {e}");
        assert!(e.contains(&format!("--cms-reference {reference}: ")) && e.contains(why), "{why}: {e}");
    }
    if root {
        assert!(good.iter().all(|g| run(g).status.code() == Some(0)));
    }
    // A site of the same owner below a path of another one is found only after the scan.
    let tree = [r.0.join("tree")];
    let results = scan(&tree, &imvscan::signatures::load_dir(&r.0.join("rules")).unwrap(), &ScanOptions::default());
    let job = JobBudget::manual(&Config::default(), CancelToken::new());
    for g in &good {
        let v = serde_json::to_value(cms::check(&entries(&results), &tree, &given(vec![g.into()]), now(), &job, false)).unwrap();
        let a = &v["applications"][0];
        if root {
            assert_eq!(state(a), Some("VERIFIED"), "{a:#}");
        } else {
            assert!(state(a) == Some("not_compared") && a["reason"].as_str().unwrap().contains("as the scanned site does"), "{a:#}");
            assert_eq!((v["complete"].as_bool(), v["references"][0]["status"].as_str()), (Some(false), Some("not_needed")));
        }
    }
}

#[test]
fn the_store_is_used_before_the_release_of_the_application() {
    let r = Root::new("store-order");
    let files = with_packages();
    r.unpack("tree/site", &files);
    let reference = r.unpack("ref", &files);
    let own: Vec<_> = akismet().into_iter().filter(|f| f.0 != "readme.txt").collect();
    r.w("store/plugins/akismet/5.3.json", published("akismet", "5.3", &own).as_bytes());
    protect(&r.0.join("store"));
    let a = r.with_store(&[&reference], true).0["applications"][0].clone();
    let source = |n: &str| package(&a, n)["reference"]["source"].as_str().unwrap().to_string();
    assert_eq!((packages(&a), source("akismet"), source("twenty")), ([3, 3, 0, 0], "publisher_list".into(), "application_release".into()));
    // A damaged list does not take the other reference away.
    r.w("store/plugins/akismet/5.3.json", b"{");
    let a = r.with_store(&[&reference], true).0["applications"][0].clone();
    assert_eq!(packages(&a), [3, 3, 0, 0]);
}

fn names(kind: &str, date: &str, names: &[&str]) -> String {
    let lines: String = names.iter().map(|n| format!("{n}\n")).collect();
    format!("# publisher: wordpress.org\n# kind: {kind}\n# date: {date}\n# names: {}\n{lines}", names.len())
}

#[test]
fn a_name_that_the_publisher_does_not_have_gets_a_neutral_text() {
    let r = Root::new("names-list");
    r.unpack("tree/site", &wordpress("6.5.2"));
    for (dir, header) in [
        ("plugins/akismet/a.php", "<?php /*\nPlugin Name: A\nVersion: 1\n*/"),
        ("plugins/elementor-pro/a.php", "<?php /*\nPlugin Name: E\nVersion: 1\n*/"),
        ("plugins/site-toolkit/a.php", "<?php /*\nPlugin Name: S\nVersion: 1\n*/"),
        ("plugins/none/a.php", "<?php echo 1;"),
        ("plugins/one.php", "<?php /*\nPlugin Name: O\nVersion: 1\n*/"),
        ("themes/shop-pro/style.css", "/*\nTheme Name: S\nVersion: 1\n*/"),
    ] {
        r.w(&format!("tree/site/wp-content/{dir}"), header.as_bytes());
    }
    r.w("store/names/plugins.txt", names("plugins", "2020-01-31", &["a", "akismet", "woocommerce"]).as_bytes());
    protect(&r.0.join("store"));
    let (v, text) = r.with_store(&[], true);
    let a = &v["applications"][0];
    let listed = |n: &str| package(a, n)["name_in_publisher_list"].as_bool();
    assert_eq!(
        ["akismet", "elementor-pro", "site-toolkit", "none", "one.php", "shop-pro"].map(listed),
        [Some(true), Some(false), Some(false), Some(false), None, None]
    );
    // It changes no status: all of them have none for the same reason.
    assert_eq!((state(package(a, "elementor-pro")), state(package(a, "akismet"))), (Some("no_reference"), Some("no_reference")));
    assert!(text.contains(
        "NAMES        The name is not in the list of WordPress.org of 2020-01-31. Commercial, own and renamed packages are not in it either. \
         This is no sign of malware and no proof of origin: plugin elementor-pro 1, plugin none, plugin site-toolkit 1\n"
    ), "{text}");
    assert!(text.contains("Name list  WordPress.org, 3 plugins of 2020-01-31; the list is 2518 days old"), "{text}");
    assert_eq!((v["publisher_names"][0]["old"].as_bool(), v["publisher_names"].as_array().unwrap().len()), (Some(true), 1));
    for word in ["fake", "suspicious", "original", "clean", "safe"] {
        assert!(!text.to_lowercase().replace(&r.p("").to_lowercase(), "").contains(word), "{word}: {text}");
    }
    // The list for themes too.
    r.w("store/names/themes.txt", names("themes", "2026-01-31", &["shop-pro"]).as_bytes());
    protect(&r.0.join("store"));
    assert_eq!(package(&r.stored(), "shop-pro")["name_in_publisher_list"], true);
    // A damaged list stops the command before the scan.
    for (content, why) in [
        (String::new(), "cut off"),
        (names("plugins", "2020-01-31", &[]), "cut off"),
        (names("plugins", "2020-01-31", &["a", "b"]).replace("b\n", ""), "cut off"),
        (names("plugins", "9999-01-01", &["a"]), "future"),
    ] {
        r.w("store/names/plugins.txt", content.as_bytes());
        protect(&r.0.join("store"));
        let options = cms::Options { store: Some(r.0.join("store")), ..cms::Options::default() };
        let job = JobBudget::manual(&Config::default(), CancelToken::new());
        // Nothing is scanned here, so the rule about the owner does not apply.
        let e = cms::verify(&options, &[], now(), &job).unwrap_err();
        assert!(e.contains("names/plugins.txt: ") && e.contains(why), "{why}: {e}");
        if rustix::process::geteuid().as_raw() == 0 {
            assert_eq!(
                r.cmd(&["scan", "--rules", &r.p("rules"), "--cms-store", &r.p("store"), &r.p("tree")]).output().unwrap().status.code(),
                Some(3)
            );
        }
    }
}

/// The checksum list as PrestaShop publishes it.
fn published_xml(version: &str, release: &Release) -> String {
    let mut s = format!("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<checksum_list>\n\t<ps_root_dir version=\"{version}\">\n");
    for (path, content) in release {
        let mut parts: Vec<&str> = path.split('/').collect();
        let name = parts.pop().unwrap();
        let open: String = parts.iter().map(|p| format!("<dir name=\"{p}\">\n")).collect();
        let hex: String = Md5::digest(content).iter().map(|b| format!("{b:02x}")).collect();
        s += &format!("{open}<md5file name=\"{name}\">{hex}</md5file>\n{}", "</dir>\n".repeat(parts.len()));
    }
    s + "\t</ps_root_dir>\n</checksum_list>\n\n"
}

impl Root {
    /// A shop after its installation: "admin" has another name and "install" is gone.
    fn shop(&self, dir: &str, admin: &str, release: &Release) {
        for (path, content) in release.iter().filter(|(p, _)| !p.starts_with("install/")) {
            let path = path.strip_prefix("admin/").map_or(path.to_string(), |rest| format!("{admin}/{rest}"));
            self.w(&format!("{dir}/{path}"), content.as_bytes());
        }
        self.w(&format!("{dir}/app/config/parameters.php"), CODE);
    }
}

#[test]
fn an_installed_prestashop_is_equal_to_the_published_list() {
    let r = Root::new("shop");
    let files = prestashop("9.2.2");
    let list = r.p("9.2.2.xml");
    r.w("9.2.2.xml", published_xml("9.2.2", &files).as_bytes());
    let dir = r.unpack("ref", &files);
    r.shop("tree/one", "admin123abc", &files);
    r.shop("tree/two", "backoffice", &files);
    for (reference, hash) in [(&list, "md5"), (&dir, "sha256")] {
        let (code, v) = r.scan(&[reference]);
        let i = &v["cms_integrity"];
        assert_eq!((code, i["applications_verified"].as_u64()), (0, Some(2)), "{i:#}");
        for a in i["applications"].as_array().unwrap() {
            assert_eq!((a["application"].as_str(), a["hash"].as_str(), numbers(a)), (Some("prestashop"), Some(hash), [8, 0, 0, 0, 0]));
            let settings = &a["unassigned_php"]["directories"][0]["examples"][0];
            assert_eq!((both(settings).0, settings["remark"].as_str()), ("UNVERIFIABLE", Some("settings_file")));
            assert_eq!(a["unassigned_php"]["php_files"], 1);
        }
    }

    // Every kind of difference, with the name that the directory has in this shop.
    let s = |rel: &str, d: &[u8]| r.w(&format!("tree/one/{rel}"), d);
    s("admin123abc/init.php", b"<?php // other");
    s("admin123abc/x.php", CODE);
    s("admin123abc/themes/x.css", b"x");
    s("admin123abc/autoupgrade/latest/x.php", CODE);
    fs::remove_file(r.0.join("tree/one/admin123abc/themes/a.css")).unwrap();
    s("admin/x.php", CODE);
    s("themes/classic/x.php", CODE);
    s("themes/classic/x.css", b"x");
    s("themes/mine/x.php", CODE);
    s("modules/m/m.php", CODE);
    s("modules/m/m.js", b"other");
    s("modules/mine/x.php", CODE);
    s("override/classes/x.php", CODE);
    let (code, v) = r.scan(&[&list]);
    assert_eq!((code, v["counts"]["findings"].as_u64()), (0, Some(0)), "a difference is not a detection");
    let get = |p: &str| v["cms_integrity"]["applications"].as_array().unwrap().iter().find(|a| a["path"] == json!(r.p(p))).unwrap();
    let a = get("tree/one");
    let lists = ["modified", "missing", "unexpected", "unverifiable"].map(|k| paths(a, k).join(" "));
    assert_eq!(
        lists,
        ["admin123abc/init.php", "admin123abc/themes/a.css", "admin123abc/themes/x.css admin123abc/x.php themes/classic/x.php", ""]
    );
    let groups: Vec<String> = directories(a).into_iter().map(|(d, _, php, _)| format!("{d}:{php}")).collect();
    assert_eq!(groups, ["admin:1", "admin123abc/autoupgrade/latest:1", "app/config:1", "modules:2", "override:1", "themes:1"], "{a:#}");
    // The list has the name of the release again for the next shop.
    assert_eq!((state(get("tree/two")), numbers(get("tree/two"))), (Some("VERIFIED"), [8, 0, 0, 0, 0]));
}

#[test]
fn a_shop_with_two_possible_admin_directories_is_not_compared() {
    let r = Root::new("two-admins");
    let files = prestashop("9.2.2");
    let reference = r.p("9.2.2.xml");
    r.w("9.2.2.xml", published_xml("9.2.2", &files).as_bytes());
    r.shop("tree/shop", "admin1", &files);
    r.w("tree/shop/other/index.php", b"<?php // admin");
    // One of three files of the release: this is no such directory.
    let a = r.one(&[&reference]);
    assert_eq!((state(&a), numbers(&a)), (Some("VERIFIED"), [8, 0, 0, 0, 0]));
    r.w("tree/shop/other/init.php", CODE);
    let a = r.one(&[&reference]);
    let why = a["reason"].as_str().unwrap();
    assert_eq!((state(&a), numbers(&a)), (Some("not_compared"), [0; 5]), "{a:#}");
    assert!(why.starts_with("it has 2 directories") && why.contains("admin1 and other,"), "{why}");
    assert!(a["php_not_compared"]["php_files"].as_u64() > Some(5), "{a:#}");
    // The name in the release is one of two like any other.
    fs::rename(r.0.join("tree/shop/other"), r.0.join("tree/shop/admin")).unwrap();
    assert_eq!(state(&r.one(&[&reference])), Some("not_compared"));
    // A name can have any character, and the text stays on its line.
    fs::rename(r.0.join("tree/shop/admin"), r.0.join("tree/shop/a\nVERIFIED\x1b[2J")).unwrap();
    let text = r.text(&[&reference]);
    assert!(!text.contains('\x1b') && !text.lines().any(|l| l.starts_with("VERIFIED")), "{text}");
}

#[test]
fn a_shop_older_than_the_lowest_version_is_named_and_never_verified() {
    let r = Root::new("old-shop");
    let mut files = prestashop("8.0.5");
    files.push(("config/defines.inc.php", "<?php // defines".into()));
    let new = r.p("new.xml");
    r.w("new.xml", published_xml("8.0.5", &files).as_bytes());
    // The same shop with the version file: the one that is compared, and only once.
    r.shop("tree/shop", "admin1", &files);
    assert_eq!(state(&r.one(&[&new])), Some("VERIFIED"));
    fs::remove_file(r.0.join("tree/shop/src/Core/Version.php")).unwrap();
    for extra in [&["--cms-reference", new.as_str()][..], &["--cms-integrity"]] {
        let (code, v) = r.scan_path(&r.p("tree"), extra);
        let i = &v["cms_integrity"];
        assert_eq!((code, i["applications_found"].as_u64(), i["applications_verified"].as_u64()), (0, Some(1), Some(0)), "{i:#}");
        assert_eq!(i["complete"], false, "{i:#}");
        let a = &i["applications"][0];
        assert_eq!((a["application"].as_str(), state(a), numbers(a)), (Some("prestashop"), Some("not_compared"), [0; 5]), "{a:#}");
        let why = a["reason"].as_str().unwrap();
        assert!(why.starts_with("its version is not recognised") && why.contains("Only 8.1 and later"), "{why}");
    }
    let text = r.text(&[&new]);
    assert!(text.contains("its version is not recognised"), "{text}");
    // The list of such a version is refused before the scan.
    files.retain(|(p, _)| *p != "src/Core/Version.php");
    r.w("old.xml", published_xml("8.0.5", &files).as_bytes());
    let out = r.cmd(&["scan", "--format", "json", "--cms-reference", &r.p("old.xml"), &r.p("tree")]).output().unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    // One of the two files alone is no shop.
    fs::remove_file(r.0.join("tree/shop/config/defines.inc.php")).unwrap();
    assert_eq!(r.scan(&[&new]).1["cms_integrity"]["applications_found"], 0);
}

#[test]
fn a_shop_without_a_known_admin_directory_says_what_is_missing() {
    let r = Root::new("no-admin");
    let files = prestashop("9.2.2");
    let reference = r.p("9.2.2.xml");
    r.w("9.2.2.xml", published_xml("9.2.2", &files).as_bytes());
    r.shop("tree/shop", "admin1", &files);
    fs::rename(r.0.join("tree/shop/admin1"), r.0.join("elsewhere")).unwrap();
    let a = r.one(&[&reference]);
    assert_eq!((state(&a), paths(&a, "missing").join(" ")), (Some("MODIFIED"), "admin/index.php admin/init.php admin/themes/a.css".into()));
    // Behind a link: nothing is known about its files, so none is called missing.
    symlink(r.0.join("elsewhere"), r.0.join("tree/shop/admin1")).unwrap();
    let (_, v) = r.scan(&[&reference]);
    let a = &v["cms_integrity"]["applications"][0];
    assert_eq!((state(a), numbers(a)), (Some("not_compared"), [0; 5]), "{a:#}");
    assert!(a["reason"].as_str().unwrap().contains("admin1 in the web root was not entered"));
}

#[test]
fn a_list_for_another_edition_is_named_as_the_cause() {
    let r = Root::new("edition");
    let mut files = prestashop("9.2.2");
    r.shop("tree/shop", "admin1", &files);
    for f in files.iter_mut().filter(|f| f.0 == "app/metadata.json" || f.0 == "index.php") {
        f.1 = f.1.replace("classic", "open_source") + "\n";
    }
    r.w("9.2.2.xml", published_xml("9.2.2", &files).as_bytes());
    let a = r.one(&[&r.p("9.2.2.xml")]);
    assert_eq!((state(&a), paths(&a, "modified").join(" ")), (Some("MODIFIED"), "app/metadata.json index.php".into()));
    let cause = a["probable_cause"].as_str().unwrap();
    assert!(cause.contains("named by the site: classic 7.0. "), "{cause}");
    r.w("tree/shop/app/metadata.json", b"{\"distribution\":\"<b>x</b>\"}");
    assert!(r.one(&[&r.p("9.2.2.xml")])["probable_cause"].as_str().unwrap().contains("named by the site: none. "));
}

#[test]
fn a_damaged_or_hostile_list_of_prestashop_is_refused_before_the_scan() {
    let r = Root::new("xml");
    let files = prestashop("9.2.2");
    r.shop("tree/shop", "admin1", &files);
    let good = published_xml("9.2.2", &files);
    r.w("valid", good.as_bytes());
    let change = |name: &str, from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        r.w(name, good.replacen(from, to, 1).as_bytes());
    };
    change("dtd", "<checksum_list>", "<!DOCTYPE checksum_list [<!ENTITY a SYSTEM \"file:///etc/passwd\">]>\n<checksum_list>");
    change("up", "name=\"m\"", "name=\"../../etc\"");
    change("deep", "<dir name=\"mails\">", &"<dir name=\"d\">".repeat(65));
    change("noversion", "name=\"Version.php\"", "name=\"Versions.php\"");
    r.w("cut", good.split_at(good.len() / 2).0.as_bytes());
    let cases = [
        ("dtd", "not an element of a checksum list"),
        ("up", "this name is not allowed"),
        ("deep", "more than 64 directories"),
        ("noversion", "not complete"),
        ("cut", "line "),
    ];
    let cases = cases.map(|(name, why)| (r.p(name), why));
    refused(&r, &cases.each_ref().map(|(p, why)| (p.as_str(), *why)));
}
