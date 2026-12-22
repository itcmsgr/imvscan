// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fault-injection tests: a damaged, empty or absent state database never prevents detection and is never silently re-initialised
// Implements: ADR-044, ADR-046
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fault-injection test design and implementation
// =============================================================================
//! State database resilience (fault injection, portable mode): a damaged state database
//! never prevents detection, and an empty or non-SQLite file at the database path is never
//! silently treated as a new database. The EICAR test string is assembled at runtime and
//! written only into each test's temporary root.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

static N: AtomicU32 = AtomicU32::new(0);

struct Root(PathBuf);
impl Root {
    fn new(tag: &str) -> Self {
        let r = std::env::temp_dir().join(format!("imvscan-res-{}-{}-{}", std::process::id(), tag, N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(&r).unwrap();
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").arg("--root").arg(&self.0).args(args);
        c
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let o = self.cmd(args).output().unwrap();
        let v = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        (o.status.code().unwrap_or(-1), v, String::from_utf8_lossy(&o.stderr).into())
    }
    fn scan(&self) -> (i32, Value, String) {
        let tree = self.p("tree");
        self.run(&["scan", "--all", tree.to_str().unwrap()])
    }
    fn compile(&self) {
        let (c, v, e) = self.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {e} {v}");
    }
    fn db_path(&self) -> PathBuf {
        self.p("var/lib/imvscan/db/state.sqlite")
    }
    /// Replace the database with `bytes` (its WAL and shared-memory files are removed first).
    fn damage(&self, bytes: &[u8]) {
        let f = self.db_path();
        for ext in ["sqlite-wal", "sqlite-shm"] {
            let _ = fs::remove_file(f.with_extension(ext));
        }
        fs::write(&f, bytes).unwrap();
    }
    fn reports(&self) -> usize {
        fs::read_dir(self.p("var/lib/imvscan/reports")).map(|d| d.count()).unwrap_or(0)
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.0).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The EICAR anti-virus test string, assembled at runtime (never stored contiguously here).
fn eicar() -> Vec<u8> {
    [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One local body rule for EICAR; the tree holds the EICAR file and a clean file.
fn setup(r: &Root) {
    let e = eicar();
    assert_eq!(e.len(), 68);
    r.w("etc/imvscan/rules.d/local.ndb", format!("Test.EICAR:0:*:{}\n", hex(&e)).as_bytes());
    r.w("tree/eicar.com", &e);
    r.w("tree/clean.txt", b"nothing to see here");
}

fn detects_eicar(v: &Value) -> bool {
    v["files"].as_array().into_iter().flatten().any(|f| {
        f["path"].as_str().is_some_and(|p| p.ends_with("eicar.com"))
            && f["findings"].as_array().into_iter().flatten().any(|x| x["rule_name"] == "Test.EICAR")
    })
}

/// Deterministic pseudo-random bytes (xorshift64*), never an SQLite header.
fn random_bytes(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    out.truncate(n);
    assert!(!out.starts_with(b"SQLite format 3"));
    out
}

fn assert_state_unavailable(v: &Value, e: &str, reason: &str) {
    let su = v["state_unavailable"].as_object().unwrap_or_else(|| panic!("state_unavailable missing: {v}"));
    assert_eq!(su.keys().collect::<Vec<_>>(), ["reason"], "{v}");
    assert!(su["reason"].as_str().unwrap().contains(reason), "{v}");
    assert_eq!(v["options"]["incremental"], false, "no cache without state");
    assert!(e.contains("OPERATIONAL FAILURE: state database unavailable"), "{e}");
    assert!(e.contains(reason), "{e}");
}

#[test]
fn random_bytes_database_never_prevents_detection() {
    let r = Root::new("random");
    setup(&r);
    r.compile();
    let (c, _, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert_eq!(r.reports(), 1);
    let junk = random_bytes(64 * 1024);
    r.damage(&junk);

    // Detection keeps precedence: exit 1, the result is delivered, the state failure is stated.
    let (c, v, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert_eq!(v["result"], "DETECTED", "{v}");
    assert!(detects_eicar(&v), "{v}");
    assert_state_unavailable(&v, &e, "not a database");
    assert_eq!(fs::read(r.db_path()).unwrap(), junk, "the damaged file is never modified");
    assert_eq!(r.reports(), 1, "no report is persisted without a state record");

    // Without a detection the state failure is an operational failure (exit 4); the report is
    // still delivered so coverage stays visible, and it says why state was unavailable.
    fs::remove_file(r.p("tree/eicar.com")).unwrap();
    let (c, v, e) = r.scan();
    assert_eq!(c, 4, "{e}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH", "{v}");
    assert_eq!(v["exit_code"], 0, "the report's own result is unchanged");
    assert_state_unavailable(&v, &e, "not a database");
    assert_eq!(fs::read(r.db_path()).unwrap(), junk);

    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!(c, 3, "{v}");
    assert_eq!((v["ok"].clone(), v["damaged"].clone()), (Value::Bool(false), Value::Bool(true)), "{v}");
}

#[test]
fn zero_byte_database_is_damaged_and_never_silently_reinitialised() {
    let r = Root::new("zero");
    setup(&r);
    r.compile();
    let (c, _, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    r.damage(b"");
    let f = r.db_path();
    let len = || fs::metadata(&f).unwrap().len();

    // `db check` reports damage, exit 3, and names the manual step (keep the file, renamed).
    let (c, v, e) = r.run(&["db", "check"]);
    assert_eq!(c, 3, "{v} {e}");
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["damaged"], true, "{v}");
    assert!(v["integrity_check"][0].as_str().unwrap().contains("empty file"), "{v}");
    assert!(e.contains("damaged") && e.contains(".damaged-") && e.contains("mv '"), "{e}");
    assert_eq!(len(), 0, "db check must not initialise the file");

    // The scan still detects, and leaves the empty file as it is (no new, empty history).
    let (c, v, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert!(detects_eicar(&v), "{v}");
    assert_state_unavailable(&v, &e, "empty file (0 bytes)");
    assert_eq!(len(), 0, "the scan must not re-initialise the damaged file");

    // No other command re-initialises it either.
    for args in [&["db", "migrate"][..], &["db", "info"], &["signatures", "compile"]] {
        let _ = r.run(args);
        assert_eq!(len(), 0, "{args:?} re-initialised the damaged file");
    }
    let (c, _, e) = r.run(&["db", "migrate"]);
    assert_eq!(c, 3, "{e}");
    assert!(e.contains("damaged"), "{e}");

    // The documented operator step: keep the damaged file under a new name; the next
    // stateful command creates a new database at the (now absent) path.
    let kept = f.with_extension("sqlite.damaged-test");
    fs::rename(&f, &kept).unwrap();
    let (c, v, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert!(v.get("state_unavailable").is_none(), "{v}");
    assert_eq!(fs::metadata(&kept).unwrap().len(), 0, "the damaged file is kept");
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!((c, v["ok"].clone(), v["damaged"].clone()), (0, Value::Bool(true), Value::Bool(false)), "{v}");
}

#[test]
fn foreign_sqlite_file_is_damaged_not_converted() {
    let r = Root::new("foreign");
    setup(&r);
    r.compile();
    let f = r.db_path();
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    {
        let c = rusqlite::Connection::open(&f).unwrap();
        c.execute_batch("CREATE TABLE unrelated (x INTEGER); INSERT INTO unrelated VALUES (42);").unwrap();
    }
    let before = fs::read(&f).unwrap();
    let (c, v, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert!(detects_eicar(&v), "{v}");
    assert_state_unavailable(&v, &e, "no iMVScan schema version");
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!((c, v["damaged"].clone()), (3, Value::Bool(true)), "{v}");
    assert_eq!(fs::read(&f).unwrap(), before, "a foreign database is never converted");
}

#[test]
fn absent_database_is_created_normally_and_atomically() {
    let r = Root::new("absent");
    setup(&r);
    r.compile();
    let f = r.db_path();
    assert!(!f.exists());
    // Concurrent first scans race to create the database: exactly one creation wins, every
    // scan completes with state and none sees a partially initialised file.
    let kids: Vec<_> = (0..4)
        .map(|_| {
            r.cmd(&["scan", "--all", r.p("tree").to_str().unwrap()])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for k in kids {
        let o = k.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        assert_eq!(o.status.code(), Some(1), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(detects_eicar(&v), "{v}");
        assert!(v.get("state_unavailable").is_none(), "{v}");
    }
    assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!((c, v["ok"].clone(), v["damaged"].clone()), (0, Value::Bool(true), Value::Bool(false)), "{v}");
    let (c, v, _) = r.run(&["db", "info"]);
    assert_eq!((c, v["scans"].clone()), (0, Value::from(4)), "{v}");
    let migrations: i64 = rusqlite::Connection::open(&f)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM audit WHERE action = 'db_migrate'", [], |x| x.get(0))
        .unwrap();
    assert_eq!(migrations, 1, "the database was created exactly once");
    let leftovers: Vec<_> = fs::read_dir(f.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".new-"))
        .collect();
    assert!(leftovers.is_empty(), "creation leftovers: {leftovers:?}");
}
