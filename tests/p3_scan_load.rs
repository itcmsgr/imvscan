// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan-time generation loading tests: executable-only reads, verification before use, full-load fallback, bounded memory
// Implements: ADR-042, SEC-004, SEC-012
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — scan-time loading and integrity test implementation
// Assisted-by: Claude Code (Anthropic) — bounded health and same-size corruption tests
// =============================================================================
//! Scan-time generation loading (portable mode, synthetic local rules):
//! a scan reads and verifies only the sources it can execute; full verification
//! (`signatures verify`, `report health --full-verify`) still covers every source, and
//! default `report health` checks every source's metadata without reading it; a tampered
//! executable source is refused; generations without the classification load in full;
//! memory does not grow with the size of the largest source.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const GEN: &str = "var/lib/imvscan/signatures/generations/000001";

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let o =
            Command::new(env!("CARGO_BIN_EXE_imvscan")).env("IMVSCAN_TEST", "1").arg("--root").arg(&self.0).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into())
    }
    fn scan(&self) -> (i32, Value, String) {
        let tree = self.p("tree");
        self.run(&["scan", "--all", tree.to_str().unwrap()])
    }
    fn compile(&self) -> Value {
        let (code, v, err) = self.run(&["signatures", "compile"]);
        assert_eq!(code, 0, "{err}");
        v
    }
    /// Make a file of the (read-only) generation writable, as an attacker with owner rights could.
    fn unlock(&self, rel: &str) -> PathBuf {
        let f = self.p(&format!("{GEN}/{rel}"));
        fs::set_permissions(self.p(GEN), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(f.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
        if f.exists() {
            fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        }
        f
    }
    fn manifest(&self) -> Value {
        serde_json::from_slice(&fs::read(self.p(&format!("{GEN}/manifest.json"))).unwrap()).unwrap()
    }
    fn set_manifest(&self, m: &Value) {
        let f = self.unlock("manifest.json");
        fs::write(f, serde_json::to_vec_pretty(m).unwrap()).unwrap();
    }
    fn health_generation(&self) -> Value {
        let (_, v, _) = self.run(&["report", "health", "--json"]);
        v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "signature_generation").cloned().unwrap_or(Value::Null)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Local rules: one executable body rule, one hash rule, two deferred-format sources.
fn setup(r: &Root) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("Local.Body.1:0:*:{}\n", hex(b"LOCAL-BODY-MARKER")).as_bytes());
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:5:Local.Hash.1\n", "0".repeat(32)).as_bytes());
    r.w("etc/imvscan/rules.d/local.cdb", b"Container.1:CL_TYPE_ZIP:*:*:*:*:*:*:*:*\nContainer.2:CL_TYPE_ZIP:*:*:*:*:*:*:*:*\n");
    r.w("etc/imvscan/rules.d/local.mdb", b"# section hashes\n1024:00112233445566778899aabbccddeeff:Section.1\n");
    r.w("tree/a.txt", b"..LOCAL-BODY-MARKER..");
    r.w("tree/b.txt", b"clean");
}

fn rules_active(v: &Value) -> u64 {
    v["rules"]["pattern_rules"].as_u64().unwrap_or(0) + v["rules"]["hash_rules"].as_u64().unwrap_or(0)
}

#[test]
fn manifest_classifies_non_executable_sources_and_keeps_every_digest() {
    let r = Root::new("classify");
    setup(&r);
    let c = r.compile();
    assert_eq!(c["by_format"]["cdb"]["rules_unsupported"], 2, "deferred accounting at compile: {c}");
    let m = r.manifest();
    assert_eq!(m["scan_load"]["version"], imvscan::generation::SCAN_LOAD_VERSION);
    let mut skip: Vec<&str> = m["scan_load"]["not_executable"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    skip.sort();
    assert_eq!(skip, ["sources/local/local.cdb", "sources/local/local.mdb"]);
    let digests: Vec<&str> = m["sources"].as_array().unwrap().iter().map(|s| s["path"].as_str().unwrap()).collect();
    assert_eq!(digests.len(), 4, "the manifest keeps the digest of every source: {digests:?}");
    assert!(m["sources"].as_array().unwrap().iter().all(|s| s["sha256"].as_str().is_some_and(|h| h.len() == 64)));
    // Accounting of the deferred sources stays available from the manifest.
    let srcs = m["coverage"]["sources"].as_array().unwrap();
    let cdb = srcs.iter().find(|s| s["source"] == "local.cdb").unwrap();
    assert_eq!(cdb["unsupported"]["format_deferred_cdb"], 2);
    // ... and in the scan report, identical to a full load's.
    let (code, v, err) = r.scan();
    assert_eq!(code, 1, "{err}");
    assert_unsupported_accounted(&v, &c);
}

/// The scan report's accounting includes the deferred sources (2 cdb + 1 mdb records).
fn assert_unsupported_accounted(scan: &Value, compile: &Value) {
    assert_eq!(scan["rules"]["unsupported"], 3, "{}", scan["rules"]);
    assert_eq!(scan["rules"]["reconciled"], true);
    for k in ["rules_received", "rules_supported", "rules_unsupported", "rules_invalid", "rules_active"] {
        assert_eq!(scan["rules"]["by_provider"]["local"][k], compile["by_provider"]["local"][k], "{k}");
    }
}

#[test]
fn non_executable_source_is_not_opened_by_a_scan() {
    let r = Root::new("unread");
    setup(&r);
    let c = r.compile();
    // Remove a deferred source from the generation: a scan that opened it would fail.
    let f = r.unlock("sources/local/local.cdb");
    fs::remove_file(f).unwrap();
    let (code, v, err) = r.scan();
    assert_eq!(code, 1, "{err}");
    assert_eq!(v["counts"]["detections_by_provider"]["local"], 1);
    assert_eq!(rules_active(&v), 2);
    assert_unsupported_accounted(&v, &c);
    // Full verification and health still cover it.
    let (code, _, err) = r.run(&["signatures", "verify"]);
    assert_eq!(code, 3);
    assert!(err.contains("local.cdb"), "{err}");
    let h = r.health_generation();
    assert_eq!(h["level"], "fail", "{h}");
    assert!(h["detail"].as_str().unwrap_or_default().contains("local.cdb"), "{h}");
}

#[test]
fn tampered_non_executable_source_is_unused_by_a_scan_and_reported_by_verify_and_health() {
    let r = Root::new("tamper-deferred");
    setup(&r);
    r.compile();
    let f = r.unlock("sources/local/local.mdb");
    fs::write(f, b"# changed\n").unwrap();
    let (code, v, err) = r.scan();
    assert_eq!(code, 1, "{err}");
    assert_eq!(v["counts"]["detections_by_provider"]["local"], 1);
    let (code, _, err) = r.run(&["signatures", "verify"]);
    assert_eq!(code, 3);
    assert!(err.contains("generation 000001 is corrupt: sources/local/local.mdb does not match its manifest digest"), "{err}");
    let h = r.health_generation();
    assert_eq!(h["level"], "fail", "{h}");
    assert!(h["detail"].as_str().unwrap_or_default().contains("local.mdb"), "{h}");
    // Activation (and so rollback) still verifies everything.
    assert_eq!(r.run(&["signatures", "activate", "000001"]).0, 3);
}

#[test]
fn tampered_executable_source_is_refused() {
    for (file, data) in [
        // Same size, different content: only the digest can tell.
        ("local.ndb", format!("Local.Body.1:0:*:{}\n", hex(b"LOCAL-BODY-MARKEX")).into_bytes()),
        // Appended rule: a larger file whose original prefix parses cleanly.
        ("local.hdb", format!("{}:5:Local.Hash.1\n{}:6:Evil.Hash\n", "0".repeat(32), "1".repeat(32)).into_bytes()),
    ] {
        let r = Root::new("tamper-exec");
        setup(&r);
        r.compile();
        let f = r.unlock(&format!("sources/local/{file}"));
        fs::write(f, data).unwrap();
        let (code, _, err) = r.scan();
        assert_eq!(code, 3, "{file}: {err}");
        assert!(err.contains(&format!("generation 000001 is corrupt: sources/local/{file} does not match its manifest digest")), "{err}");
        assert_eq!(r.run(&["signatures", "verify"]).0, 3);
    }
}

#[test]
fn manifest_without_classification_loads_and_verifies_in_full() {
    for variant in ["absent", "unknown-version"] {
        let r = Root::new("old-manifest");
        setup(&r);
        r.compile();
        let mut m = r.manifest();
        match variant {
            "absent" => {
                m.as_object_mut().unwrap().remove("scan_load");
            }
            _ => m["scan_load"]["version"] = 99.into(),
        }
        r.set_manifest(&m);
        let (code, v, err) = r.scan();
        assert_eq!(code, 1, "{variant}: {err}");
        assert_eq!(rules_active(&v), 2);
        // A full load verifies deferred sources too: a change is refused, never skipped.
        let f = r.unlock("sources/local/local.cdb");
        fs::write(f, b"Changed;Target:0;0;41424344\n").unwrap();
        let (code, _, err) = r.scan();
        assert_eq!(code, 3, "{variant}: {err}");
        assert!(err.contains("sources/local/local.cdb does not match its manifest digest"), "{variant}: {err}");
    }
}

#[test]
fn classification_naming_an_executable_source_is_refused() {
    let r = Root::new("inconsistent");
    setup(&r);
    r.compile();
    let mut m = r.manifest();
    m["scan_load"]["not_executable"].as_array_mut().unwrap().push("sources/local/local.ndb".into());
    r.set_manifest(&m);
    let (code, _, err) = r.scan();
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("inconsistent"), "{err}");
    let mut m = r.manifest();
    m["scan_load"]["not_executable"] = serde_json::json!(["sources/local/missing.cdb"]);
    r.set_manifest(&m);
    let (code, _, err) = r.scan();
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("inconsistent"), "{err}");
}

/// Peak RSS of compile and of a scan, for local rules plus a `big.hdb` of `big` bytes
/// (comment lines: an executable format, so a scan reads, verifies and parses all of it).
fn peaks(big: usize) -> (u64, u64) {
    let r = Root::new("mem");
    setup(&r);
    let line = format!("#{}\n", "x".repeat(1022));
    r.w("etc/imvscan/rules.d/big.hdb", line.repeat(big / line.len()).as_bytes());
    let c = r.compile();
    let (code, v, err) = r.scan();
    assert_eq!(code, 1, "{err}");
    (c["peak_rss_bytes"].as_u64().unwrap(), v["metrics"]["peak_rss_bytes"].as_u64().unwrap())
}

#[test]
fn peak_memory_does_not_scale_with_the_largest_source() {
    const MIB: u64 = 1024 * 1024;
    let (c_small, s_small) = peaks(64 * 1024);
    let (c_big, s_big) = peaks(64 * MIB as usize);
    // A whole-file read of the 64 MiB source would add at least 64 MiB.
    assert!(c_big < c_small + 24 * MIB, "compile peak {} MiB vs {} MiB", c_big / MIB, c_small / MIB);
    assert!(s_big < s_small + 24 * MIB, "scan peak {} MiB vs {} MiB", s_big / MIB, s_small / MIB);
}

// ---------------------------------------------------------------------------------------------
// Default `report health` is bounded: metadata only, never a full verification.
// ---------------------------------------------------------------------------------------------

fn health_env(r: &Root, args: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env_remove("IMVSCAN_FAULT")
        .envs(env.iter().copied())
        .arg("--root")
        .arg(&r.0)
        .arg("report")
        .arg("health")
        .args(args)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    (o.status.code().unwrap_or(-1), serde_json::from_str(&out).unwrap_or(Value::String(out)), String::from_utf8_lossy(&o.stderr).into())
}

fn generation_check(v: &Value) -> Value {
    v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "signature_generation").cloned().unwrap_or(Value::Null)
}

#[test]
fn default_health_reads_no_source_body_and_says_digests_were_not_verified() {
    let r = Root::new("bounded");
    setup(&r);
    r.compile();
    assert_eq!(r.scan().0, 1);
    let (c, v, e) = health_env(&r, &["--json"], &[]);
    assert_eq!(c, 0, "{e} {v:#}");
    assert_eq!(v["verification"]["mode"], "bounded", "{v:#}");
    assert_eq!(v["verification"]["generation_digests_verified"], false);
    assert_eq!(v["verification"]["database_integrity_checked"], false);
    let g = generation_check(&v);
    assert_eq!(g["level"], "info", "{g}");
    assert!(g["detail"].as_str().unwrap().contains("their content was not checked"), "{g}");
    let (_, out, _) = health_env(&r, &[], &[]);
    let out = out.as_str().unwrap_or_default().to_string();
    assert!(
        out.contains("Checked    : quick checks only") && out.contains("was NOT checked. Full check: imvscan report health --full-verify"),
        "{out}"
    );
    // Fault point on every source-body read of the full verification: default health never
    // reaches it; --full-verify does (debug builds only).
    if cfg!(debug_assertions) {
        let (c, _, e) = health_env(&r, &["--json"], &[("IMVSCAN_FAULT", "generation_verify_read")]);
        assert_eq!(c, 0, "default health read a generation source body: {e}");
        let (c, _, e) = health_env(&r, &["--json", "--full-verify"], &[("IMVSCAN_FAULT", "generation_verify_read")]);
        assert_eq!(c, 4, "--full-verify reads every source body: {e}");
    }
    let (c, v, e) = health_env(&r, &["--json", "--full-verify"], &[]);
    assert_eq!(c, 0, "{e} {v:#}");
    assert_eq!(v["verification"]["mode"], "full");
    // Written down only on request, and shown as history.
    let last = || health_env(&r, &["--json"], &[]).1["verification"]["last_full"].clone();
    assert_eq!(last(), Value::Null, "a check changes nothing without --record");
    assert_eq!(health_env(&r, &["--json", "--record"], &[]).0, 3, "there is nothing to record without --full-verify");
    assert_eq!(health_env(&r, &["--json", "--full-verify", "--record"], &[]).0, 0);
    let l = last();
    assert_eq!((&l["result"], &l["of_active_generation"], &l["ran_this_invocation"]), (&"ok".into(), &true.into(), &false.into()), "{l}");
    assert_eq!(v["verification"]["generation_digests_verified"], true);
    assert!(generation_check(&v)["detail"].as_str().unwrap().contains("4 source digest(s) re-hashed"), "{v:#}");
    assert!(
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "state_database" && c["detail"].as_str().unwrap().contains("the scan history is in order")),
        "{v:#}"
    );
}

#[test]
fn same_size_corruption_is_found_only_by_full_verify() {
    let r = Root::new("samesize");
    setup(&r);
    r.compile();
    let f = r.unlock("sources/local/local.mdb");
    let before = fs::metadata(&f).unwrap();
    let mut body = fs::read(&f).unwrap();
    body[0] = if body[0] == b'#' { b';' } else { b'#' };
    fs::write(&f, &body).unwrap();
    // Modified after the manifest: the bounded check notices the mtime and asks for a full verification.
    let (c, v, e) = health_env(&r, &["--json"], &[]);
    assert_eq!(c, 0, "{e}");
    let g = generation_check(&v);
    assert_eq!(g["level"], "warn", "{g}");
    assert!(g["detail"].as_str().unwrap().contains("local.mdb was modified after the manifest was written"), "{g}");
    // Same size and the original mtime: metadata cannot tell; default health stays OK and says
    // that digests were not verified; only --full-verify finds it.
    fs::File::options().write(true).open(&f).unwrap().set_modified(before.modified().unwrap()).unwrap();
    let (c, v, e) = health_env(&r, &["--json"], &[]);
    assert_eq!(c, 0, "{e}");
    let g = generation_check(&v);
    assert_eq!(g["level"], "info", "{g}");
    assert!(g["detail"].as_str().unwrap().contains("their content was not checked"), "never implies a passed verification: {g}");
    assert_eq!(v["verification"]["generation_digests_verified"], false);
    let (c, v, _) = health_env(&r, &["--json", "--full-verify"], &[]);
    assert_eq!(c, 3, "{v:#}");
    let g = generation_check(&v);
    assert_eq!(g["level"], "fail", "{g}");
    assert!(g["detail"].as_str().unwrap().contains("sources/local/local.mdb does not match its manifest digest"), "{g}");
    let (c, _, e) = health_env(&r, &["--json", "--full-verify", "--record"], &[]);
    assert!(c == 3 && e.contains("not recorded"), "no scan has made a database yet: {e}");
    // A size change is found by the bounded check too.
    body.push(b'\n');
    fs::write(&f, &body).unwrap();
    let g = generation_check(&health_env(&r, &["--json"], &[]).1);
    assert_eq!(g["level"], "fail", "{g}");
    assert!(g["detail"].as_str().unwrap().contains("local.mdb has size"), "{g}");
}
