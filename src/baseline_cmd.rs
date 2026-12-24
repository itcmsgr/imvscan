// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Commands that list, show and delete local integrity baselines
// Implements: ADR-079
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — commands and text output
// =============================================================================
//! `imvscan baseline list`, `show` and `delete`. `create` is a scan ([`imvscan::scanjob`]). No scanned file is
//! opened or changed here.

use serde_json::{Value, json};

use imvscan::intel::baseline::directory;
use imvscan::intel::duplicates::PathName;
use imvscan::platform::paths::Paths;
use imvscan::reporting::escape::field;
use imvscan::reporting::{EXIT_CONFIG, EXIT_INTERNAL};
use imvscan::state::baseline::{self, Baseline, Found};
use imvscan::state::{Db, StateError};

use crate::output::{errln, outln};
use crate::print_json;

/// Exit code for an error; the message is for stderr.
pub fn failed(e: &StateError) -> i32 {
    errln!("imvscan: {}", e.message);
    if e.prerequisite { EXIT_CONFIG } else { EXIT_INTERNAL }
}

fn view(f: &Found, baseline: Result<&Baseline, &String>) -> Value {
    let size = std::fs::symlink_metadata(&f.path).ok().map(|m| m.len());
    let mut v = json!({ "name": f.name, "seal": f.seal, "file": PathName::of(&f.path), "size_bytes": size, "problem": baseline.err() });
    if let Ok(b) = baseline {
        let h = &b.header;
        let directory = directory(b).map_or_else(|| PathName { path: h.directory.clone(), path_hex: None }, |d| PathName::of(&d));
        v["baseline"] = json!({
            "directory": directory, "created_at": h.created_at, "engine_version": h.engine_version, "generation": h.generation,
            "scan_id": h.scan_id, "result": h.result, "entries": h.entries(), "files": h.files, "directories": h.directories, "links": h.links,
            "other": h.other, "incomplete_entries": h.incomplete, "files_detected": h.files_detected, "files_suspicious": h.files_suspicious,
        });
    }
    v
}

pub fn list(p: &Paths, human: bool) -> i32 {
    let found = match baseline::list(&p.baselines) {
        Ok(f) => f,
        Err(e) => return failed(&e),
    };
    let views: Vec<Value> = found
        .iter()
        .map(|f| {
            // The name is that of the file; a header with another one belongs to another baseline.
            let b = Baseline::open_unchecked(f).map_err(|e| e.message).and_then(|b| {
                if b.header.name == f.name { Ok(b) } else { Err(format!("this is the baseline {}, the file was renamed", b.header.name)) }
            });
            view(f, b.as_ref())
        })
        .collect();
    if !human {
        print_json(&json!({ "baselines": views }));
    } else if views.is_empty() {
        outln!("No baseline. Next: imvscan baseline create NAME DIR");
    } else {
        views.iter().for_each(text);
    }
    0
}

fn text(v: &Value) {
    let t = |k: &str| field(v["baseline"][k].as_str().unwrap_or("unknown")).to_string();
    let name = field(v["name"].as_str().unwrap_or_default()).to_string();
    match v["problem"].as_str() {
        Some(p) => outln!("{name}  NOT USABLE: {}", field(p)),
        None => {
            let b = &v["baseline"];
            let dir = field(b["directory"]["path"].as_str().unwrap_or("unknown")).to_string();
            outln!(
                "{name}  {dir}  made {}  {} objects  scan result {}",
                t("created_at"),
                b["entries"],
                imvscan::reporting::result_word(&t("result"))
            );
        }
    }
}

pub fn show(p: &Paths, name: &str, human: bool) -> i32 {
    let (f, b) = match baseline::find(&p.baselines, name).and_then(|f| Ok((f, Baseline::open(&p.baselines, name)?))) {
        Ok(x) => x,
        Err(e) => return failed(&e),
    };
    let h = &b.header;
    let v = view(&f, Ok(&b));
    if !human {
        print_json(&v);
        return 0;
    }
    text(&v);
    outln!("  Seal       {} (checked)", b.seal);
    outln!(
        "  Objects    {} files, {} {}, {} links, {} others",
        h.files,
        h.directories,
        if h.directories == 1 { "directory" } else { "directories" },
        h.links,
        h.other
    );
    if h.incomplete > 0 {
        outln!("  Note: {} objects could not be read completely when it was made: they stay UNVERIFIABLE", h.incomplete);
    }
    if h.files_detected + h.files_suspicious > 0 {
        outln!(
            "  Note: {} files were detected and {} suspicious when it was made; they are part of the baseline",
            h.files_detected,
            h.files_suspicious
        );
    }
    outln!("  Next: {}", imvscan::reporting::command("imvscan scan --baseline", name, "NAME"));
    0
}

pub fn delete(p: &Paths, name: &str) -> i32 {
    let f = match baseline::delete(&p.baselines, name) {
        Ok(f) => f,
        Err(e) => return failed(&e),
    };
    let file = p.db_file();
    // A database with an older schema is left to `db migrate`: it is not migrated on the side here.
    if file.exists() && Db::open_read(&file).is_ok() {
        let detail = json!({ "action": "delete", "name": f.name, "seal": f.seal });
        if let Err(e) = Db::open(&file).and_then(|d| d.audit("baseline", &detail)) {
            errln!("imvscan: notice: the deletion is not in the audit records: {}", e.message);
        }
    }
    print_json(&json!({ "deleted": f.name, "seal": f.seal }));
    crate::output::told(&format!("The baseline {} is deleted", f.name));
    0
}
