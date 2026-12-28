// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Resources, limits and reused results of a scan for the HTML page
// Implements: ADR-044, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — rendering of the resource section
// =============================================================================
//! What a scan used and what limited it, for the HTML page: the blocks `resources`, `metrics`, `options` and
//! `counts` of the report. A value that the report does not have is "not recorded", never 0.

use serde_json::Value;

use super::html::row;

const NOT_RECORDED: &str = "not recorded";

fn time(ms: &Value) -> String {
    ms.as_u64().map_or(NOT_RECORDED.into(), |n| format!("{}.{} s", n / 1000, n % 1000 / 100))
}

fn mib(bytes: &Value) -> String {
    bytes.as_u64().map_or(NOT_RECORDED.into(), |n| format!("{}.{} MiB", n >> 20, ((n % (1 << 20)) * 10) >> 20))
}

/// How many files were not read again. A repeated scan can read nothing at all: the page must not look like a full scan.
fn reuse(counts: &Value) -> String {
    let (Some(reused), Some(all)) = (counts["files_cache_hit"].as_u64(), counts["files_scanned"].as_u64()) else {
        return NOT_RECORDED.into();
    };
    // Unchanged content too, judged again with new hash rules from its stored checksum.
    let reused = reused.saturating_add(counts["files_hash_reevaluated"].as_u64().unwrap_or(0));
    match reused {
        0 => "none, every file was read in this scan".into(),
        n => format!("{n} of {all} files are unchanged since an earlier scan; their results were reused and they were not read again"),
    }
}

fn other_scans(coordination: &Value) -> &'static str {
    match coordination["mode"].as_str() {
        Some("exclusive") => "one scan at a time",
        Some("shared") => "scans share one budget",
        Some("none") => "not coordinated, scans can run side by side",
        _ => NOT_RECORDED,
    }
}

const SLOWED: &str = "Slowed down";
const PAUSED: &str = "Paused";

/// `r`: `resources` of a report. None: the scan was not slowed down, or that is not recorded.
fn slowed(r: &Value) -> Option<String> {
    let n = r["server"]["slowed"].as_u64().filter(|n| *n > 0)?;
    let ms = r["server"]["slowed_ms"].as_u64().unwrap_or(0);
    let part = r["elapsed_ms"].as_u64().filter(|e| *e > 0).map_or(0, |e| (ms * 100 / e).min(100));
    Some(format!("{n}x, {} s in all, {part} % of the duration, because other programs needed the server", ms / 1000))
}

fn paused(r: &Value) -> Option<String> {
    let n = r["server"]["paused"].as_u64().filter(|n| *n > 0)?;
    let paused = r["server"]["paused_ms"].as_u64().unwrap_or(0) / 1000;
    Some(format!("{n}x, {paused} s in all, because the server hardly got on with its work"))
}

/// Label and text for the text report, in the words of the page: why the scan took longer than it had to.
pub(super) fn held_back(r: &Value) -> Vec<(&'static str, String)> {
    [(SLOWED, slowed(r)), (PAUSED, paused(r))].into_iter().filter_map(|(l, t)| Some((l, t?))).collect()
}

/// HTML section; nothing for a report of a version that recorded no resources.
pub(super) fn section(s: &mut String, v: &Value) {
    let (r, m, o) = (&v["resources"], &v["metrics"], &v["options"]);
    if !r.is_object() {
        return;
    }
    s.push_str("<h2>Resources and limits</h2>\n<table>\n");
    row(s, "Reused results", reuse(&v["counts"]));
    row(s, "Data read", format!("{} of {}", mib(&m["bytes_read"]), mib(&m["corpus_bytes"])));
    row(s, "Duration", time(&r["elapsed_ms"]));
    row(s, "CPU time", time(&r["cpu_ms"]));
    row(s, "Memory", format!("{} at most", mib(&m["peak_rss_bytes"])));
    let most = r["server"]["most_workers"].as_u64();
    let half = r["server"]["pressure_source"] == "fallback";
    let workers = r["workers"].as_u64().map_or(NOT_RECORDED.into(), |n| match most.filter(|m| half || *m > n) {
        Some(m) if half => format!("{m}, at most half of the setting, because the kernel gives no pressure values"),
        Some(m) => format!("{n} at the start, at most {m}, because the server had room"),
        None => n.to_string(),
    });
    let (set, cpus) = (&r["server"]["workers_set"], &r["server"]["cpus"]);
    let cut = set.as_u64().zip(cpus.as_u64()).filter(|(set, cpus)| set > cpus);
    let cut = cut.map_or(String::new(), |(set, cpus)| format!(". scan.workers is {set}, but the scan could use only {cpus} CPU(s)"));
    row(s, "Workers", workers + &cut);
    if let Some(n) = r["nice"].as_i64() {
        let how = if r["preset"] == "auto" { "the scan makes way for other programs" } else { "as it was started" };
        row(s, "CPU priority", format!("nice {n}, {how}"));
    }
    row(s, "Other scans", other_scans(&r["coordination"]));
    if let Some(ms) = r["admission_wait_ms"].as_u64().filter(|n| *n > 0) {
        row(s, "Waited to start", time(&ms.into()));
    }
    if let Some(ms) = r["governor_wait_ms"].as_u64().filter(|n| *n > 0) {
        row(s, "Workers waited", format!("{}, added up over all workers. It changes the duration, not the result", time(&ms.into())));
    }
    if let Some(n) = r["max_read_bytes_per_s"].as_u64() {
        let how = match r["read_limit_wait_ms"].as_u64() {
            Some(ms) if ms > 0 => format!("reached: the workers waited {} for it, added up", time(&ms.into())),
            _ => "not reached".into(),
        };
        row(s, "Read limit", format!("{} per second (governor.max_read_mib_per_second), {how}", mib(&n.into())));
    }
    if let Some(n) = r["yara_repeats"].as_u64().filter(|n| *n > 0) {
        row(s, "Checked again", format!("{n} files. The server was too busy at the first try, so they got more time"));
    }
    if let Some(n) = r["server"]["others_cpu_permille"].as_u64() {
        row(s, "Other programs", format!("used at most {}.{} % of the CPUs while the scan ran", n / 10, n % 10));
    }
    if r["server"]["pressure_source"] == "fallback" {
        row(s, "Pressure", "this kernel does not tell how long programs wait, so the scan used at most half of its workers and read for at most half of the time".to_string());
    }
    if r["server"]["others_disk_not_seen"] == true {
        row(s, "Storage", "whether other programs use it cannot be seen, for example network storage. If programs wait for it, the scan reads for at most half of the time".to_string());
    }
    if r["server"]["small_neighbours_not_seen"] == true {
        row(s, "Small neighbours", "a program that moves less than 256 KiB per second was not noticed, because this system does not count the disk requests of the scan".to_string());
    }
    if let Some(t) = slowed(r) {
        row(s, SLOWED, t);
    }
    if let Some(n) = r["server"]["lowest_read_share"].as_u64() {
        let speed = |key: &str| r["server"][key].as_u64().map_or(NOT_RECORDED.into(), |n| format!("{} per second", mib(&n.into())));
        let (bound, all) = (speed("own_disk_bytes_per_s_bound"), speed("own_disk_bytes_per_s"));
        row(s, "Reading", format!("at times for only {n} % of the time. From the disks: {bound} meanwhile, {all} on average"));
    }
    if let Some(t) = paused(r) {
        row(s, PAUSED, t);
    }
    // Null is a known answer here: the scan had no limit.
    let limit = match (r.get("max_duration_s"), r["max_duration_s"].as_u64()) {
        (_, Some(n)) => format!("{n} s"),
        (Some(Value::Null), _) => "none".into(),
        _ => NOT_RECORDED.into(),
    };
    row(s, "Time limit", limit);
    row(s, "File size limit", format!("{}. A larger file is not examined in full", mib(&o["max_body_size"])));
    s.push_str("</table>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn page(v: &Value) -> String {
        let mut s = String::new();
        section(&mut s, v);
        s
    }

    #[test]
    fn a_missing_value_is_not_zero_and_an_old_report_has_no_section() {
        assert_eq!(page(&json!({ "metrics": { "bytes_read": 1 } })), "");
        let s = page(&json!({ "resources": { "cpu_ms": null } }));
        for label in ["Reused results", "Duration", "CPU time", "Workers", "Other scans", "Time limit"] {
            assert!(s.contains(&format!("<th>{label}</th><td>not recorded</td>")), "{label}: {s}");
        }
        assert!(!s.contains("Waited to start") && !s.contains("Workers waited"), "{s}");
    }

    #[test]
    fn the_workers_are_those_that_ran_and_a_setting_above_the_cpus_is_named() {
        let of = |source: &str, most: u64, set: u64, cpus: u64| {
            page(&json!({ "resources": { "workers": 2,
                "server": { "pressure_source": source, "most_workers": most, "workers_set": set, "cpus": cpus } } }))
        };
        let row = |s: String| s.split("<th>Workers</th><td>").nth(1).unwrap().split("</td>").next().unwrap().to_string();
        assert_eq!(row(of("kernel", 2, 2, 4)), "2");
        assert_eq!(row(of("kernel", 5, 8, 8)), "2 at the start, at most 5, because the server had room");
        assert_eq!(row(of("fallback", 1, 2, 4)), "1, at most half of the setting, because the kernel gives no pressure values");
        assert_eq!(row(of("kernel", 2, 8, 2)), "2. scan.workers is 8, but the scan could use only 2 CPU(s)");
    }

    /// The text report has the numbers of the page, in the same words. A scan that was never held back says nothing.
    #[test]
    fn slow_downs_and_pauses_are_in_the_text_report_as_on_the_page() {
        use crate::reporting::operator::{Added, Facts, Head, overview, summary_text};
        let v = json!({ "resources": { "elapsed_ms": 200_000,
            "server": { "slowed": 3, "slowed_ms": 50_900, "paused": 1, "paused_ms": 12_000 } } });
        let text = |v: &Value| summary_text(&Head::from_report(v), &overview(&Facts::from_report(v)), &Added::default());
        let t = text(&v);
        for (label, want) in [
            ("Slowed down", "3x, 50 s in all, 25 % of the duration, because other programs needed the server"),
            ("Paused", "1x, 12 s in all, because the server hardly got on with its work"),
        ] {
            assert!(t.contains(&format!("  {label:<15} : {want}\n")), "{t}");
            assert!(page(&v).contains(&format!("<th>{label}</th><td>{want}</td>")), "{}", page(&v));
        }
        let t = text(&json!({ "resources": { "elapsed_ms": 5, "server": { "slowed": 0, "paused": 0 } } }));
        assert!(!t.contains("Slowed down") && !t.contains("Paused"), "{t}");
    }

    #[test]
    fn limits_waits_and_coordination_are_named() {
        let s = page(&json!({
            "resources": { "workers": 2, "max_duration_s": 60, "coordination": { "mode": "exclusive" }, "admission_wait_ms": 1500,
                "governor_wait_ms": 2000, "elapsed_ms": 953, "cpu_ms": 1950 },
            "metrics": { "bytes_read": 1_572_864, "corpus_bytes": 3_145_728, "peak_rss_bytes": 71_303_168 },
            "options": { "max_body_size": 8_388_608 },
            "counts": { "files_scanned": 5, "files_cache_hit": 1, "files_hash_reevaluated": 2 },
        }));
        for want in [
            "3 of 5 files",
            "1.5 MiB of 3.0 MiB",
            "0.9 s",
            "1.9 s",
            "68.0 MiB at most",
            "one scan at a time",
            "1.5 s",
            "2.0 s, added up",
            "60 s",
            "8.0 MiB. A larger",
        ] {
            assert!(s.contains(want), "{want}: {s}");
        }
    }
}
