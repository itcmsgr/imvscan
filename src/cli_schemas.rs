// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: JSON Schemas of every CLI JSON output, versioned by the output's schema-version constant
// Implements: ADR-043, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — schema definitions from the output types and captured outputs
// Assisted-by: Claude Code (Anthropic) — interrupted scan-report fields
// Assisted-by: Claude Code (Anthropic) — health verification and incomplete-reason schemas
// Assisted-by: Claude Code (Anthropic) — migration result and migration-state schemas
// Assisted-by: Claude Code (Anthropic) — summary, signatures and file coverage schemas
// Assisted-by: Claude Code (Anthropic) — duplicate report schema
// Assisted-by: Claude Code (Anthropic) — report schema 0.6 and comparison schemas
// =============================================================================
//! JSON Schemas (draft 2020-12) of every JSON output of the CLI.
//!
//! Single source: this module. `imvscan __generate` renders each schema to
//! `docs/schemas/<name>.schema.json`; `make docs-check` fails on drift and the P3 tests
//! validate real command outputs against the generated files. Schema versions are tied to
//! the output's own version constant: `REPORT_SCHEMA_VERSION` (scan report and everything
//! derived from it), `CONFIG_SCHEMA_VERSION`, `METRICS_SCHEMA_VERSION`, `HELP_SCHEMA_VERSION`;
//! operational outputs without an embedded version use `CLI_OUTPUT_SCHEMA_VERSION`.
//! Objects are closed (`additionalProperties: false`) unless noted, so an added field
//! fails the tests until the schema is updated in the same change.

use serde_json::{Map, Value, json};

use imvscan::config::CONFIG_SCHEMA_VERSION;
use imvscan::generation::eligibility;
use imvscan::intel::baseline;
use imvscan::intel::cms;
use imvscan::intel::context::CODES;
use imvscan::intel::php::{LIMIT_NAMES, Level, STRUCTURES};
use imvscan::intel::sites;
use imvscan::metrics::METRICS_SCHEMA_VERSION;
use imvscan::model::{FindingClass, INCOMPLETE_REASONS, RULE_METADATA_KEYS};
use imvscan::reporting::{REPORT_SCHEMA_VERSION, compare, operator};

/// Version of the `help --json` command tree document.
pub(crate) const HELP_SCHEMA_VERSION: u32 = 1;
/// Version of the operational JSON outputs that carry no version field of their own
/// (status, doctor, stats, paths, db, signatures, feeds, licence, version).
/// 2: `doctor` and `db migrate` outputs changed (verification object; migration result).
pub(crate) const CLI_OUTPUT_SCHEMA_VERSION: u32 = 2;

fn t(ty: &str) -> Value {
    json!({ "type": ty })
}
fn u() -> Value {
    json!({ "type": "integer", "minimum": 0 })
}
fn int() -> Value {
    t("integer")
}
fn num() -> Value {
    t("number")
}
fn s() -> Value {
    t("string")
}
fn b() -> Value {
    t("boolean")
}
fn null(x: Value) -> Value {
    json!({ "anyOf": [x, { "type": "null" }] })
}
fn arr(x: Value) -> Value {
    json!({ "type": "array", "items": x })
}
fn map(x: Value) -> Value {
    json!({ "type": "object", "additionalProperties": x })
}
fn en(v: &[&str]) -> Value {
    json!({ "type": "string", "enum": v })
}
fn r(name: &str) -> Value {
    json!({ "$ref": format!("#/$defs/{name}") })
}
fn c(v: impl Into<Value>) -> Value {
    json!({ "const": v.into() })
}

/// Closed object. Every property is required unless its name starts with `?`.
fn obj(props: &[(&str, Value)]) -> Value {
    object(props, false)
}
/// Open object (extra properties allowed): used where another component owns the shape.
fn open(props: &[(&str, Value)]) -> Value {
    object(props, true)
}
fn object(props: &[(&str, Value)], extra: bool) -> Value {
    let mut p = Map::new();
    let mut req = Vec::new();
    for (k, v) in props {
        let name = k.strip_prefix('?').unwrap_or(k);
        if !k.starts_with('?') {
            req.push(Value::from(name));
        }
        p.insert(name.to_string(), v.clone());
    }
    json!({ "type": "object", "properties": p, "required": req, "additionalProperties": extra })
}
/// Union of two closed objects (properties and required lists).
fn merge(mut a: Value, b: Value) -> Value {
    let bm = b["properties"].as_object().cloned().unwrap_or_default();
    a["properties"].as_object_mut().expect("object").extend(bm);
    let br = b["required"].as_array().cloned().unwrap_or_default();
    a["required"].as_array_mut().expect("array").extend(br);
    a
}

const RESULTS: &[&str] = &["COMPLETE_NO_MATCH", "DETECTED", "SUSPICIOUS", "TEST_FILE", "INCOMPLETE"];
const LEVELS: &[&str] = &["ok", "warn", "fail"];
/// Check levels: operational ok/warn/fail, plus `alert` for security findings (never an operational failure).
/// `info`: noteworthy, never a problem (e.g. no comparison baseline yet); counts as ok.
const CHECK_LEVELS: &[&str] = &["ok", "info", "warn", "fail", "alert"];

/// Incomplete reasons; those that a persisted report before schema 0.7 lacks are optional.
fn incomplete_keys() -> Vec<String> {
    const SINCE_0_7: &[&str] = &["deadline_reached", "stalled_timeout", "adapter_budget", "php_analysis_incomplete"];
    INCOMPLETE_REASONS.iter().map(|r| if SINCE_0_7.contains(r) { format!("?{r}") } else { r.to_string() }).collect()
}

/// `resources` of the scan report.
fn resources() -> Value {
    let causes = [
        "topology_unresolved",
        "lock_dir_not_tmpfs",
        "ledger_unusable",
        "live_job_without_entry",
        "boottime_unavailable",
        "insufficient_telemetry",
        "administrator_exclusive",
        "not_implemented",
    ];
    obj(&[
        ("?preset", en(&["manual", "auto"])),
        ("?nice", null(json!({ "type": "integer", "minimum": -20 }))),
        ("workers", u()),
        ("max_duration_s", null(u())),
        ("coordination", obj(&[("mode", en(&["shared", "exclusive", "none"])), ("?cause", en(&causes))])),
        ("admission_wait_ms", u()),
        ("elapsed_ms", u()),
        ("processing_ms", u()),
        ("governor_wait_ms", u()),
        ("?max_read_bytes_per_s", null(u())),
        ("?read_limit_wait_ms", u()),
        ("cpu_ms", null(u())),
        ("wait_reasons", arr(en(&["ADMISSION_DEFERRED", "GOVERNOR_WAIT", "ADMIN_LIMIT_REACHED"]))),
        ("?yara_repeats", u()),
        // Null: not observed (preset manual).
        (
            "?server",
            null(obj(&[
                ("samples", u()),
                ("missing", arr(s())),
                ("pressure_source", en(&["kernel", "fallback"])),
                ("cpu_pressure", null(u())),
                ("io_pressure", null(u())),
                ("memory_pressure", null(u())),
                ("others_cpu_permille", null(u())),
                ("others_disk_bytes_per_s", null(u())),
                ("others_disk_requests_per_s", null(u())),
                ("small_neighbours_not_seen", b()),
                ("others_disk_not_seen", b()),
                ("slowed", u()),
                ("slowed_ms", u()),
                ("paused", u()),
                ("paused_ms", u()),
                ("needless_pauses", u()),
                ("most_workers", u()),
                ("workers_set", null(u())),
                ("cpus", null(u())),
                ("workers_without_gain", u()),
                ("lowest_read_share", null(u())),
                ("own_disk_bytes_per_s", null(u())),
                ("own_disk_bytes_per_s_bound", null(u())),
                ("slowed_for", arr(en(&["CPU_CONTENTION", "GROUP_CONTENDED", "IO_PRESSURE_CRITICAL", "MEMORY_PRESSURE_HIGH"]))),
            ])),
        ),
        ("limits", s()),
    ])
}

/// The result block of the PHP analysis.
fn php_analysis() -> Value {
    let path = || obj(&[("path", s()), ("?path_hex", s())]);
    let structures: Vec<&str> = STRUCTURES.iter().map(|(_, name, _)| *name).collect();
    let limits: Vec<&str> = LIMIT_NAMES.iter().map(|(_, name, _)| *name).collect();
    let counts = |names: &[&str]| obj(&names.iter().map(|n| (*n, u())).collect::<Vec<_>>());
    let observation = obj(&[
        ("line", u()),
        ("structure", en(&structures)),
        ("level", en(&["suspicious", "informational"])),
        ("?source_line", u()),
        ("reason", s()),
    ]);
    let file = obj(&[("observations", arr(observation)), ("observations_omitted", u()), ("incomplete", b()), ("detected", b())]);
    obj(&[
        ("note", s()),
        ("complete", b()),
        ("files_analysed", u()),
        ("files_without_php", u()),
        ("files_incomplete", u()),
        ("incomplete_by_limit", counts(&limits)),
        ("documents_unterminated", u()),
        ("files_reused_from_cache", u()),
        ("files_not_fully_read", u()),
        ("files_observed", u()),
        ("files_with_suspicious", u()),
        ("files_with_informational", u()),
        ("counts", counts(&structures)),
        ("files", arr(merge(path(), file))),
        ("files_omitted", u()),
        ("incomplete_files", arr(merge(path(), obj(&[("limit", en(&limits)), ("reason", s())])))),
        ("incomplete_files_omitted", u()),
    ])
}

/// Shared definitions, referenced as `#/$defs/<name>`.
fn defs() -> Vec<(&'static str, Value)> {
    let group = obj(&[
        ("rules_received", u()),
        ("rules_supported", u()),
        ("rules_unsupported", u()),
        ("rules_invalid", u()),
        ("rules_duplicate", u()),
        ("rules_suppressed", u()),
        ("exclusion_entries", u()),
        ("rules_active", u()),
        ("feed_size_bytes", u()),
        ("parse_ms", u()),
        ("format_support_pct", num()),
    ]);
    let totals = obj(&[
        ("hash_rules", u()),
        ("pattern_rules", u()),
        ("yara_rules", u()),
        ("unsupported", u()),
        ("invalid", u()),
        ("suppressed", u()),
        ("?anchor_quality", r("anchor_quality")),
    ]);
    let anchor_quality = obj(&[
        ("signatures", u()),
        ("multi_part", u()),
        ("anchor_2", u()),
        ("anchor_3", u()),
        ("anchor_4_8", u()),
        ("anchor_9_plus", u()),
        ("reanchored", u()),
        ("weak_offset_bounded", u()),
        ("weak_unbounded", u()),
    ]);
    let exclusion_summary = obj(&[
        ("global_scope_providers", arr(s())),
        ("entries", u()),
        ("applied", u()),
        ("applied_cross_provider", u()),
        ("cross_provider_not_applied", u()),
        ("unmatched_entries", u()),
    ]);
    let suppression = obj(&[("rule_id", s()), ("rule_provider", s()), ("excluded_by", s()), ("cross_provider", b())]);
    let exclusion_report = merge(
        exclusion_summary.clone(),
        obj(&[("suppressions", arr(r("suppression"))), ("?cross_provider_candidates", arr(r("suppression")))]),
    );
    let rule_summary = merge(
        totals.clone(),
        obj(&[
            ("unique_body_signatures", u()),
            ("unique_anchors", u()),
            ("unique_hashes", u()),
            ("by_provider", map(r("group_totals"))),
            ("reconciled", b()),
            ("load", r("load_timings")),
        ]),
    );
    let reason = json!({ "anyOf": [
        en(&["size_limit", "changed_during_scan", "permission_denied", "yara_timeout", "match_budget", "hash_incomplete", "sparse_hole_budget", "deadline_reached", "stalled_timeout", "content_incomplete", "symlink", "other_mount", "own_rule_file"]),
        obj(&[("io_error", s())]),
        obj(&[("yara_error", s())]),
        obj(&[("adapter_budget", s())]),
        obj(&[("php_analysis_incomplete", s())]),
        obj(&[("not_regular_file", s())]),
        obj(&[("container_not_unpacked", s())]),
        obj(&[("pseudo_filesystem", s())]),
        obj(&[("network_filesystem", s())]),
    ]});
    let scope_coverage = obj(&[
        ("coverage", en(&["COMPLETE", "COMPLETE_WITHIN_POLICY", "INCOMPLETE"])),
        ("policy_excluded", u()),
        ("policy_excluded_by_reason", map(u())),
        ("policy_excluded_paths", arr(obj(&[("path", s()), ("?path_hex", s()), ("reason", s())]))),
        ("policy_excluded_paths_truncated", b()),
        ("failed", u()),
        ("interrupted", b()),
    ]);
    let detection_coverage = obj(&[
        ("coverage", en(&["COMPLETE", "NOT_UNPACKED", "PARTIAL"])),
        ("files_partial", u()),
        ("by_reason", map(u())),
        ("containers_not_unpacked", u()),
        ("containers_by_format", map(u())),
        ("container_paths", arr(s())),
        ("container_paths_truncated", b()),
        // Since report schema 0.7.
        ("?providers_not_used", arr(s())),
    ]);
    let rule_coverage = obj(&[
        ("rules_received", u()),
        ("rules_active", u()),
        ("rules_suppressed", u()),
        ("rules_unsupported", u()),
        ("rules_invalid", u()),
        ("active_pct", num()),
        ("complete", b()),
        ("formats_not_executed", arr(s())),
        ("formats_partially_executed", arr(s())),
    ]);
    let summary = obj(&[
        ("result", r("result")),
        ("file_coverage", r("file_coverage")),
        ("files_detected", u()),
        // Since 0.7. Null = not known (the PHP analysis was off).
        ("?files_suspicious", null(u())),
        ("?files_to_review", u()),
        ("?files_other_findings", u()),
        ("files_test", u()),
        ("findings", u()),
        ("files_scanned", u()),
        ("files_incomplete", u()),
        ("files_skipped", u()),
        ("containers_not_unpacked", u()),
        ("rules_received", u()),
        ("rules_active", u()),
        ("rules_not_executed", u()),
    ]);
    // Codes are stable; texts are for people.
    let note = || obj(&[("code", s()), ("text", s())]);
    let statement = |(code, states): (&str, &[&str])| obj(&[("code", c(code)), ("state", en(states)), ("text", s())]);
    let overview = obj(&[
        ("headline", s()),
        // Since report schema 0.7: scan completion, detection result, detection coverage, CMS
        // integrity and provider availability, always all five; baseline integrity only if a baseline took part.
        ("?statements", arr(json!({ "anyOf": operator::STATEMENTS.map(statement) }))),
        ("attention", arr(note())),
        (
            "not_checked",
            arr(obj(&[
                ("code", s()),
                ("kind", en(&["incomplete", "policy", "not_unpacked", "rules", "analysis"])),
                ("count", null(u())),
                ("text", s()),
            ])),
        ),
        // Only with scan --duplicates.
        ("?duplicates", note()),
        ("next_steps", arr(note())),
    ]);
    let changed = obj(&[
        ("count", u()),
        (
            "files",
            arr(obj(&[
                ("path", s()),
                ("?path_lossy", c(true)),
                ("?path_hex", s()),
                ("?reason", en(compare::NOT_VERIFIED_REASONS)),
                ("?previously_checked", b()),
                ("?content_changed", b()),
                ("?content_views", arr(en(&["normalized_text", "normalized_html"]))),
            ])),
        ),
        ("omitted", u()),
    ]);
    // Null changes = nothing was compared; `baseline` says why.
    let comparison = obj(&[
        ("baseline", en(&[compare::PREVIOUS_SCAN, compare::NO_BASELINE, compare::PREVIOUS_REPORT_UNAVAILABLE])),
        ("previous_scan_id", null(s())),
        ("previous_completed_at", null(s())),
        (
            "changes",
            null(obj(&[
                ("signatures_changed", null(b())),
                ("engine_version_changed", null(b())),
                ("new", changed.clone()),
                ("still_present", changed.clone()),
                ("gone", changed.clone()),
                ("not_verified", changed.clone()),
                ("now_suspicious", changed.clone()),
                ("class_changed", changed.clone()),
                // Null = not compared: one of the two reports does not tell them from detections.
                (
                    "other_findings",
                    null(obj(&[
                        ("new", changed.clone()),
                        ("still_present", changed.clone()),
                        ("gone", changed.clone()),
                        ("not_verified", changed.clone()),
                        ("now_detected", changed.clone()),
                    ])),
                ),
                // Null = not compared: one of the two reports does not say how many files are suspicious.
                (
                    "suspicious",
                    null(obj(&[
                        ("new", changed.clone()),
                        ("still_present", changed.clone()),
                        ("gone", changed.clone()),
                        ("not_verified", changed.clone()),
                        ("now_detected", changed),
                    ])),
                ),
                ("exclusions_truncated", b()),
                ("test_files", obj(&[("previous", null(u())), ("current", null(u()))])),
            ])),
        ),
    ]);
    let detection_groups = obj(&[
        ("total", u()),
        ("groups", arr(obj(&[("kind", en(&["site", "directory"])), ("path", s()), ("files", u()), ("findings", u())]))),
        ("groups_omitted", u()),
        ("files_omitted", u()),
    ]);
    // Null = not recorded (never guessed).
    let provider_rules = obj(&[
        ("provider", s()),
        // Since 0.6; optional so that persisted 0.5 reports still validate.
        ("?version", null(s())),
        ("?version_date", null(s())),
        ("revision", null(s())),
        ("imported_at", null(s())),
        ("rules_received", u()),
        ("rules_active", u()),
        ("rules_suppressed", u()),
        ("rules_unsupported", u()),
        ("rules_invalid", u()),
    ]);
    let states = || {
        let blocked = ["withdrawn_by_admin", "unauthorized", "revoked", "expired", "withdrawal_required", "not_supported"];
        blocked.into_iter()
    };
    let not_used = obj(&[
        ("provider", s()),
        ("state", en(&states().chain(["settings_invalid", "not_recorded"]).collect::<Vec<_>>())),
        ("reasons", arr(s())),
        ("rules_not_used", null(u())),
        // false: a commercial provider that is switched on and that a compile has already left out.
        ("in_generation", b()),
    ]);
    let warning_state = || en(&eligibility::warning_states().collect::<Vec<_>>());
    let provider_warning = obj(&[("provider", s()), ("state", warning_state()), ("text", s())]);
    // Null: no end date is recorded.
    let licence = null(obj(&[
        ("state", en(&["valid", "expired"])),
        ("valid_until", s()),
        ("days_left", int()),
        // Days before the end; null: no notice applies.
        ("renewal_notice", null(int())),
    ]));
    let database = obj(&[
        ("state", en(&["no_data", "not_judged", "fresh", "stale"])),
        ("imported_at", null(s())),
        ("age_days", null(int())),
        ("max_age_days", null(u())),
    ]);
    let availability_states = ["settings_invalid", "disabled", "not_supported", "no_data", "not_compiled", "no_active_rules", "available"];
    let availability = obj(&[("state", en(&availability_states)), ("rules_active", null(u()))]);
    let provider_states = move || [("licence", licence.clone()), ("database", database.clone()), ("availability", availability.clone())];
    let provider_state = obj(&[vec![("provider", s()), ("used", b())], provider_states().to_vec()].concat());
    let signatures = obj(&[
        ("generation", null(s())),
        ("created_at", null(s())),
        ("providers", arr(provider_rules)),
        // Since report schema 0.7.
        ("?not_used", arr(r("not_used"))),
        ("?warnings", arr(r("provider_warning"))),
        ("?provider_states", arr(r("provider_state"))),
        ("?excluded_providers", arr(r("excluded_provider"))),
    ]);
    let by_class = FindingClass::OTHER.map(|c| (c.name(), obj(&[("files", u()), ("findings", u())])));
    let counts = obj(&[
        ("files_discovered", u()),
        ("files_scanned", u()),
        ("files_skipped", u()),
        ("files_incomplete", u()),
        ("files_error", u()),
        ("files_detected", u()),
        // Since 0.7. Null = not known (the PHP analysis was off).
        ("?files_suspicious", null(u())),
        ("?files_test", u()),
        ("files_cache_hit", u()),
        ("files_hash_reevaluated", u()),
        ("findings", u()),
        // Since 0.7: never part of the numbers above.
        ("?other_findings", obj(&[("files", u()), ("findings", u()), ("by_class", obj(&by_class))])),
        ("detections_by_provider", map(u())),
        // Since 0.3.0: every file is in exactly one of them. Null: the PHP analysis was off.
        (
            "?detection_status",
            obj(&[
                ("detected", u()),
                ("suspicious", null(u())),
                ("?test_file", u()),
                ("no_detection", u()),
                ("not_scanned", u()),
                ("error", u()),
            ]),
        ),
        ("by_verdict", map(u())),
        ("by_coverage", map(u())),
        ("by_reason", map(u())),
        // Since report schema 0.4 (every key of the fixed reason set); optional so that
        // persisted 0.3 reports still validate.
        // The reasons added by 0.7 are optional for the same reason.
        ("?incomplete_by_reason", obj(&incomplete_keys().iter().map(|k| (k.as_str(), u())).collect::<Vec<_>>())),
    ]);
    let scan_metrics = obj(&[
        ("corpus_bytes", u()),
        ("bytes_read", u()),
        ("bytes_not_read", u()),
        ("bytes_inspected_hash", u()),
        ("bytes_inspected_pattern", u()),
        ("bytes_inspected_yara", u()),
        ("bytes_hole_zeros", u()),
        ("load_ms", u()),
        ("scan_ms", u()),
        ("wall_ms", u()),
        ("cpu_time_ms", null(u())),
        ("peak_rss_bytes", null(u())),
        ("files_scanned_per_sec", num()),
        ("effective_mib_per_sec", num()),
        ("read_mib_per_sec", num()),
    ]);
    let file_result = obj(&[
        ("path", s()),
        ("?path_lossy", c(true)),
        // Since 0.6.
        ("?path_hex", s()),
        ("size", u()),
        ("disposition", en(&["SCANNED", "SKIPPED", "ERROR"])),
        ("verdict", r("verdict")),
        ("coverage", r("coverage")),
        ("?reasons", arr(r("reason"))),
        ("?findings", arr(r("finding"))),
        // Since 0.7: matches of rules that are not for malware.
        ("?other_findings", arr(r("finding"))),
        // Since 0.7: strong findings of the PHP analysis.
        ("?suspicious", arr(r("suspicion"))),
        ("?test_file", r("test_file")),
        ("?cache", en(&["hit", "hash_reevaluated"])),
        // Since 0.6, detected (since 0.7 also suspicious) files only. Null = not known (never guessed).
        ("?owner", r("owner")),
        ("?modified_at", null(s())),
        ("?sha256", null(r("sha256"))),
    ]);
    let path_name = || vec![("path", s()), ("?path_hex", s())];
    let physical_copy = obj(&[
        ("paths", arr(obj(&path_name()))),
        ("paths_omitted", u()),
        ("device", s()),
        ("inode", u()),
        ("allocated_bytes", u()),
        ("sparse", b()),
        ("may_share_extents", b()),
        ("links_elsewhere", u()),
    ]);
    let causes =
        ["changed_during_scan", "permission_denied", "io_error", "sparse_hole_budget", "interrupted", "deadline", "peer_unresolved"];
    let duplicates = obj(&[
        ("algorithm", c("sha256")),
        ("min_size", u()),
        ("complete", b()),
        ("files_compared", u()),
        ("files_empty", u()),
        ("files_below_min_size", u()),
        ("objects_not_examined", u()),
        ("size_groups", obj(&[("examined", u()), ("confirmed", u()), ("distinct", u()), ("unresolved", u())])),
        ("groups_total", u()),
        ("redundant_copies", u()),
        // Since 0.7.
        ("?groups_in_several_sites", u()),
        ("?groups_to_review", u()),
        ("recoverable_bytes", u()),
        ("groups_sharing_unknown", u()),
        ("bytes_to_verify", u()),
        ("hardlinks_total", u()),
        (
            "reads",
            obj(&[("digests_from_scan", u()), ("partial_reads", u()), ("partial_bytes", u()), ("full_reads", u()), ("full_bytes", u())]),
        ),
        (
            "groups",
            arr(obj(&[
                ("sha256", s()),
                ("size", u()),
                ("recoverable_bytes", null(u())),
                ("physical_sharing_unknown", b()),
                // Since 0.7.
                ("?copies_detected", u()),
                ("?copies_suspicious", u()),
                ("?sites_total", u()),
                ("?sites", arr(merge(obj(&path_name()), obj(&[("rule", en(sites::RULES)), ("copies", u())])))),
                ("copies", arr(r("physical_copy"))),
                ("copies_omitted", u()),
            ])),
        ),
        ("groups_omitted", u()),
        (
            "unresolved",
            arr(obj(&[
                ("size", u()),
                ("inodes", u()),
                ("bytes_to_verify", u()),
                ("members", arr(merge(obj(&path_name()), obj(&[("cause", en(&causes))])))),
                ("members_omitted", u()),
            ])),
        ),
        ("unresolved_omitted", u()),
        ("hardlinks", arr(r("physical_copy"))),
        ("hardlinks_omitted", u()),
    ]);
    let applications: Vec<&str> = cms::layout::APPLICATIONS.iter().map(|(_, id, _)| *id).collect();
    let integrity: Vec<&str> = cms::INTEGRITY.iter().map(|(_, name)| *name).collect();
    let detection: Vec<&str> = cms::DETECTION.iter().map(|(_, name)| *name).collect();
    let gaps: Vec<&str> = cms::GAPS.iter().map(|(_, name)| *name).collect();
    let cms_causes: Vec<&str> = cms::CAUSES.iter().map(|(_, name)| *name).collect();
    let hash = || en(&["md5", "sha256"]);
    let cms_totals =
        || obj(&["files_verified", "files_modified", "files_missing", "files_unexpected", "files_unverifiable"].map(|k| (k, u())));
    let cms_reference = merge(
        obj(&path_name()),
        obj(&[
            ("status", en(&["used", "not_needed", "unusable"])),
            ("?kind", en(&["directory", "checksum_list"])),
            ("?application", en(&applications)),
            ("?version", s()),
            ("?language", s()),
            ("?hash", hash()),
            ("?note", s()),
        ]),
    );
    let remarks: Vec<&str> = cms::layout::REMARKS.iter().map(|(_, name)| *name).collect();
    let cms_file = || {
        let state = obj(&[
            ("integrity", en(&integrity)),
            ("?detection", en(&detection)),
            ("?remark", en(&remarks)),
            ("?title", s()),
            ("?version", s()),
            ("?reason", en(&cms_causes)),
        ]);
        arr(merge(obj(&path_name()), state))
    };
    let php_directory = merge(
        obj(&path_name()),
        obj(&[("files", u()), ("php_files", u()), ("?packages", u()), ("detected", u()), ("suspicious", u()), ("examples", cms_file())]),
    );
    let unassigned_php = obj(&[
        ("complete", b()),
        ("php_files", u()),
        ("detected", u()),
        ("suspicious", u()),
        ("web_root", cms_file()),
        ("web_root_total", u()),
        ("wp_content", cms_file()),
        ("wp_content_total", u()),
        ("must_use_plugins", cms_file()),
        ("must_use_plugins_total", u()),
        ("directories", arr(php_directory)),
        ("directories_total", u()),
        ("php_verified", u()),
        ("php_without_code", u()),
        ("php_in_observed_places", u()),
        ("php_in_packages", u()),
        ("other_applications", u()),
        ("not_examined", u()),
    ]);
    let php_not_compared = obj(&[
        ("php_files", u()),
        ("detected", u()),
        ("suspicious", u()),
        ("examples", cms_file()),
        ("typical_files", u()),
        ("typical_files_found", u()),
        ("few_typical_files", b()),
    ]);
    let kinds: Vec<&str> = cms::layout::PACKAGE_KINDS.iter().map(|(_, name)| *name).collect();
    let sources: Vec<&str> = cms::packages::SOURCES.iter().map(|(_, name)| *name).collect();
    let package = merge(
        merge(obj(&path_name()), cms_totals()),
        obj(&[
            ("kind", en(&kinds)),
            ("?title", s()),
            ("?version", s()),
            ("integrity", en(&integrity)),
            ("?integrity_gap", en(&gaps)),
            ("?reason", s()),
            ("?reference", merge(obj(&path_name()), obj(&[("source", en(&sources))]))),
            ("?hash", hash()),
            ("?name_in_publisher_list", b()),
            ("files", u()),
            ("php_files", u()),
            ("detected", u()),
            ("suspicious", u()),
            ("verified_to_review_total", u()),
            ("verified_to_review", cms_file()),
            ("modified", cms_file()),
            ("missing", cms_file()),
            ("unexpected", cms_file()),
            ("unverifiable", cms_file()),
        ]),
    );
    let packages = obj(&[("found", u()), ("verified", u()), ("modified", u()), ("unverifiable", u()), ("listed", arr(package))]);
    let publisher_names = obj(&[("kind", en(&kinds)), ("date", s()), ("names", u()), ("age_days", u()), ("old", b())]);
    let cms_application = merge(
        merge(obj(&path_name()), cms_totals()),
        obj(&[
            ("application", en(&applications)),
            ("?version", s()),
            ("?language", s()),
            ("integrity", en(&integrity)),
            ("?integrity_gap", en(&gaps)),
            ("?reason", s()),
            ("?reference", obj(&path_name())),
            ("?probable_cause", s()),
            ("?hash", hash()),
            ("verified_to_review_total", u()),
            ("verified_to_review", cms_file()),
            ("modified", cms_file()),
            ("missing", cms_file()),
            ("unexpected", cms_file()),
            ("unverifiable", cms_file()),
            ("?unassigned_php", unassigned_php),
            ("?php_not_compared", php_not_compared),
            ("?packages", packages),
        ]),
    );
    let cms_integrity = merge(
        cms_totals(),
        obj(&[
            ("note", s()),
            ("complete", b()),
            ("references", arr(cms_reference)),
            ("?store", obj(&path_name())),
            ("publisher_names", arr(publisher_names)),
            ("applications_found", u()),
            ("applications_verified", u()),
            ("applications_modified", u()),
            ("applications_unverifiable", u()),
            ("applications_incomplete", u()),
            ("applications_without_reference", u()),
            ("applications_not_compared", u()),
            ("unassigned_php_files", u()),
            ("php_files_not_compared", u()),
            ("packages_found", u()),
            ("packages_verified", u()),
            ("packages_modified", u()),
            ("packages_unverifiable", u()),
            ("files_read", u()),
            ("bytes_read", u()),
            ("applications", arr(cms_application)),
            ("applications_omitted", u()),
        ]),
    );
    let codes: Vec<&str> = CODES.iter().map(|(_, name)| *name).collect();
    let observations = obj(&[
        ("note", s()),
        ("complete", b()),
        ("files_examined", u()),
        ("files_reused_from_cache", u()),
        ("files_not_fully_read", u()),
        ("compiled_templates", u()),
        ("files_observed", u()),
        ("counts", obj(&codes.iter().map(|c| (*c, u())).collect::<Vec<_>>())),
        (
            "files",
            arr(merge(
                obj(&path_name()),
                obj(&[
                    ("observations", arr(obj(&[("code", en(&codes)), ("reason", s())]))),
                    ("detected", b()),
                    ("detected_in_same_directory", b()),
                ]),
            )),
        ),
        ("files_omitted", u()),
        (
            "same_content",
            arr(obj(&[
                ("reason", s()),
                ("files", u()),
                ("sites", u()),
                ("examples", arr(merge(obj(&path_name()), obj(&[("site", s()), ("files", u())])))),
                ("sites_omitted", u()),
            ])),
        ),
        ("same_content_omitted", u()),
        ("files_not_compared", u()),
        ("detections_not_compared", u()),
    ]);
    let provider_status_fields = vec![
        ("id", s()),
        ("name", s()),
        ("category", s()),
        ("license_model", s()),
        ("acquisition_method", s()),
        ("?provider_tool", s()),
        ("formats_supported", arr(s())),
        ("formats_deferred", arr(s())),
        ("formats_unknown", arr(s())),
        ("enabled", b()),
        ("authorization_status", s()),
        ("authorization_reference", s()),
        ("local_compilation_permitted", b()),
        ("credential", s()),
        ("exclusion_scope", en(&["provider", "global"])),
        ("eligible", b()),
        ("blocked_by", arr(s())),
        ("state", en(&states().chain(["eligible", "expired_permitted"]).collect::<Vec<_>>())),
        ("authorization_expires", null(s())),
        ("expiry_policy", s()),
        ("warnings", arr(obj(&[("state", warning_state()), ("text", s())]))),
        ("commercial", b()),
        // The authorization has ended and the terms demand that the data is deleted.
        ("deletion_required", b()),
        // The files that the provider definition names, and other files that the administrator selected.
        // The class of a file is null when the definition does not name it.
        (
            "?databases",
            arr(obj(&[
                ("file", s()),
                ("category", null(en(crate::feeds::databases::CATEGORIES))),
                ("applies_to", null(en(crate::feeds::databases::APPLIES_TO))),
                ("default", null(b())),
                ("about", null(s())),
                ("selected", b()),
                ("supported", b()),
            ])),
        ),
    ];
    let provider_status = obj(&[provider_status_fields, provider_states().to_vec()].concat());
    let ni = || null(int());
    let scan_row = obj(&[
        ("id", s()),
        ("started_at", s()),
        ("started_unix", int()),
        ("completed_at", null(s())),
        ("status", en(&["running", "complete", "interrupted", "failed"])),
        ("generation", null(s())),
        ("mode", r("mode")),
        ("roots", arr(s())),
        ("result", null(en(RESULTS))),
        ("exit_code", ni()),
        ("failure_reason", null(s())),
        ("files_discovered", ni()),
        ("files_scanned", ni()),
        ("files_cache_hit", ni()),
        ("files_hash_reevaluated", ni()),
        ("files_incomplete", ni()),
        ("files_detected", ni()),
        // Null = not known: an older record, or a scan without the PHP analysis.
        ("files_suspicious", ni()),
        // Null = not known: an older record.
        ("files_other_findings", ni()),
        ("files_test", ni()),
        ("findings", ni()),
        ("corpus_bytes", ni()),
        ("bytes_read", ni()),
        ("load_ms", ni()),
        ("scan_ms", ni()),
        ("wall_ms", ni()),
        ("cpu_ms", ni()),
        ("peak_rss_bytes", ni()),
        ("report_path", null(s())),
    ]);
    // Schema-migration state of the state database (ADR-059 rev.), read without writing.
    let migration_state = obj(&[
        ("state", en(&["CURRENT", "MIGRATION_PENDING", "MIGRATION_FAILED", "UNSUPPORTED_NEWER", "NO_DATABASE", "UNREADABLE"])),
        ("schema_version", null(int())),
        ("supported_schema_version", int()),
        ("status_file", s()),
        (
            "last",
            null(obj(&[
                ("state", en(&["MIGRATED", "MIGRATION_FAILED"])),
                ("from", int()),
                ("to", int()),
                ("at", s()),
                ("engine_version", s()),
                ("backup", null(s())),
                ("reason", null(s())),
            ])),
        ),
        ("error", null(s())),
    ]);
    let db_info = obj(&[
        ("path", s()),
        ("schema_version", int()),
        ("supported_schema_version", int()),
        ("size_bytes", u()),
        ("scans", u()),
        ("cache_entries", u()),
        ("audit_events", u()),
    ]);
    let option = obj(&[
        ("name", s()),
        ("long", null(s())),
        ("positional", b()),
        ("required", b()),
        ("global", b()),
        ("help", null(s())),
        ("values", arr(s())),
    ]);
    let command = obj(&[
        ("name", s()),
        ("path", s()),
        ("about", null(s())),
        ("options", arr(r("option"))),
        ("?subcommands", arr(r("command"))),
        ("?status", en(&["implemented", "partial", "planned", "undeclared"])),
        ("?phase", s()),
    ]);
    vec![
        (
            "build",
            obj(&[
                ("engine_version", s()),
                ("arch", s()),
                ("libc", en(&["gnu", "musl"])),
                ("yara_mode", en(&["pulley", "jit", "disabled"])),
            ]),
        ),
        ("mode", en(&["system", "user", "portable"])),
        // A scan with --rules reads a rule directory and no installation.
        ("scan_mode", en(&["system", "user", "portable", "rules-dir"])),
        ("result", en(RESULTS)),
        ("verdict", en(&["DETECTED", "SUSPICIOUS", "TEST_FILE", "NO_MATCH", "NOT_EVALUATED"])),
        ("coverage", en(&["COMPLETE", "PARTIAL", "NOT_SCANNED", "NOT_UNPACKED"])),
        ("verdict_text", s()),
        // Scans that did not start (DEFERRED), for directories that no later scan has covered.
        (
            "postponed_scans",
            obj(&[("times", u()), ("first", s()), ("last", s()), ("reason", s()), ("running_scan", null(s())), ("roots", arr(s()))]),
        ),
        ("test_file", obj(&[("name", c("EICAR")), ("?recognised_by", arr(r("finding")))])),
        // File coverage of a whole scan, independent of its result.
        ("file_coverage", en(&["COMPLETE", "PARTIAL", "UNKNOWN"])),
        ("summary", summary),
        ("signatures", signatures),
        ("group_totals", group),
        ("coverage_totals", totals),
        ("anchor_quality", anchor_quality),
        ("load_timings", obj(&[("parse_ms", u()), ("ac_build_ms", u()), ("yara_compile_ms", u())])),
        ("exclusion_summary", exclusion_summary),
        ("exclusion_report", exclusion_report),
        ("suppression", suppression),
        ("excluded_provider", obj(&[("provider", s()), ("reasons", arr(s()))])),
        (
            "included_rules",
            obj(&[
                // Null: no active generation, or it does not record its set.
                (
                    "in_use",
                    null(obj(&[
                        ("version", s()),
                        ("date", s()),
                        ("age_days", null(u())),
                        ("origin", en(&["program", "package", "download"])),
                        // "verified" only if the signature was checked in this run.
                        ("signature", en(&["verified", "program_package", "revoked", "not_checked"])),
                        ("signed_by", null(s())),
                        ("detail", null(s())),
                        // Empty: the list of the set names no sources.
                        (
                            "sources",
                            arr(obj(&[
                                ("provider", s()),
                                ("revision", s()),
                                ("data_date", s()),
                                ("licence", s()),
                                ("rules", u()),
                                ("since", s()),
                                ("checked_at", s()),
                                ("checked_days", null(u())),
                                ("valid_until", s()),
                                ("state", en(&["checked", "check_overdue", "withdrawn", "unknown"])),
                                ("reason", null(s())),
                            ])),
                        ),
                    ])),
                ),
                ("program_package", null(s())),
                // state: "older", "not_compiled", or why the set was refused.
                ("not_used", arr(obj(&[("origin", en(&["package", "download"])), ("version", null(s())), ("state", s()), ("text", s())]))),
                ("warnings", arr(s())),
            ]),
        ),
        ("provider_without_rules", obj(&[("provider", s()), ("rules_before", u()), ("rules_after", u()), ("snapshot", null(s()))])),
        ("not_used", not_used),
        ("provider_warning", provider_warning),
        ("provider_state", provider_state),
        ("rule_summary", rule_summary),
        ("reason", reason),
        ("scope_coverage", scope_coverage),
        ("detection_coverage", detection_coverage),
        ("rule_coverage", rule_coverage),
        (
            "finding",
            obj(&[
                ("engine", en(&["hash", "pattern", "yara"])),
                ("rule_id", s()),
                ("rule_name", s()),
                ("source", s()),
                ("provider", s()),
                ("?author", s()),
                // As declared by the rule itself; absent when it declares none.
                (
                    "?rule_metadata",
                    json!({ "type": "object", "properties": RULE_METADATA_KEYS.iter().map(|k| (k.to_string(), s())).collect::<Map<_, _>>(), "additionalProperties": false }),
                ),
                // Since 0.6: only if the rule matched a normalised view of the content.
                ("?content_view", en(&["normalized_text", "normalized_html"])),
                // Since 0.7: only in `other_findings`. Absent: malware.
                ("?class", en(&FindingClass::OTHER.map(FindingClass::name))),
            ]),
        ),
        (
            "suspicion",
            obj(&[
                ("evidence", en(&["php_data_flow"])),
                (
                    "structure",
                    en(&STRUCTURES.iter().filter(|(x, ..)| x.level() == Level::Suspicious).map(|(_, name, _)| *name).collect::<Vec<_>>()),
                ),
                ("line", u()),
                ("?source_line", u()),
                ("reason", s()),
            ]),
        ),
        ("overview", overview),
        ("comparison", comparison),
        ("detection_groups", detection_groups),
        ("owner", obj(&[("uid", u()), ("gid", u()), ("user", null(s()))])),
        ("sha256", s()),
        ("file_result", file_result),
        ("physical_copy", physical_copy),
        ("cms_integrity", cms_integrity),
        ("baseline_integrity", baseline_integrity()),
        ("baseline_view", baseline_view()),
        ("duplicates", duplicates),
        ("observations", observations),
        ("php_analysis", php_analysis()),
        ("counts", counts),
        ("scan_metrics", scan_metrics),
        ("check", obj(&[("check", s()), ("level", en(CHECK_LEVELS)), ("category", en(&["operational", "security"])), ("detail", s())])),
        (
            "checks_result",
            obj(&[
                ("status", en(LEVELS)),
                // `doctor` only.
                ("?state", en(&["READY", "INITIALIZATION_REQUIRED", "WARNING", "FAILURE"])),
                ("?next_step", s()),
                ("?security_status", en(&["none", "findings"])),
                // Checks that could not be decided, whatever `status` says.
                ("completeness", obj(&[("complete", b()), ("undecided", arr(obj(&[("check", s()), ("reason", s())])))])),
                // What this run verified: a bounded run never implies a full verification.
                (
                    "?verification",
                    obj(&[
                        ("mode", en(&["bounded", "full"])),
                        ("generation_digests_verified", b()),
                        ("database_integrity_checked", b()),
                        ("note", s()),
                        ("last_full", null(last_full())),
                    ]),
                ),
                // Incomplete reasons of the latest completed scan against the previous comparable
                // scan (same roots and scan policy); `report health` only.
                (
                    "?incomplete",
                    obj(&[
                        ("scan_id", s()),
                        ("files_incomplete", int()),
                        ("by_reason", null(map(u()))),
                        ("previous_scan_id", null(s())),
                        ("previous_by_reason", null(map(u()))),
                        // PREVIOUS_SCAN, or NO_BASELINE: no earlier completed scan of the same roots
                        // and scan policy (first scan, or the policy changed); nothing is compared.
                        ("baseline", en(&["PREVIOUS_SCAN", "NO_BASELINE"])),
                        ("increases", arr(obj(&[("reason", en(INCOMPLETE_REASONS)), ("previous", u()), ("current", u())]))),
                    ]),
                ),
                // Schema-migration state; `report health` and `doctor` only.
                ("?migration", r("migration_state")),
                ("checks", arr(r("check"))),
            ]),
        ),
        ("provider_status", provider_status),
        ("scan_row", scan_row),
        ("db_info", db_info),
        ("migration_state", migration_state),
        ("option", option),
        ("command", command),
        // Source coverage of one rule file (signatures module; open: diagnostic detail).
        ("source_coverage", open(&[("provider", s()), ("source", s()), ("format", s()), ("physical_lines", u()), ("original_bytes", u())])),
    ]
}

/// One output schema: file name, command(s), version and the root schema body.
pub(crate) struct OutputSchema {
    pub name: &'static str,
    pub commands: &'static str,
    pub version: String,
    pub body: Value,
}

fn sch(name: &'static str, commands: &'static str, version: impl ToString, body: Value) -> OutputSchema {
    OutputSchema { name, commands, version: version.to_string(), body }
}

/// Every JSON output of the CLI.
pub(crate) fn all() -> Vec<OutputSchema> {
    let rv = REPORT_SCHEMA_VERSION;
    let cv = CLI_OUTPUT_SCHEMA_VERSION;
    let scan_report = obj(&[
        ("schema_version", c(rv)),
        ("scan_id", s()),
        ("build", r("build")),
        ("started_at", s()),
        ("completed_at", s()),
        ("roots", arr(s())),
        ("?roots_given", arr(s())),
        ("?missing_paths", arr(s())),
        ("?postponed_scans", r("postponed_scans")),
        // At most ten paths.
        ("?fuse_entered", obj(&[("file_systems", u()), ("paths", arr(s()))])),
        (
            "options",
            obj(&[
                ("workers", u()),
                ("max_body_size", u()),
                ("yara_timeout_s", u()),
                ("cross_mounts", b()),
                ("sparse_hole_base", json!({ "anyOf": [u(), c("unlimited")] })),
                ("sparse_hole_factor", u()),
                ("profile", s()),
                ("mode", null(r("scan_mode"))),
                ("generation", null(s())),
                ("incremental", b()),
                ("full", b()),
                // Since 0.7.
                ("?php_analysis", b()),
            ]),
        ),
        ("rules", r("rule_summary")),
        ("counts", r("counts")),
        ("metrics", r("scan_metrics")),
        ("complete", b()),
        ("result", r("result")),
        // The process exit code: 5 = only with --fail-on-change; 4 = no file to review and the result could not be recorded.
        ("exit_code", json!({ "enum": [0, 1, 2, 4, 5] })),
        ("files", arr(r("file_result"))),
        ("?state_unavailable", obj(&[("reason", s())])),
        // `reason` since 0.7.
        ("?interrupted", obj(&[("code", u()), ("?reason", en(&["cancelled", "deadline", "memory_abort", "pause_bound", "disk_floor"]))])),
        // Since 0.7.
        ("?resources", resources()),
        // Since 0.7, only with `baseline create` and `scan --baseline`.
        ("?baseline_integrity", r("baseline_integrity")),
        // Since 0.7, only with `scan --cms-reference`.
        ("?cms_integrity", r("cms_integrity")),
        // Since 0.6, only with `scan --duplicates`.
        ("?duplicates", r("duplicates")),
        (
            "?previous_detections",
            obj(&[
                ("previous_scan_id", s()),
                ("not_verified", arr(obj(&[("path", s()), ("?path_hex", s()), ("reason", en(compare::NOT_VERIFIED_REASONS))]))),
                ("omitted", u()),
            ]),
        ),
        // Since 0.7, only with `scan --observations`.
        ("?observations", r("observations")),
        // Since 0.7; absent with `scan --no-php-analysis`.
        ("?php_analysis", r("php_analysis")),
        // Since 0.3; optional so that persisted 0.2-p2 reports still validate.
        ("?scope_coverage", r("scope_coverage")),
        ("?detection_coverage", r("detection_coverage")),
        ("?rule_coverage", r("rule_coverage")),
        // Since 0.5; optional like the blocks above.
        ("?summary", r("summary")),
        ("?signatures", r("signatures")),
        // Since 0.6.
        ("?overview", r("overview")),
        ("?detection_groups", r("detection_groups")),
    ]);
    let id_verdict =
        || vec![("scan_id", s()), ("result", r("result")), ("verdict", r("verdict_text")), ("file_coverage", r("file_coverage"))];
    let review_file = || {
        obj(&[
            ("path", s()),
            // Null = not computed for this file (see the scan report).
            ("sha256", null(r("sha256"))),
            ("size", null(u())),
            ("owner", null(r("owner"))),
            ("modified_at", null(s())),
            ("coverage", r("coverage")),
            ("findings", arr(r("finding"))),
            ("other_findings", arr(r("finding"))),
            ("suspicious", arr(r("suspicion"))),
        ])
    };
    let with = |mut base: Vec<(&'static str, Value)>, more: Vec<(&'static str, Value)>| {
        base.extend(more);
        obj(&base)
    };
    vec![
        sch("scan-report", "scan --format json; report show", rv, scan_report),
        sch(
            "rules-coverage",
            "rules coverage",
            rv,
            obj(&[
                ("schema_version", c(rv)),
                ("build", r("build")),
                ("summary", r("rule_summary")),
                (
                    "coverage",
                    obj(&[
                        ("sources", arr(r("source_coverage"))),
                        ("by_provider", map(r("group_totals"))),
                        ("by_format", map(r("group_totals"))),
                        ("ignored_files", arr(s())),
                        ("exclusions", r("exclusion_report")),
                        ("totals", r("coverage_totals")),
                        ("reconciled", b()),
                    ]),
                ),
                ("peak_rss_bytes", null(u())),
            ]),
        ),
        sch(
            "report-latest",
            "report latest --json",
            rv,
            obj(&[
                ("scan_id", s()),
                ("started_at", s()),
                ("completed_at", s()),
                ("generation", null(s())),
                ("roots", arr(s())),
                ("result", r("result")),
                ("verdict", r("verdict_text")),
                ("file_coverage", r("file_coverage")),
                ("exit_code", int()),
                ("counts", r("counts")),
                ("overview", r("overview")),
                ("detection_groups", r("detection_groups")),
                ("comparison", r("comparison")),
            ]),
        ),
        sch("report-list", "report list --json", rv, obj(&[("scans", arr(r("scan_row")))])),
        sch(
            "report-detections",
            "report detections --json",
            rv,
            with(
                id_verdict(),
                vec![
                    ("files_detected", u()),
                    ("files_suspicious", null(u())),
                    // Null: a report of an older version.
                    ("files_test", null(u())),
                    ("test_files", arr(obj(&[("path", s()), ("test_file", r("test_file"))]))),
                    ("detections_by_provider", map(u())),
                    ("detection_groups", r("detection_groups")),
                    ("files", arr(review_file())),
                    // Strong finding of the PHP analysis and no rule match; never part of `files`.
                    ("suspicious_files", arr(review_file())),
                    // Only for a scan without a report: what it had saved while it ran. `damaged`: rows that are not shown.
                    ("?saved_findings", obj(&[("scan_status", s()), ("damaged", u())])),
                    // Files with other findings, also those that are in one of the lists above. Null = the report
                    // does not tell them from detections.
                    ("files_other_findings", null(u())),
                    ("other_files", arr(review_file())),
                ],
            ),
        ),
        sch("report-compare", "report compare --json", rv, with(id_verdict(), vec![("comparison", r("comparison"))])),
        sch(
            "report-coverage",
            "report coverage --json",
            rv,
            with(
                id_verdict(),
                vec![
                    ("complete", b()),
                    ("files_discovered", u()),
                    ("files_incomplete", u()),
                    ("files_error", u()),
                    ("files_skipped", u()),
                    ("by_coverage", map(u())),
                    ("by_reason", map(u())),
                    ("rules", merge(obj(&[("reconciled", b())]), r_inline_totals())),
                    (
                        "files",
                        arr(obj(&[
                            ("path", s()),
                            ("coverage", r("coverage")),
                            ("disposition", en(&["SCANNED", "SKIPPED", "ERROR"])),
                            ("reasons", null(arr(r("reason")))),
                        ])),
                    ),
                ],
            ),
        ),
        sch(
            "report-performance",
            "report performance --json",
            rv,
            obj(&[
                ("scan_id", s()),
                ("workers", u()),
                ("incremental", b()),
                ("files_discovered", u()),
                ("files_cache_hit", u()),
                ("files_hash_reevaluated", u()),
                ("metrics", r("scan_metrics")),
                (
                    "rules",
                    obj(&[("unique_body_signatures", u()), ("unique_anchors", u()), ("unique_hashes", u()), ("load", r("load_timings"))]),
                ),
            ]),
        ),
        sch(
            "report-feeds",
            "report feeds --json",
            rv,
            obj(&[
                ("generation", s()),
                ("created_at", s()),
                ("engine_version", s()),
                ("program_version", s()),
                // false: another version compiled the generation and counted its rules.
                ("compiled_by_this_version", b()),
                ("by_provider", null(map(r("group_totals")))),
                ("exclusions", null(r("exclusion_report"))),
                ("excluded_providers", arr(r("excluded_provider"))),
                ("global_exclusion_providers", arr(s())),
                ("sources", arr(obj(&[("provider", s()), ("format", s()), ("path", s()), ("size", u()), ("sha256", s())]))),
                ("load_peak_rss_bytes", u()),
                ("registry", arr(r("provider_status"))),
                ("not_used", arr(r("not_used"))),
                ("warnings", arr(r("provider_warning"))),
            ]),
        ),
        sch("report-health", "report health --json", rv, r("checks_result")),
        sch(
            "stats",
            "stats --json",
            rv,
            obj(&[
                ("window_days", u()),
                (
                    "scans",
                    obj(&[
                        ("total", u()),
                        ("complete", u()),
                        ("interrupted", u()),
                        ("running", u()),
                        ("failed", u()),
                        ("clean", u()),
                        ("detected", u()),
                        ("suspicious", u()),
                        ("test_file", u()),
                        ("incomplete", u()),
                    ]),
                ),
                ("jobs", obj(&[("completed", u()), ("interrupted", u()), ("failed", u()), ("running", u())])),
                (
                    "security_results",
                    obj(&[("clean", u()), ("detected", u()), ("suspicious", u()), ("test_file", u()), ("incomplete", u())]),
                ),
                ("file_coverage", obj(&[("complete", u()), ("partial", u()), ("unknown", u())])),
                (
                    "files",
                    obj(&[
                        ("discovered", int()),
                        ("cache_hit", int()),
                        ("hash_reevaluated", int()),
                        ("incomplete", int()),
                        ("detected", int()),
                        // Null = no scan of the window has this number.
                        ("suspicious", null(int())),
                        ("scans_without_suspicious_count", u()),
                        ("test_files", int()),
                        ("cache_hit_ratio", num()),
                    ]),
                ),
                ("bytes_read", int()),
                ("wall_ms", obj(&[("p50", null(int())), ("p95", null(int())), ("max", null(int()))])),
                ("peak_rss_bytes_max", null(int())),
                // Keys are the monotonic counter names (ADR-046); the set grows with the metrics registry.
                ("cumulative_counters", map(int())),
                ("note", s()),
            ]),
        ),
        sch(
            "status",
            "status --json",
            cv,
            obj(&[
                ("mode", r("mode")),
                ("version", s()),
                ("active_generation", null(s())),
                ("not_used", arr(r("not_used"))),
                ("warnings", arr(r("provider_warning"))),
                ("state_database", null(s())),
                ("migration", r("migration_state")),
                ("last_scan", null(obj(&[("id", s()), ("status", s()), ("result", null(r("result"))), ("started_at", s())]))),
                (
                    "last_completed_scan",
                    null(obj(&[
                        ("id", s()),
                        ("result", null(r("result"))),
                        ("verdict", r("verdict_text")),
                        ("file_coverage", r("file_coverage")),
                        ("completed_at", null(s())),
                        // Null: a record of an older version.
                        ("files_other_findings", null(int())),
                        ("files_scanned", null(int())),
                        ("files_detected", null(int())),
                        ("files_test", null(int())),
                    ])),
                ),
                ("postponed_scans", null(r("postponed_scans"))),
                // What a query could not answer. The field for it is then null, which is not "none".
                (
                    "not_known",
                    arr(obj(&[
                        (
                            "what",
                            en(&[
                                "scan_history",
                                "last_scan",
                                "last_completed_scan",
                                "early_findings",
                                "postponed_scans",
                                "last_maintenance",
                            ]),
                        ),
                        ("reason", s()),
                    ])),
                ),
                ("waiting_updates", arr(waiting_update())),
                // Null for the timer: this installation has none.
                ("maintenance", obj(&[("timer", null(b())), ("last_run", null(s()))])),
                ("metrics_dir", s()),
                // The checks of `doctor` without those of the scans: the worst level per check.
                (
                    "installation",
                    obj(&[
                        ("state", en(&["READY", "INITIALIZATION_REQUIRED", "WARNING", "FAILURE"])),
                        ("checks", map(en(&["ok", "info", "warn", "fail"]))),
                    ]),
                ),
                ("included_rules", r("included_rules")),
                // Null without an active generation, or when its manifest cannot be read.
                (
                    "rules",
                    null(obj(&[
                        ("generation", s()),
                        ("prepared_at", s()),
                        ("compiled_by_this_version", b()),
                        (
                            "providers",
                            arr(obj(&[
                                ("provider", s()),
                                ("source", en(&["included", "imported", "own", "unknown"])),
                                ("data_date", null(s())),
                                ("imported_at", null(s())),
                                ("received", u()),
                                ("active", u()),
                                ("suppressed", u()),
                                ("unsupported", u()),
                                ("invalid", u()),
                            ])),
                        ),
                        ("received", u()),
                        ("active", u()),
                        ("suppressed", u()),
                        ("unsupported", u()),
                        ("invalid", u()),
                    ])),
                ),
                ("full_verification", json!({ "anyOf": [c("NOT_PERFORMED"), last_full()] })),
                ("next_step", s()),
            ]),
        ),
        sch("doctor", "doctor --json", cv, r("checks_result")),
        sch(
            "selftest",
            "selftest --json",
            cv,
            obj(&[
                ("result", en(&["PASSED", "FAILED", "NOT_RUN"])),
                ("engine", en(&["PASSED", "FAILED", "NOT_RUN"])),
                (
                    "steps",
                    arr(obj(&[("step", en(imvscan::selftest::STEPS)), ("status", en(&["PASSED", "FAILED", "NOT_RUN"])), ("detail", s())])),
                ),
                (
                    "installed_rules",
                    obj(&[
                        ("status", en(&["ACTIVE", "NOT_PREPARED", "FAILED", "NOT_CHECKED"])),
                        ("generation", null(s())),
                        ("rules_active", null(u())),
                        ("detail", s()),
                    ]),
                ),
                ("interrupted", b()),
                ("exit_code", int()),
                ("meaning", s()),
            ]),
        ),
        sch(
            "paths",
            "paths",
            cv,
            obj(&[
                ("mode", r("mode")),
                ("share_feeds", s()),
                ("share_signatures", s()),
                ("baseline_set", s()),
                ("share_rules", s()),
                ("etc_feeds", s()),
                ("secrets", s()),
                ("rules_d", s()),
                ("feeds_state", s()),
                ("signatures", s()),
                ("rule_sets", s()),
                ("locks", s()),
                ("defaults_file", s()),
                ("config_file", s()),
                ("conf_d", s()),
                ("db_dir", s()),
                ("reports", s()),
                ("metrics", s()),
                ("baselines", s()),
            ]),
        ),
        sch(
            "config-show",
            "config show",
            CONFIG_SCHEMA_VERSION,
            obj(&[
                ("schema_version", c(CONFIG_SCHEMA_VERSION)),
                ("mode", r("mode")),
                ("files", arr(s())),
                // Sections and keys: see config-schema / docs/reference/config.md.
                ("config", map(t("object"))),
                ("origin", map(s())),
            ]),
        ),
        sch(
            "config-validate",
            "config validate",
            CONFIG_SCHEMA_VERSION,
            json!({ "anyOf": [
                obj(&[("valid", c(true)), ("schema_version", c(CONFIG_SCHEMA_VERSION)), ("files", arr(s())), ("notices", arr(s()))]),
                obj(&[("valid", c(false)), ("error", s())]),
            ]}),
        ),
        sch(
            "config-schema",
            "config schema",
            CONFIG_SCHEMA_VERSION,
            obj(&[
                ("schema_version", c(CONFIG_SCHEMA_VERSION)),
                ("precedence", arr(s())),
                (
                    "keys",
                    arr(obj(&[
                        ("key", s()),
                        ("type", s()),
                        ("?range", json!({ "type": "array", "items": { "type": "integer" } })),
                        ("default", json!({})),
                        ("cli", null(s())),
                    ])),
                ),
            ]),
        ),
        sch(
            "db-info",
            "db info",
            cv,
            json!({ "anyOf": [
                r("db_info"),
                obj(&[("path", s()), ("exists", c(false)), ("supported_schema_version", int())]),
            ]}),
        ),
        sch("db-check", "db check", cv, obj(&[("path", s()), ("ok", b()), ("damaged", b()), ("integrity_check", arr(s()))])),
        sch(
            "db-migrate",
            "db migrate",
            cv,
            obj(&[
                ("migrated", b()),
                // Why nothing was migrated: "already current", "no state database" (--if-needed),
                // "created at the current schema".
                ("?reason", s()),
                ("?path", s()),
                ("?from", int()),
                ("?to", int()),
                ("?backup", s()),
                ("?retired_backups", arr(s())),
                ("?info", r("db_info")),
            ]),
        ),
        sch(
            "db-migrate-plan",
            "db migrate --plan",
            imvscan::state::plan::PLAN_SCHEMA_VERSION,
            obj(&[
                ("schema_version", c(imvscan::state::plan::PLAN_SCHEMA_VERSION)),
                ("database", s()),
                ("current_schema", null(int())),
                ("target_schema", int()),
                ("needed", b()),
                ("steps", arr(obj(&[("from", int()), ("to", int()), ("reversible", b()), ("rebuilds", arr(s())), ("description", s())]))),
                ("rows", map(int())),
                (
                    "preconditions",
                    null(obj(&[
                        ("database_writable", b()),
                        ("backup_dir_writable", b()),
                        ("exclusive_lock_obtainable", null(b())),
                        ("active_jobs", arr(s())),
                        ("interrupted_scans", int()),
                        ("free_bytes", int()),
                        ("required_bytes", int()),
                    ])),
                ),
                ("backup_path", null(s())),
                ("ready", b()),
                ("blocked_by", arr(s())),
            ]),
        ),
        sch(
            "metrics-json",
            "metrics show --format json",
            METRICS_SCHEMA_VERSION,
            obj(&[
                ("schema_version", c(METRICS_SCHEMA_VERSION)),
                ("generated_at", s()),
                ("state_sequence", int()),
                // (database creation time, random id): identifies the state database instance.
                ("state_epoch", arr(int())),
                (
                    "families",
                    // Family = registry definition (flattened) + samples. Open: the registry
                    // definition (src/metrics REGISTRY) is the authority for its fields.
                    arr(open(&[
                        ("name", s()),
                        ("kind", en(&["counter", "gauge"])),
                        ("unit", s()),
                        ("help", s()),
                        ("labels", arr(s())),
                        ("source", s()),
                        ("samples", arr(obj(&[("labels", map(s())), ("value", num())]))),
                    ])),
                ),
            ]),
        ),
        sch(
            "metrics-publish",
            "metrics publish",
            METRICS_SCHEMA_VERSION,
            obj(&[
                ("published", b()),
                (
                    "outcome",
                    obj(&[
                        ("status", en(&["disabled", "written", "skipped_stale"])),
                        ("?state_sequence", int()),
                        ("?published_sequence", int()),
                        ("?published_at", s()),
                    ]),
                ),
                ("state_sequence", int()),
                ("dir", s()),
            ]),
        ),
        sch(
            "metrics-validate",
            "metrics validate",
            METRICS_SCHEMA_VERSION,
            obj(&[
                ("file", null(s())),
                ("families", u()),
                // Publication high-water mark (metrics/.publish-state.json); null before the first publish.
                (
                    "published",
                    null(obj(&[
                        ("state_sequence", int()),
                        ("state_epoch", arr(int())),
                        ("generated_at", s()),
                        ("skipped_stale", u()),
                        ("last_skipped", null(open(&[]))),
                    ])),
                ),
                ("errors", arr(s())),
            ]),
        ),
        sch(
            "version",
            "version --json",
            cv,
            obj(&[
                ("name", c("imvscan")),
                ("version", s()),
                ("arch", s()),
                ("libc", en(&["gnu", "musl"])),
                ("yara_mode", en(&["pulley", "jit", "disabled"])),
                ("report_schema_version", c(REPORT_SCHEMA_VERSION)),
                ("config_schema_version", c(CONFIG_SCHEMA_VERSION)),
                ("db_schema_version", int()),
                ("metrics_schema_version", c(METRICS_SCHEMA_VERSION)),
                ("license", c("MPL-2.0")),
                ("product", c(imvscan::reporting::PRODUCT)),
                ("commit", s()),
                ("tree_identity", s()),
                ("build_state", en(&["CLEAN", "DIRTY", "UNKNOWN"])),
                ("target", s()),
                ("compiler", s()),
                ("profile", s()),
            ]),
        ),
        sch(
            "license",
            "license show",
            cv,
            obj(&[
                ("product", obj(&[("name", c("iMVScan")), ("edition", s()), ("license", s()), ("copyright", s()), ("source", s())])),
                ("entitlements", obj(&[("status", s()), ("note", s())])),
                ("signature_providers", null(arr(r("provider_status")))),
                ("third_party_notices", s()),
            ]),
        ),
        sch(
            "help",
            "help --json",
            HELP_SCHEMA_VERSION,
            obj(&[
                ("schema_version", c(HELP_SCHEMA_VERSION)),
                ("tree", r("command")),
                ("planned", arr(obj(&[("path", s()), ("status", c("planned")), ("phase", s())]))),
                ("undeclared", arr(s())),
            ]),
        ),
        sch("feeds-list", "feeds list", cv, obj(&[("mode", r("mode")), ("providers", arr(r("provider_status")))])),
        sch(
            "feeds-status",
            "feeds status --json",
            cv,
            obj(&[
                (
                    "providers",
                    arr(obj(&[
                        ("id", s()),
                        ("name", s()),
                        ("enabled", b()),
                        ("state", s()),
                        ("blocked_by", arr(s())),
                        ("way", en(&["native-https", "local-import", "vendor-managed", "bundled"])),
                        ("download", en(&["OK", "FAILED", "POSTPONED", "NEVER", "OFF", "WAITING", "RUNNING"])),
                        ("last_attempt", null(s())),
                        ("last_success", null(s())),
                        ("last_new_files", null(s())),
                        ("error", null(obj(&[("code", null(s())), ("at", s()), ("text", s()), ("action", s())]))),
                        ("days_since_success", null(u())),
                        ("overdue", b()),
                        ("next_request_from", null(s())),
                        ("waiting", null(waiting_update())),
                        ("generation", null(s())),
                        // When the provider made the newest file; null: not known. Never the time of the import.
                        ("data_date", null(s())),
                        ("data_age_days", null(u())),
                        ("imported_at", null(s())),
                        (
                            "rules",
                            null(obj(&[
                                ("received", null(u())),
                                ("active", null(u())),
                                ("suppressed", null(u())),
                                ("unsupported", null(u())),
                                ("invalid", null(u())),
                            ])),
                        ),
                        // No state says that a key or a subscription is valid.
                        (
                            "key",
                            obj(&[
                                ("state", en(&["not_needed", "none", "not_used", "files_came", "no_files", "not_usable", "not_known"])),
                                ("detail", null(s())),
                            ]),
                        ),
                        // Null: the installation has no timer.
                        ("daily_update", null(b())),
                        ("memory_all_rules", null(u())),
                        (
                            "last_scan",
                            null(obj(&[
                                ("id", s()),
                                ("completed_at", null(s())),
                                ("generation", null(s())),
                                ("used_these_rules", null(b())),
                            ])),
                        ),
                        (
                            "databases",
                            arr(obj(&[
                                ("file", s()),
                                ("known_from", en(&["definition", "setting", "download"])),
                                ("about", null(s())),
                                ("category", null(s())),
                                // What a match means. Null: the file has no rules that match.
                                ("class", null(en(&FindingClass::ALL.map(FindingClass::name)))),
                                ("supported", b()),
                                ("selected", b()),
                                ("last_update", null(s())),
                                ("data_date", null(s())),
                                ("imported", b()),
                                ("active", b()),
                                ("rules_active", null(u())),
                                ("size", null(u())),
                                ("error", null(obj(&[("code", s()), ("http", null(u())), ("text", s()), ("action", null(s()))]))),
                            ])),
                        ),
                    ])),
                ),
                ("included_providers", u()),
            ]),
        ),
        sch(
            "feeds-import",
            "feeds import",
            cv,
            obj(&[
                ("provider", s()),
                ("id", s()),
                ("imported_at", s()),
                ("files", arr(obj(&[("name", s()), ("format", s()), ("size", u()), ("sha256", s())]))),
                ("skipped", arr(s())),
                ("unchanged", b()),
            ]),
        ),
        sch(
            "signatures-compile",
            "signatures compile",
            cv,
            obj(&[
                ("generation", s()),
                ("activated", b()),
                // Not empty: not activated, because these providers would have no active rules any more.
                ("withheld", arr(r("provider_without_rules"))),
                ("compile_duration_ms", u()),
                ("compiled_size_bytes", u()),
                ("load_peak_rss_bytes", u()),
                ("excluded_providers", arr(r("excluded_provider"))),
                ("by_provider", map(r("group_totals"))),
                ("by_format", map(r("group_totals"))),
                ("exclusions", r("exclusion_summary")),
                ("reconciled", b()),
                ("load_timings", r("load_timings")),
                ("peak_rss_bytes", null(u())),
            ]),
        ),
        sch("signatures-activate", "signatures activate", cv, obj(&[("activated", s())])),
        sch(
            "signatures-rollback",
            "signatures rollback",
            cv,
            // passed_over: newer generations that could not be activated, with the reason.
            obj(&[("rolled_back_from", s()), ("activated", s()), ("passed_over", arr(s()))]),
        ),
        sch("signatures-verify", "signatures verify", cv, obj(&[("generation", s()), ("verified", c(true)), ("sources", u())])),
        sch("baseline-list", "baseline list", cv, obj(&[("baselines", arr(r("baseline_view")))])),
        sch("baseline-show", "baseline show", cv, r("baseline_view")),
        sch("baseline-delete", "baseline delete", cv, obj(&[("deleted", s()), ("seal", s())])),
        sch(
            "signatures-status",
            "signatures status",
            cv,
            obj(&[
                ("mode", r("mode")),
                ("current", null(s())),
                ("generations", arr(s())),
                ("not_used", arr(r("not_used"))),
                ("warnings", arr(r("provider_warning"))),
                ("included_rules", r("included_rules")),
            ]),
        ),
        sch(
            "signatures-history",
            "signatures history",
            cv,
            obj(&[(
                "generations",
                arr(obj(&[
                    ("id", s()),
                    ("active", b()),
                    ("created_at", s()),
                    ("engine_version", s()),
                    ("sources", u()),
                    ("rules_active", u()),
                    ("providers", arr(s())),
                    ("excluded_providers", arr(s())),
                    ("global_exclusion_providers", arr(s())),
                    ("load_peak_rss_bytes", u()),
                    ("compiled_size_bytes", u()),
                    // false: manifest unreadable; the other fields are then empty/zero.
                    ("readable", b()),
                    // Not empty: the generation cannot be activated now.
                    ("not_used", arr(r("not_used"))),
                ])),
            )]),
        ),
    ]
}

/// `report coverage` repeats the rule totals inline (not the shared def: `reconciled` is added).
/// The last full check that was recorded. Never a result of the run that shows it.
fn last_full() -> Value {
    obj(&[
        ("generation", null(s())),
        ("started_at", s()),
        ("completed_at", s()),
        ("result", en(&["ok", "failed"])),
        ("failed", arr(s())),
        ("engine_version", s()),
        ("age_days", null(u())),
        ("of_active_generation", b()),
        ("ran_this_invocation", b()),
    ])
}

/// New files of rules that the last updates could not use.
fn waiting_update() -> Value {
    obj(&[("provider", s()), ("times", u()), ("first", s()), ("last", s()), ("reason", s()), ("text", s())])
}

fn r_inline_totals() -> Value {
    defs().into_iter().find(|(n, _)| *n == "coverage_totals").map(|(_, v)| v).expect("coverage_totals")
}

fn refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get("$ref") {
                out.push(r.trim_start_matches("#/$defs/").to_string());
            }
            m.values().for_each(|x| refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
        _ => {}
    }
}

/// The `baseline_integrity` block of a scan report.
fn baseline_integrity() -> Value {
    let names = |v: &[(cms::Detection, &'static str)]| v.iter().map(|(_, n)| *n).collect::<Vec<_>>();
    let detection = names(cms::DETECTION);
    let integrity: Vec<&str> = cms::INTEGRITY.iter().map(|(_, name)| *name).collect();
    let gaps: Vec<&str> = baseline::GAPS.iter().map(|(_, id, _)| *id).collect();
    let path = || vec![("path", s()), ("?path_hex", s())];
    let state = obj(&[
        ("kind", en(baseline::KINDS)),
        ("mode", s()),
        ("uid", u()),
        ("gid", u()),
        ("?size", u()),
        ("modified_at", null(s())),
        ("?sha256", r("sha256")),
        ("?target", obj(&path())),
    ]);
    let mut listed = path();
    listed.extend([
        ("integrity", en(&integrity)),
        ("?changed", arr(en(baseline::CHANGES))),
        ("?reason", en(&gaps)),
        ("?detection", en(&detection)),
        ("?same_content_as", obj(&path())),
        ("?before", state.clone()),
        ("?now", state),
    ]);
    let listed = || arr(obj(&listed));
    let mut earlier = path();
    earlier.push(("detection", en(&detection)));
    obj(&[
        ("note", s()),
        ("action", en(&["created", "not_created", "compared"])),
        ("name", s()),
        ("seal", null(r("sha256"))),
        ("directory", obj(&path())),
        ("created_at", null(s())),
        ("entries", u()),
        ("files", u()),
        ("directories", u()),
        ("links", u()),
        ("other", u()),
        ("incomplete_entries", u()),
        ("complete", b()),
        ("problem", null(s())),
        ("verified", u()),
        ("modified", u()),
        ("unexpected", u()),
        ("missing", u()),
        ("unverifiable", u()),
        ("not_reached", u()),
        ("verified_to_review", listed()),
        ("verified_to_review_total", u()),
        ("modified_listed", listed()),
        ("unexpected_listed", listed()),
        ("missing_listed", listed()),
        ("unverifiable_listed", listed()),
        ("detected_when_created", arr(obj(&earlier))),
        ("detected_when_created_total", u()),
    ])
}

/// One baseline in `baseline list` and `baseline show`.
fn baseline_view() -> Value {
    let path = || obj(&[("path", s()), ("?path_hex", s())]);
    let header = obj(&[
        ("directory", path()),
        ("created_at", s()),
        ("engine_version", s()),
        ("generation", null(s())),
        ("scan_id", s()),
        ("result", s()),
        ("entries", u()),
        ("files", u()),
        ("directories", u()),
        ("links", u()),
        ("other", u()),
        ("incomplete_entries", u()),
        ("files_detected", u()),
        ("files_suspicious", u()),
    ]);
    // Without `baseline` the file cannot be used; `problem` says why.
    obj(&[("name", s()), ("seal", s()), ("file", path()), ("size_bytes", null(u())), ("problem", null(s())), ("?baseline", header)])
}

/// Render one schema document with only the definitions it references (transitively).
pub(crate) fn render(o: &OutputSchema) -> String {
    let all = defs();
    let mut need = Vec::new();
    refs(&o.body, &mut need);
    let mut used = Map::new();
    while let Some(n) = need.pop() {
        if used.contains_key(&n) {
            continue;
        }
        let d = all.iter().find(|(k, _)| *k == n).unwrap_or_else(|| panic!("schema {}: unknown $ref {n}", o.name)).1.clone();
        refs(&d, &mut need);
        used.insert(n, d);
    }
    let mut doc = Map::new();
    doc.insert("$schema".into(), "https://json-schema.org/draft/2020-12/schema".into());
    doc.insert("$id".into(), format!("urn:imvscan:schema:{}:{}", o.name, o.version).into());
    doc.insert("title".into(), format!("imvscan {} output", o.commands).into());
    doc.insert(
        "description".into(),
        format!("JSON written to stdout by `imvscan {}`. Generated from src/cli_schemas.rs; do not edit.", o.commands).into(),
    );
    doc.insert("x-imvscan-schema-version".into(), o.version.clone().into());
    if let Value::Object(m) = &o.body {
        for (k, v) in m {
            doc.insert(k.clone(), v.clone());
        }
    }
    if !used.is_empty() {
        let sorted: std::collections::BTreeMap<_, _> = used.into_iter().collect();
        doc.insert("$defs".into(), json!(sorted));
    }
    serde_json::to_string_pretty(&Value::Object(doc)).expect("serialize") + "\n"
}
