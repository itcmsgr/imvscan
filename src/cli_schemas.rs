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
use imvscan::metrics::METRICS_SCHEMA_VERSION;
use imvscan::model::{INCOMPLETE_REASONS, RULE_METADATA_KEYS};
use imvscan::reporting::{REPORT_SCHEMA_VERSION, compare};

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

const RESULTS: &[&str] = &["COMPLETE_NO_MATCH", "DETECTED", "INCOMPLETE"];
const LEVELS: &[&str] = &["ok", "warn", "fail"];
/// Check levels: operational ok/warn/fail, plus `alert` for security findings (never an operational failure).
/// `info`: noteworthy, never a problem (e.g. no comparison baseline yet); counts as ok.
const CHECK_LEVELS: &[&str] = &["ok", "info", "warn", "fail", "alert"];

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
        en(&["size_limit", "changed_during_scan", "permission_denied", "yara_timeout", "match_budget", "hash_incomplete", "sparse_hole_budget", "content_incomplete", "symlink", "other_mount", "own_rule_file"]),
        obj(&[("io_error", s())]),
        obj(&[("yara_error", s())]),
        obj(&[("not_regular_file", s())]),
        obj(&[("container_not_unpacked", s())]),
        obj(&[("pseudo_filesystem", s())]),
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
    let overview = obj(&[
        ("headline", s()),
        ("attention", arr(note())),
        (
            "not_checked",
            arr(obj(&[
                ("code", s()),
                ("kind", en(&["incomplete", "policy", "not_unpacked", "rules"])),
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
                ("not_verified", changed),
                ("exclusions_truncated", b()),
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
    let signatures = obj(&[("generation", null(s())), ("created_at", null(s())), ("providers", arr(provider_rules))]);
    let counts = obj(&[
        ("files_discovered", u()),
        ("files_scanned", u()),
        ("files_skipped", u()),
        ("files_incomplete", u()),
        ("files_error", u()),
        ("files_detected", u()),
        ("files_cache_hit", u()),
        ("files_hash_reevaluated", u()),
        ("findings", u()),
        ("detections_by_provider", map(u())),
        ("by_verdict", map(u())),
        ("by_coverage", map(u())),
        ("by_reason", map(u())),
        // Since report schema 0.4 (every key of the fixed reason set); optional so that
        // persisted 0.3 reports still validate.
        ("?incomplete_by_reason", obj(&INCOMPLETE_REASONS.iter().map(|r| (*r, u())).collect::<Vec<_>>())),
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
        ("?cache", en(&["hit", "hash_reevaluated"])),
        // Since 0.6, detected files only. Null = not known (never guessed).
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
    let provider_status = obj(&[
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
    ]);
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
        ("verdict", en(&["DETECTED", "NO_MATCH", "NOT_EVALUATED"])),
        ("coverage", en(&["COMPLETE", "PARTIAL", "NOT_SCANNED", "NOT_UNPACKED"])),
        ("verdict_text", s()),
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
            ]),
        ),
        ("overview", overview),
        ("comparison", comparison),
        ("detection_groups", detection_groups),
        ("owner", obj(&[("uid", u()), ("gid", u()), ("user", null(s()))])),
        ("sha256", s()),
        ("file_result", file_result),
        ("physical_copy", physical_copy),
        ("duplicates", duplicates),
        ("counts", counts),
        ("scan_metrics", scan_metrics),
        ("check", obj(&[("check", s()), ("level", en(CHECK_LEVELS)), ("category", en(&["operational", "security"])), ("detail", s())])),
        (
            "checks_result",
            obj(&[
                ("status", en(LEVELS)),
                ("?security_status", en(&["none", "findings"])),
                // What this run verified (DEF-NTX-02): a bounded run never implies a full verification.
                (
                    "?verification",
                    obj(&[
                        ("mode", en(&["bounded", "full"])),
                        ("generation_digests_verified", b()),
                        ("database_integrity_checked", b()),
                        ("note", s()),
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
            ]),
        ),
        ("rules", r("rule_summary")),
        ("counts", r("counts")),
        ("metrics", r("scan_metrics")),
        ("complete", b()),
        ("result", r("result")),
        // The process exit code: 4 = nothing detected and the result could not be recorded.
        ("exit_code", json!({ "enum": [0, 1, 2, 4] })),
        ("files", arr(r("file_result"))),
        ("?state_unavailable", obj(&[("reason", s())])),
        ("?interrupted", obj(&[("code", u())])),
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
                    ("detections_by_provider", map(u())),
                    ("detection_groups", r("detection_groups")),
                    (
                        "files",
                        arr(obj(&[
                            ("path", s()),
                            // Null = not computed for this file (see the scan report).
                            ("sha256", null(r("sha256"))),
                            ("size", null(u())),
                            ("owner", null(r("owner"))),
                            ("modified_at", null(s())),
                            ("coverage", r("coverage")),
                            ("findings", arr(r("finding"))),
                        ])),
                    ),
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
                ("registry", null(arr(r("provider_status")))),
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
                        ("incomplete", u()),
                    ]),
                ),
                ("jobs", obj(&[("completed", u()), ("interrupted", u()), ("failed", u()), ("running", u())])),
                ("security_results", obj(&[("clean", u()), ("detected", u()), ("incomplete", u())])),
                ("file_coverage", obj(&[("complete", u()), ("partial", u()), ("unknown", u())])),
                (
                    "files",
                    obj(&[
                        ("discovered", int()),
                        ("cache_hit", int()),
                        ("hash_reevaluated", int()),
                        ("incomplete", int()),
                        ("detected", int()),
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
                    ])),
                ),
                ("metrics_dir", s()),
            ]),
        ),
        sch("doctor", "doctor --json", cv, r("checks_result")),
        sch(
            "paths",
            "paths",
            cv,
            obj(&[
                ("mode", r("mode")),
                ("share_feeds", s()),
                ("share_signatures", s()),
                ("etc_feeds", s()),
                ("secrets", s()),
                ("rules_d", s()),
                ("feeds_state", s()),
                ("signatures", s()),
                ("locks", s()),
                ("defaults_file", s()),
                ("config_file", s()),
                ("conf_d", s()),
                ("db_dir", s()),
                ("reports", s()),
                ("metrics", s()),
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
            "feeds-import",
            "feeds import",
            cv,
            obj(&[
                ("provider", s()),
                ("id", s()),
                ("imported_at", s()),
                ("files", arr(obj(&[("name", s()), ("format", s()), ("size", u()), ("sha256", s())]))),
                ("skipped", arr(s())),
            ]),
        ),
        sch(
            "signatures-compile",
            "signatures compile",
            cv,
            obj(&[
                ("generation", s()),
                ("activated", b()),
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
        sch("signatures-rollback", "signatures rollback", cv, obj(&[("rolled_back_from", s()), ("activated", s())])),
        sch("signatures-verify", "signatures verify", cv, obj(&[("generation", s()), ("verified", c(true)), ("sources", u())])),
        sch("signatures-status", "signatures status", cv, obj(&[("mode", r("mode")), ("current", null(s())), ("generations", arr(s()))])),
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
                ])),
            )]),
        ),
    ]
}

/// `report coverage` repeats the rule totals inline (not the shared def: `reconciled` is added).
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
