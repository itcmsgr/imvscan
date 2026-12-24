// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: CMS integrity of a report for people: text section and HTML section
// Implements: ADR-043, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — rendering of the comparison
// =============================================================================
//! The `cms_integrity` block of a report for people, as text and for the HTML page. It is shown apart
//! from the detected files. Bounded; every value from outside is escaped.

use std::fmt::Write as _;

use serde_json::Value;

use super::escape::field;
use super::html::{row, rows};
use crate::intel::cms::layout::Cms;

/// Paths of each kind shown per application as text.
const TEXT_MAX: usize = 20;

/// The lists of program files: the list, its total and the integrity status.
const KINDS: &[(&str, &str, &str)] = &[
    ("verified_to_review", "verified_to_review_total", "VERIFIED"),
    ("modified", "files_modified", "MODIFIED"),
    ("missing", "files_missing", "MISSING"),
    ("unexpected", "files_unexpected", "UNEXPECTED"),
    ("unverifiable", "files_unverifiable", "UNVERIFIABLE"),
];

/// PHP files that are listed one by one, outside the comparison.
const SINGLE: &[(&str, &str, &str)] = &[
    ("web_root", "web_root_total", "WEB ROOT"),
    ("wp_content", "wp_content_total", "WP-CONTENT"),
    ("must_use_plugins", "must_use_plugins_total", "MU-PLUGIN"),
];

fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text_of<'v>(v: &'v Value, key: &str) -> &'v str {
    v[key].as_str().unwrap_or("unknown")
}

/// A path, with its exact bytes if it is not valid UTF-8, and the reason if there is one (not escaped).
fn name(p: &Value) -> String {
    let mut s = text_of(p, "path").to_string();
    if let Some(h) = p["path_hex"].as_str() {
        let _ = write!(s, " (not valid UTF-8; bytes in hex: {h})");
    }
    match p["remark"].as_str() {
        Some("settings_file") => s.push_str(" (settings file, no publisher reference exists)"),
        Some("drop_in") => s.push_str(" (drop-in: WordPress loads a file with this name by itself)"),
        _ => {}
    }
    if let Some(t) = p["title"].as_str() {
        let version = p["version"].as_str().map_or(String::new(), |v| format!(", version {v}"));
        let _ = write!(s, " (its header says: {t}{version})");
    }
    if let Some(r) = p["reason"].as_str() {
        let _ = write!(s, " ({})", r.replace('_', " "));
    }
    s
}

fn hash(v: &Value) -> &'static str {
    if v["hash"] == "md5" { "MD5" } else { "SHA-256" }
}

fn counts(v: &Value) -> String {
    let n = |k: &str| number(&v[k]);
    format!(
        "{} VERIFIED, {} MODIFIED, {} MISSING, {} UNEXPECTED, {} UNVERIFIABLE",
        n("files_verified"),
        n("files_modified"),
        n("files_missing"),
        n("files_unexpected"),
        n("files_unverifiable")
    )
}

/// What is said about a name that the publisher does not have. Honest software is among them.
const NAME_ABSENT_1: &str = "The name is not in the list of WordPress.org of";
const NAME_ABSENT_2: &str = "Commercial, own and renamed packages are not in it either. This is no sign of malware and no proof of origin";

/// A list of names with its date, and that it is old.
fn names(l: &Value) -> String {
    let mut s = format!("WordPress.org, {} {}s of {}", number(&l["names"]), text_of(l, "kind"), text_of(l, "date"));
    if l["old"] == true {
        let _ = write!(s, "; the list is {} days old, so names that are newer are missing", number(&l["age_days"]));
    }
    s
}

/// Files named in the line of one package.
const PACKAGE_FILES: usize = 5;

/// Kind, directory and version of a package.
fn package(p: &Value) -> String {
    let directory = text_of(p, "path").rsplit('/').next().unwrap_or_default().to_string();
    let version = p["version"].as_str().map_or(String::new(), |v| format!(" {v}"));
    format!("{} {directory}{version}", text_of(p, "kind"))
}

/// The reference of a package with what is known about its origin.
/// "store": name the store and not the one file in it, for several packages together.
fn package_reference(p: &Value, store: Option<&str>) -> String {
    let r = &p["reference"];
    let source = match text_of(r, "source") {
        "application_release" => "the copy in the release of the application",
        "publisher_list" => "the list of WordPress.org",
        "own_copy" => "the copy given by the administrator, whose origin was not checked",
        _ => "a reference",
    };
    let place = store.filter(|_| r["source"] != "application_release").unwrap_or(text_of(r, "path"));
    format!("{source} ({place}, {})", hash(p))
}

/// The plugins and themes. One line for each that needs a look; the others together, by their reference.
fn packages(a: &Value, o: &Value, max: usize) -> Vec<Listed> {
    let store = o["store"]["path"].as_str();
    let block = &a["packages"];
    let all = list(&block["listed"]);
    let (mut single, mut unknown): (Vec<String>, Vec<String>) = Default::default();
    let mut equal: Vec<(String, Vec<String>)> = Vec::new();
    for p in all {
        let php = plural(number(&p["php_files"]), "PHP file", "PHP files");
        let state = text_of(p, "integrity");
        let mut files: Vec<String> = ["verified_to_review", "modified", "unexpected", "missing", "unverifiable"]
            .iter()
            .flat_map(|k| list(&p[*k]))
            .take(PACKAGE_FILES)
            .map(both)
            .collect();
        match (state, number(&p["detected"]) + number(&p["suspicious"])) {
            ("VERIFIED", 0) => {
                let r = package_reference(p, store);
                match equal.iter_mut().find(|(x, _)| *x == r) {
                    Some((_, l)) => l.push(package(p)),
                    None => equal.push((r, vec![package(p)])),
                }
            }
            (_, 0) if p["integrity_gap"] == "no_reference" => unknown.push(format!("{} ({php})", package(p))),
            _ => {
                let why = match p["reason"].as_str() {
                    Some(r) => format!(", no statement: {r}"),
                    None => format!(", compared with {}: {}", package_reference(p, None), counts(p)),
                };
                let mut s = format!("{state}: {}{why}. {php}, {}, in {}", package(p), hits(p), text_of(p, "path"));
                if number(&p["files_modified"]) + number(&p["files_unexpected"]) + number(&p["files_missing"]) > files.len() as u64 {
                    files.push("...".into());
                }
                if !files.is_empty() {
                    let _ = write!(s, ": {}", files.join(", "));
                }
                single.push(s);
            }
        }
    }
    let join = |l: &[String]| {
        let more = l.len().saturating_sub(max);
        let shown = l.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
        if more > 0 { format!("{shown} and {more} more") } else { shown }
    };
    let total = single.len() as u64;
    single.truncate(max);
    let mut v = vec![("PACKAGE", single, total)];
    if !unknown.is_empty() {
        let n = plural(unknown.len() as u64, "package", "packages");
        v.push((
            "PACKAGES",
            vec![format!("UNVERIFIABLE: {n} without a reference, so nothing can be said about them: {}", join(&unknown))],
            1,
        ));
    }
    for (r, l) in equal {
        let n = plural(l.len() as u64, "package", "packages");
        v.push(("PACKAGES", vec![format!("VERIFIED: {n}, every file equal to {r}: {}", join(&l))], 1));
    }
    // Lists of the same day share a line.
    let mut dates: Vec<&str> = list(&o["publisher_names"]).iter().map(|l| text_of(l, "date")).collect();
    dates.dedup();
    for date in dates {
        let of_kind = |p: &Value| list(&o["publisher_names"]).iter().any(|l| l["kind"] == p["kind"] && text_of(l, "date") == date);
        let absent = |p: &&Value| p["name_in_publisher_list"] == false && p["integrity"] != "VERIFIED" && of_kind(p);
        let absent: Vec<String> = all.iter().filter(absent).map(package).collect();
        if !absent.is_empty() {
            v.push(("NAMES", vec![format!("{NAME_ABSENT_1} {date}. {NAME_ABSENT_2}: {}", join(&absent))], 1));
        }
    }
    let more = number(&block["found"]).saturating_sub(all.len() as u64);
    if more > 0 {
        v.push(("PACKAGES", vec![format!("{more} more are counted, but not listed")], 1));
    }
    v.retain(|(_, _, total)| *total > 0);
    v
}

/// How many plugins and themes there are, if the report has any.
fn package_counts(o: &Value) -> Option<String> {
    let n = |k: &str| number(&o[k]);
    (n("packages_found") > 0).then(|| {
        format!(
            "{}: {} VERIFIED, {} MODIFIED, {} UNVERIFIABLE",
            n("packages_found"),
            n("packages_verified"),
            n("packages_modified"),
            n("packages_unverifiable")
        )
    })
}

/// How many of the files the scan names: a rule match, or suspicious code without one.
fn hits(v: &Value) -> String {
    let suspicious = match number(&v["suspicious"]) {
        0 => String::new(),
        n => format!(", {n} SUSPICIOUS"),
    };
    format!("{} DETECTED{suspicious}", number(&v["detected"]))
}

/// What the scan says about the file.
fn detection(p: &Value) -> Option<String> {
    p["detection"].as_str().map(|d| format!("detection: {}", d.replace('_', " ")))
}

/// Both statements about a file, then its name: a name cannot pretend to be one of them.
fn both(p: &Value) -> String {
    let known: Vec<String> = [p["integrity"].as_str().map(str::to_string), detection(p)].into_iter().flatten().collect();
    format!("{}: {}", known.join(", "), name(p))
}

/// The same below a label that is the integrity status.
fn scanned(p: &Value) -> String {
    detection(p).map_or_else(|| name(p), |d| format!("{d}: {}", name(p)))
}

fn plural(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// A list of values with its label and how many there are in all.
type Listed = (&'static str, Vec<String>, u64);

/// The PHP files that the comparison does not cover, "max" of each kind; nothing if there are none.
fn unassigned(a: &Value, max: usize) -> Vec<Listed> {
    let u = &a["unassigned_php"];
    let directory = |d: &Value| {
        let examples: Vec<String> = list(&d["examples"]).iter().map(both).collect();
        let (php, files) = (number(&d["php_files"]), number(&d["files"]));
        let more = if php > examples.len() as u64 { ", ..." } else { "" };
        let packages = d["packages"].as_u64().map_or(String::new(), |n| format!(" in {}", plural(n, "package", "packages")));
        format!(
            "{}: {}{packages} with code, {}, {} in all: {}{more}",
            name(d),
            plural(php, "PHP file", "PHP files"),
            hits(d),
            plural(files, "file", "files"),
            examples.join(", ")
        )
    };
    let mut v: Vec<Listed> = SINGLE
        .iter()
        .map(|(key, total, label)| (*label, list(&u[*key]).iter().take(max).map(both).collect(), number(&u[*total])))
        .collect();
    v.push(("DIRECTORY", list(&u["directories"]).iter().take(max).map(directory).collect(), number(&u["directories_total"])));
    v.retain(|(_, _, total)| *total > 0);
    v
}

const UNASSIGNED: &str = "PHP files that are not part of the comparison. Own files are normal; look at those you do not know";

/// What the lists of [`unassigned`] leave out, if there is something to say.
fn not_listed(a: &Value) -> Option<String> {
    let u = &a["unassigned_php"];
    let n = |k: &str| number(&u[k]);
    let mut v = Vec::new();
    if n("php_in_observed_places") > 0 {
        v.push(format!(
            "{} in directories for uploads, images or cache (scan --observations names those with code)",
            plural(n("php_in_observed_places"), "PHP file", "PHP files")
        ));
    }
    if n("not_examined") > 0 {
        v.push(format!(
            "{} not entered or read, so PHP there can be missing here",
            plural(n("not_examined"), "link, directory or file", "links, directories or files")
        ));
    }
    // These numbers explain the lists; alone they are normal and say nothing.
    if n("php_files") > 0 || !v.is_empty() {
        for (key, what) in [
            ("php_verified", "VERIFIED, equal to the same reference"),
            ("php_without_code", "without any code"),
            ("php_in_packages", "in plugins and themes, see the packages"),
        ] {
            if n(key) > 0 {
                v.push(format!("{} {what}", plural(n(key), "PHP file", "PHP files")));
            }
        }
        if n("other_applications") > 0 {
            v.push(format!(
                "the files of {} below it, reported apart",
                plural(n("other_applications"), "other application", "other applications")
            ));
        }
    }
    (!v.is_empty()).then(|| v.join("; "))
}

/// The PHP files of an application that was not compared.
fn not_compared(a: &Value) -> Option<String> {
    let u = &a["php_not_compared"];
    let n = number(&u["php_files"]);
    if !u.is_object() {
        return None;
    }
    let mut s = format!("{} here, {}", plural(n, "PHP file", "PHP files"), hits(u));
    if u["few_typical_files"] == true {
        let (found, all) = (number(&u["typical_files_found"]), number(&u["typical_files"]));
        let _ = write!(
            s,
            ". Only {found} of {all} files that every complete installation has are here: \
             a part of an application, or a directory that only looks like one"
        );
    }
    // The many files of a whole application need no long list.
    let max = if u["few_typical_files"] == true { usize::MAX } else { 3 };
    let examples: Vec<String> = list(&u["examples"]).iter().take(max).map(both).collect();
    if !examples.is_empty() {
        let _ = write!(s, ". {}: {}", if n > examples.len() as u64 { "The first" } else { "They are" }, examples.join(", "));
    }
    Some(s)
}

fn release(v: &Value) -> String {
    let app = v["application"].as_str().and_then(Cms::from_id).map_or("unknown application", Cms::name);
    v["version"].as_str().map_or(app.to_string(), |x| format!("{app} {x}"))
}

/// The result of one application in one sentence.
fn verdict(a: &Value) -> String {
    let n = |k: &str| number(&a[k]);
    let reference = format!("the reference {} ({})", name(&a["reference"]), hash(a));
    let compared = counts(a);
    match (text_of(a, "integrity"), a["integrity_gap"].as_str()) {
        ("VERIFIED", _) => format!("program files VERIFIED: all {} are equal to {reference}", n("files_verified")),
        ("MODIFIED", _) => format!("program files MODIFIED, compared with {reference}: {compared}"),
        (_, Some("incomplete")) => {
            format!("program files UNVERIFIABLE: no difference found, but not everything was compared with {reference}: {compared}")
        }
        _ => format!("program files UNVERIFIABLE, no statement: {}", text_of(a, "reason")),
    }
}

/// The verdict, and that there is more to see than the program files.
fn result(a: &Value) -> String {
    match number(&a["unassigned_php"]["php_files"]) {
        0 => verdict(a),
        n => format!("{}. Besides, {} outside the comparison", verdict(a), plural(n, "PHP file", "PHP files")),
    }
}

fn reference(r: &Value) -> String {
    let mut s = name(r);
    if r["application"].is_string() {
        let _ = write!(s, ": {}, {}", release(r), hash(r));
        if let Some(l) = r["language"].as_str() {
            let _ = write!(s, ", language {l}");
        }
    }
    let state = match text_of(r, "status") {
        "used" => "used",
        "not_needed" => "not needed: no application was compared with it",
        _ => "NOT USABLE",
    };
    let _ = write!(s, "; {state}");
    if let Some(n) = r["note"].as_str() {
        let _ = write!(s, ". {n}");
    }
    s
}

/// Applications that are not listed.
fn omitted(o: &Value) -> Option<String> {
    let n = number(&o["applications_omitted"]);
    (n > 0).then(|| format!("{n} more applications are counted, but not listed"))
}

/// One line for each value.
fn lines(s: &mut String, (label, values, total): &Listed) {
    for v in values {
        let _ = writeln!(s, "    {label:<12} {}", field(v));
    }
    let more = total.saturating_sub(values.len() as u64);
    if more > 0 {
        let _ = writeln!(s, "    {label:<12} ... and {more} more");
    }
}

/// Text section; nothing if the report has no such block.
pub fn text(o: &Value) -> String {
    let mut s = String::new();
    if !o.is_object() {
        return s;
    }
    let n = |k: &str| number(&o[k]);
    let _ = writeln!(
        s,
        "CMS INTEGRITY: {} found; program files compared with the references below: {} VERIFIED, {} MODIFIED, {} UNVERIFIABLE",
        n("applications_found"),
        n("applications_verified"),
        n("applications_modified"),
        n("applications_unverifiable")
    );
    let _ = writeln!(s, "  {}.", field(text_of(o, "note")));
    if n("unassigned_php_files") > 0 {
        let _ = writeln!(s, "  PHP files outside the comparison: {}", n("unassigned_php_files"));
    }
    if let Some(x) = package_counts(o) {
        let _ = writeln!(s, "  Plugins and themes: {x}");
    }
    for r in list(&o["references"]) {
        let _ = writeln!(s, "  Reference  {}", field(&reference(r)));
    }
    for l in list(&o["publisher_names"]) {
        let _ = writeln!(s, "  Name list  {}", field(&names(l)));
    }
    for a in list(&o["applications"]) {
        let _ = writeln!(s, "  {}  {}", field(&release(a)), field(text_of(a, "path")));
        let _ = writeln!(s, "    {}", field(&result(a)));
        if let Some(c) = a["probable_cause"].as_str() {
            let _ = writeln!(s, "    Probable cause: {}", field(c));
        }
        for (key, total, label) in KINDS {
            lines(&mut s, &(*label, list(&a[*key]).iter().take(TEXT_MAX).map(scanned).collect(), number(&a[*total])));
        }
        if let Some(x) = not_compared(a) {
            let _ = writeln!(s, "    {:<12} {}", "NOT COMPARED", field(&x));
        }
        packages(a, o, TEXT_MAX).iter().for_each(|l| lines(&mut s, l));
        let outside = unassigned(a, TEXT_MAX);
        if !outside.is_empty() {
            let _ = writeln!(s, "    {UNASSIGNED}:");
        }
        outside.iter().for_each(|l| lines(&mut s, l));
        if let Some(x) = not_listed(a) {
            let _ = writeln!(s, "    Not listed: {}", field(&x));
        }
    }
    if let Some(x) = omitted(o) {
        let _ = writeln!(s, "  Note: {x}");
    }
    s
}

/// Section of the HTML page; nothing if the report has no such block.
pub(super) fn section(s: &mut String, o: &Value) {
    if !o.is_object() {
        return;
    }
    s.push_str("<h2>CMS integrity, not detections</h2>\n<table>");
    row(s, "Meaning", text_of(o, "note"));
    let references: Vec<String> = list(&o["references"]).iter().map(reference).collect();
    rows(s, "References", &references, "none");
    let lists: Vec<String> = list(&o["publisher_names"]).iter().map(names).collect();
    if !lists.is_empty() {
        rows(s, "Name lists", &lists, "none");
    }
    if let Some(x) = package_counts(o) {
        row(s, "Plugins and themes", x);
    }
    for a in list(&o["applications"]) {
        row(s, "Application", format!("{} in {}: {}", release(a), text_of(a, "path"), result(a)));
        if let Some(c) = a["probable_cause"].as_str() {
            row(s, "Probable cause", c);
        }
        if let Some(x) = not_compared(a) {
            row(s, "Not compared", x);
        }
        let mut all: Vec<Listed> =
            KINDS.iter().map(|(key, total, label)| (*label, list(&a[*key]).iter().map(scanned).collect(), number(&a[*total]))).collect();
        all.extend(packages(a, o, usize::MAX));
        let outside = unassigned(a, usize::MAX);
        let explain = !outside.is_empty();
        all.extend(outside);
        for (label, mut v, total) in all {
            let more = total.saturating_sub(v.len() as u64);
            if more > 0 {
                v.push(format!("... and {more} more"));
            }
            if !v.is_empty() {
                rows(s, label, &v, "none");
            }
        }
        if explain {
            row(s, "Outside the comparison", UNASSIGNED);
        }
        if let Some(x) = not_listed(a) {
            row(s, "Not listed", x);
        }
    }
    if let Some(x) = omitted(o) {
        row(s, "Not listed", x);
    }
    s.push_str("</table>\n");
}
