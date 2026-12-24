// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Known database files of a provider: class, applicability and the selection of the administrator
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — catalogue of provider databases and selection
// =============================================================================
//! The files of a provider are not alike: one has malware hashes, another rules for mail. The package
//! definition of the provider names each known file with its class and says what it is for. The
//! administrator chooses files in `feeds.d/PROVIDER.toml`:
//!
//! ```toml
//! [databases]
//! enabled = ["malware.expert.ndb", "malware.expert.hdb"]
//! ```
//!
//! * A file that is not selected is not compiled. That is a choice and never missing coverage.
//! * Without this setting all imported files are used, except those that the definition does not select
//!   (`default = false`): rules for mail, very large files, formats that iMVScan cannot use.
//! * A file that the definition does not name can be used and selected; its class is not known.

use std::path::Path;

use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize, Serializer};

use crate::model::FindingClass;
use crate::signatures::Format;

/// What a match in the file means.
pub const CATEGORIES: &[&str] = &["malware", "pua", "vulnerability", "pua_or_vulnerability", "spam", "phishing", "exclusions"];
/// Content for which the rules are made. `any`: each rule decides.
pub const APPLIES_TO: &[&str] = &["any", "mail", "web", "windows", "android", "pdf"];

/// One file in the definition of a provider. Every field is needed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub file: String,
    pub category: String,
    pub applies_to: String,
    /// Selected unless the administrator chooses. It holds everywhere: setup, download, compile and views.
    pub default: bool,
    /// One line for the administrator.
    pub about: String,
}

/// Rules of a provider that are not for malware although their file is, by the provider's own word in their names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleName {
    /// A whole part of the name between dots, with the same upper and lower case.
    pub part: String,
    pub category: String,
}

impl RuleName {
    pub fn matches(&self, rule: &str) -> bool {
        rule.split('.').any(|p| p == self.part)
    }
}

/// Only a word of the provider can take a rule out of the detections, and only for a class without conditions.
pub(super) fn check_names(v: &[RuleName]) -> Result<(), String> {
    unique(v.iter().map(|n| n.part.as_str())).map_err(|e| format!("rule_names: {e}"))?;
    for n in v {
        if n.part.is_empty() || !n.part.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!("rule_names: {:?} is not one word", n.part));
        }
        if !["pua", "vulnerability", "pua_or_vulnerability"].contains(&n.category.as_str()) {
            return Err(format!("rule_names: {}: category must be one of pua|vulnerability|pua_or_vulnerability", n.part));
        }
    }
    Ok(())
}

/// The choice of the administrator.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enabled {
    pub enabled: Vec<String>,
}

fn plain(name: &str) -> Result<Format, String> {
    if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) || name.chars().any(char::is_control) {
        return Err(format!("databases: {name:?} is not a plain file name"));
    }
    Format::detect(Path::new(name)).ok_or_else(|| format!("databases: the format of '{name}' is not known"))
}

fn unique<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            return Err(format!("'{n}' is named twice"));
        }
    }
    Ok(())
}

impl Enabled {
    pub(super) fn check(&self) -> Result<(), String> {
        if self.enabled.is_empty() {
            return Err("databases.enabled is empty; to use no file, set enabled = false under [feed]".into());
        }
        unique(self.enabled.iter().map(String::as_str)).map_err(|e| format!("databases: {e}"))?;
        self.enabled.iter().try_for_each(|n| plain(n).map(drop))
    }
}

/// The entries of a definition: complete, with known values, and in a format that it declares.
pub(super) fn check(v: &[Database], formats: &[String]) -> Result<(), String> {
    unique(v.iter().map(|d| d.file.as_str())).map_err(|e| format!("databases: {e}"))?;
    for d in v {
        let format = plain(&d.file)?.name();
        if !formats.iter().any(|f| f == format) {
            return Err(format!("databases: {} is {format}, which compatibility.formats does not name", d.file));
        }
        if !CATEGORIES.contains(&d.category.as_str()) {
            return Err(format!("databases: {}: category must be one of {}", d.file, CATEGORIES.join("|")));
        }
        if !APPLIES_TO.contains(&d.applies_to.as_str()) {
            return Err(format!("databases: {}: applies_to must be one of {}", d.file, APPLIES_TO.join("|")));
        }
        if d.about.trim().is_empty() || d.about.contains('\n') {
            return Err(format!("databases: {}: about must be one line of text", d.file));
        }
    }
    Ok(())
}

/// The known files of a provider and which files are to be used.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    known: Vec<Database>,
    enabled: Option<Vec<String>>,
}

impl Selection {
    pub(super) fn new(known: &[Database], enabled: Option<&Enabled>) -> Self {
        Selection { known: known.to_vec(), enabled: enabled.map(|e| e.enabled.clone()) }
    }

    pub fn get(&self, file: &str) -> Option<&Database> {
        self.known.iter().find(|d| d.file == file)
    }

    /// The files that the administrator has chosen, if so.
    pub fn chosen(&self) -> Option<&[String]> {
        self.enabled.as_deref()
    }

    /// Whether `file` is compiled when it is there.
    pub fn uses(&self, file: &str) -> bool {
        match &self.enabled {
            Some(v) => v.iter().any(|n| n == file),
            None => self.get(file).is_none_or(|d| d.default),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.known.is_empty() && self.enabled.is_none()
    }

    /// Known files first, then selected ones that the definition does not name.
    pub fn files(&self) -> impl Iterator<Item = (&str, Option<&Database>)> {
        let more = self.enabled.iter().flatten().filter(|n| self.get(n).is_none());
        self.known.iter().map(|d| (d.file.as_str(), Some(d))).chain(more.map(|n| (n.as_str(), None)))
    }
}

/// Class of the matches of a file with this category. None: the file has no rules that match.
pub fn class(category: Option<&str>) -> Option<FindingClass> {
    (category != Some("exclusions")).then(|| FindingClass::of_category(category))
}

/// Says which of these files have matches that are not malware, and what they are. None: none of them.
pub fn other_findings_text<'a>(files: impl Iterator<Item = (&'a str, FindingClass)>) -> Option<String> {
    let v: Vec<String> = files.filter(|(_, c)| !c.is_malware()).map(|(f, c)| format!("{f} ({})", c.label())).collect();
    (!v.is_empty()).then(|| format!("Not malware, listed as other findings: {}", v.join(", ")))
}

/// One file as the commands show it.
#[derive(Serialize)]
struct Shown<'a> {
    file: &'a str,
    category: Option<&'a str>,
    applies_to: Option<&'a str>,
    default: Option<bool>,
    about: Option<&'a str>,
    selected: bool,
    supported: bool,
}

impl Serialize for Selection {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(None)?;
        for (file, d) in self.files() {
            seq.serialize_element(&Shown {
                file,
                category: d.map(|d| d.category.as_str()),
                applies_to: d.map(|d| d.applies_to.as_str()),
                default: d.map(|d| d.default),
                about: d.map(|d| d.about.as_str()),
                selected: self.uses(file),
                supported: plain(file).is_ok_and(|f| super::executable(f.name())),
            })?;
        }
        seq.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(file: &str, category: &str, applies_to: &str) -> Database {
        Database { file: file.into(), category: category.into(), applies_to: applies_to.into(), default: true, about: "x".into() }
    }
    fn formats() -> Vec<String> {
        vec!["ndb".into(), "hdb".into()]
    }

    #[test]
    fn an_incomplete_or_wrong_entry_is_refused() {
        let ok = entry("a.ndb", "malware", "any");
        assert_eq!(check(std::slice::from_ref(&ok), &formats()), Ok(()));
        for (bad, why) in [
            (entry("a.ndb", "virus", "any"), "category"),
            (entry("a.ndb", "malware", "php"), "applies_to"),
            (entry("a.yara", "malware", "any"), "compatibility.formats"),
            (entry("a.xyz", "malware", "any"), "format"),
            (entry("../a.ndb", "malware", "any"), "plain"),
            (Database { about: " ".into(), ..ok.clone() }, "about"),
        ] {
            assert!(check(std::slice::from_ref(&bad), &formats()).unwrap_err().contains(why), "{bad:?}");
        }
        assert!(check(&[ok.clone(), ok], &formats()).unwrap_err().contains("twice"));
        // A missing field is an error, not a default.
        for line in ["file", "category", "applies_to", "default", "about"] {
            let all = "file = \"a.ndb\"\ncategory = \"malware\"\napplies_to = \"any\"\ndefault = true\nabout = \"x\"\n";
            assert!(toml::from_str::<Database>(all).is_ok());
            let less: String = all.lines().filter(|l| !l.starts_with(line)).map(|l| format!("{l}\n")).collect();
            assert!(toml::from_str::<Database>(&less).is_err(), "{line}");
        }
    }

    #[test]
    fn without_a_choice_the_definition_decides() {
        let off = |e: Database| Database { default: false, ..e };
        let known = [entry("a.ndb", "malware", "any"), off(entry("s.ndb", "malware", "any")), entry("p.ndb", "spam", "mail")];
        let s = Selection::new(&known, None);
        assert_eq!(["a.ndb", "s.ndb", "p.ndb", "new.ndb"].map(|f| s.uses(f)), [true, false, true, true]);
        let e = Enabled { enabled: vec!["s.ndb".into(), "new.ndb".into()] };
        let s = Selection::new(&known, Some(&e));
        assert_eq!(["a.ndb", "s.ndb", "p.ndb", "new.ndb"].map(|f| s.uses(f)), [false, true, false, true]);
        assert_eq!(s.files().map(|f| f.0).collect::<Vec<_>>(), ["a.ndb", "s.ndb", "p.ndb", "new.ndb"]);
    }

    #[test]
    fn a_rule_name_is_matched_by_a_whole_part_only() {
        let n = |part: &str, category: &str| RuleName { part: part.into(), category: category.into() };
        let w = n("Weak", "vulnerability");
        for (rule, want) in [
            ("Demo.App.Weak.1", true),
            ("Weak", true),
            ("Demo.Weakness.1", false),
            ("Demo.NotWeak.1", false),
            ("Demo.weak.1", false),
            ("Demo.Weak-1", false),
            ("Demo.App.1", false),
        ] {
            assert_eq!(w.matches(rule), want, "{rule}");
        }
        assert_eq!(check_names(&[w.clone(), n("Pua", "pua")]), Ok(()));
        for bad in [vec![n("", "pua")], vec![n("a.b", "pua")], vec![n("A", "malware")], vec![n("A", "spam")], vec![w.clone(), w]] {
            assert!(check_names(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_choice_names_real_files() {
        let check = |v: &[&str]| Enabled { enabled: v.iter().map(|s| s.to_string()).collect() }.check();
        assert_eq!(check(&["a.ndb", "b.hdb"]), Ok(()));
        for bad in [&[][..], &["a.ndb", "a.ndb"], &["../a.ndb"], &["a"], &[""]] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }
}
