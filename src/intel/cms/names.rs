// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: List of all plugin or theme names of a publisher, read whole and never as a sign of malware
// Implements: ADR-014, SEC-009, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — list format, parser and unit tests
// =============================================================================
//! The names of all plugins or themes that WordPress.org has or had, as a text file in the store:
//!
//! ```text
//! # publisher: wordpress.org
//! # kind: plugins
//! # date: 2026-12-23
//! # names: 3
//! akismet
//! hello-dolly
//! woocommerce
//! ```
//!
//! The names are sorted by their bytes. Their number is stated, so that a list which is cut off is
//! refused and does not make honest names look unknown. A name that is not in the list says nothing
//! about the package: commercial, own and renamed packages are not in it either.

use std::path::Path;

use serde::Serialize;

use super::layout::PackageKind;
use super::store::days;

/// Largest list that is read.
pub const NAMES_BYTES_MAX: u64 = 16 << 20;
/// An older list is still used, but the report says how old it is.
pub const NAMES_DAYS_MAX: i64 = 90;
const NAME_MAX: usize = 200;

/// What the report says about a list.
#[derive(Debug, Clone, Serialize)]
pub struct NamesReport {
    pub kind: PackageKind,
    /// The day on which the publisher had these names.
    pub date: String,
    pub names: u64,
    pub age_days: i64,
    /// More than [`NAMES_DAYS_MAX`] days: names that are newer are missing.
    pub old: bool,
}

pub struct Names {
    pub report: NamesReport,
    text: String,
    /// Where each name starts and ends.
    lines: Vec<(u32, u32)>,
}

impl Names {
    /// The list in the directory "dir"; None: there is none. "today": days since 1970.
    pub(super) fn load(dir: &Path, kind: PackageKind, today: i64) -> Result<Option<Names>, String> {
        let file = dir.join(format!("{}.txt", id(kind)));
        let named = |e: String| format!("{}: {e}", file.display());
        match crate::platform::read_regular(&file, true, NAMES_BYTES_MAX) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(named(e.to_string())),
            Ok(content) => Names::parse(content, kind, today).map(Some).map_err(named),
        }
    }

    /// Parse a list. An error never repeats its content.
    pub fn parse(content: Vec<u8>, kind: PackageKind, today: i64) -> Result<Names, String> {
        let text = String::from_utf8(content).map_err(|_| "it is not a text file in UTF-8")?;
        if !text.ends_with('\n') {
            return Err("its last line has no end, so the file may be cut off".into());
        }
        let mut head = [("publisher", None), ("kind", None), ("date", None), ("names", None)];
        let mut lines: Vec<(u32, u32)> = Vec::new();
        let mut at = 0;
        for (n, line) in text.split_terminator('\n').enumerate() {
            let bad = |what: &str| format!("line {}: {what}", n + 1);
            let start = at;
            at += line.len() + 1;
            if let Some(comment) = line.strip_prefix('#') {
                let (key, value) = comment.split_once(':').ok_or_else(|| bad("this is no \"# key: value\""))?;
                let place = head.iter_mut().find(|(k, _)| *k == key.trim()).ok_or_else(|| bad("this key is not known"))?;
                if place.1.replace(value.trim()).is_some() || !lines.is_empty() {
                    return Err(bad("a key is given twice or after a name"));
                }
                continue;
            }
            if line.is_empty()
                || line.len() > NAME_MAX
                || line.contains(['/', '\\'])
                || line.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(bad("this is not a name"));
            }
            if lines.last().and_then(|(a, b)| text.get(*a as usize..*b as usize)).is_some_and(|last| last >= line) {
                return Err(bad("the names are not sorted by bytes, or one is given twice"));
            }
            let end = u32::try_from(start + line.len()).map_err(|_| bad("the list is too large"))?;
            lines.push((u32::try_from(start).map_err(|_| bad("the list is too large"))?, end));
        }
        let [(_, publisher), (_, of), (_, date), (_, count)] = head;
        if publisher != Some("wordpress.org") {
            return Err("the line \"# publisher: wordpress.org\" is missing".into());
        }
        if of != Some(id(kind)) {
            return Err(format!("the line \"# kind: {}\" is missing", id(kind)));
        }
        let date = date.ok_or("the line \"# date: ...\" is missing")?.to_string();
        let day = days(&date).ok_or("the date is not YYYY-MM-DD")?;
        // One day more: the list can come from another time zone.
        if day > today + 1 {
            return Err("its date is in the future".into());
        }
        if lines.is_empty() || count.and_then(|c| c.parse().ok()) != Some(lines.len()) {
            return Err("the line \"# names: ...\" does not give the number of names in it, so the file may be cut off".into());
        }
        let age_days = (today - day).max(0);
        let report = NamesReport { kind, date, names: lines.len() as u64, age_days, old: age_days > NAMES_DAYS_MAX };
        Ok(Names { report, text, lines })
    }

    pub fn contains(&self, name: &str) -> bool {
        self.lines.binary_search_by(|(a, b)| self.text.get(*a as usize..*b as usize).unwrap_or_default().cmp(name)).is_ok()
    }
}

fn id(kind: PackageKind) -> &'static str {
    match kind {
        PackageKind::Plugin => "plugins",
        PackageKind::Theme => "themes",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "# publisher: wordpress.org\n# kind: plugins\n# date: 2026-12-01\n";
    const TODAY: i64 = 20_810;

    fn parse(text: &str) -> Result<Names, String> {
        Names::parse(text.as_bytes().to_vec(), PackageKind::Plugin, TODAY)
    }

    #[test]
    fn names_are_found_exactly() {
        let l = parse(&format!("{HEAD}# names: 4\na\nakismet\nhello-dolly\nzürich%e2\n")).unwrap();
        assert!(["a", "akismet", "hello-dolly", "zürich%e2"].iter().all(|n| l.contains(n)));
        assert!(["", "Akismet", "akisme", "akismet2", "elementor-pro", "zz", "# names: 4"].iter().all(|n| !l.contains(n)));
        assert_eq!((l.report.names, l.report.age_days, l.report.old), (4, 22, false));
        let old =
            |date: &str| parse(&format!("{}# names: 1\na\n", HEAD.replace("2026-12-01", date))).map(|l| (l.report.age_days, l.report.old));
        assert_eq!((old("2026-09-24"), old("2026-09-23")), (Ok((90, false)), Ok((91, true))));
        assert_eq!(old("2026-12-24"), Ok((0, false)));
        assert!(old("2026-12-25").unwrap_err().contains("future"));
    }

    #[test]
    fn an_empty_damaged_or_cut_list_is_refused() {
        let whole = format!("{HEAD}# names: 3\na\nb\nc\n");
        assert!(parse(&whole).is_ok());
        for n in 0..whole.len() {
            assert!(parse(&whole[..n]).is_err(), "cut at {n}");
        }
        for (from, to) in [
            ("names: 3", "names: 4"),
            ("names: 3", "names: x"),
            ("# names: 3\n", ""),
            ("wordpress.org", "example.org"),
            ("kind: plugins", "kind: themes"),
            ("2026-12-01", "yesterday"),
            ("a\nb", "b\na"),
            ("a\nb", "a\na"),
            ("b", "b b"),
            ("b", "../b"),
            ("b", "b\u{1b}[2J"),
            ("b\n", "\n"),
            ("b", "# names: 3"),
            ("b", "<html>\r"),
        ] {
            assert!(parse(&whole.replacen(from, to, 1)).is_err(), "{from} {to}");
        }
        assert!(parse(&format!("{HEAD}# names: 0\n")).is_err() && parse("").is_err());
        assert!(Names::parse(b"\xff\n".to_vec(), PackageKind::Plugin, TODAY).is_err());
        assert!(parse(&format!("{HEAD}# names: 1\n{}\n", "x".repeat(NAME_MAX + 1))).is_err());
    }
}
