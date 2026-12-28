// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Known end date of the licence of a signature provider, and renewal notices
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — end date of a licence and renewal notices
// =============================================================================
//! A known end of the licence of a provider.
//!
//! iMVScan does not manage subscriptions. If the administrator has recorded a date (`expires`), it is
//! respected and announced. Without one there is no statement about the licence, and none is asked for.
//!
//! * The last day counts to its end, 24:00 UTC. "Today" is a UTC date that the caller protects
//!   against a clock that was set back.
//! * Nothing is stored about a notice: every run computes the current one, so none can be missed.

use serde::Serialize;

use super::ProviderDef;

/// Days before the end at which the notice changes.
const NOTICE_DAYS: [i64; 4] = [1, 7, 14, 30];

/// Everything that is not plainly free is commercial, also a value that is not known.
pub fn commercial(d: &ProviderDef) -> bool {
    d.provider.license_model != "free" || d.provider.category.contains("commercial")
}

/// Days since 1970-01-01 of a real date YYYY-MM-DD. Only such values can be compared as text.
pub fn day_number(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| s.get(r).filter(|x| x.bytes().all(|b| b.is_ascii_digit()))?.parse::<i64>().ok();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let last = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=last).contains(&d) {
        return None;
    }
    crate::metrics::parse_rfc3339(&format!("{s}T00:00:00Z")).map(|t| t.div_euclid(86_400))
}

/// "Sun, 06 Nov 1994 08:49:37 GMT" (the date of an HTTP header) as seconds since 1970.
pub fn http_date(v: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mut p = v.split_once(", ")?.1.split(' ');
    let (day, month, year, time, zone) = (p.next()?, p.next()?, p.next()?, p.next()?, p.next()?);
    let num = |s: &str, len: usize| (s.len() == len && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u64>().ok())?;
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    let days = day_number(&format!("{:04}-{month:02}-{:02}", num(year, 4)?, num(day, 2)?))?;
    let mut t = time.split(':');
    let (h, m, s) = (num(t.next()?, 2)?, num(t.next()?, 2)?, num(t.next()?, 2)?);
    if zone != "GMT" || p.next().is_some() || t.next().is_some() || h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some(u64::try_from(days).ok()? * 86_400 + h * 3600 + m * 60 + s)
}

/// The notice for a licence with so many days left: 30, 14, 7 or 1 days before the end. `None`:
/// more than 30 days, or already over.
fn notice(days_left: i64) -> Option<i64> {
    if days_left < 0 { None } else { NOTICE_DAYS.into_iter().find(|n| days_left <= *n) }
}

/// The licence of a provider whose end is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Licence {
    /// `valid` or `expired`.
    pub state: &'static str,
    pub valid_until: String,
    /// 0 on the last day, negative after it.
    pub days_left: i64,
    /// 30, 14, 7 or 1: the notice that applies today.
    pub renewal_notice: Option<i64>,
}

impl Licence {
    /// `None`: no date is recorded, or it is not a date.
    pub fn of(expires: Option<&str>, today: &str) -> Option<Self> {
        let until = expires?;
        let days_left = day_number(until)? - day_number(today)?;
        Some(Licence {
            state: if days_left < 0 { "expired" } else { "valid" },
            valid_until: until.into(),
            days_left,
            renewal_notice: notice(days_left),
        })
    }

    /// The renewal notice as text, if one applies.
    pub fn notice_text(&self) -> Option<String> {
        let n = self.renewal_notice?;
        let left = match self.days_left {
            0 => "today is the last day, until 24:00 UTC".into(),
            1 => "1 day left".into(),
            d => format!("{d} days left"),
        };
        Some(format!("the licence ends on {} ({n}-day notice, {left}); renew it and record the new date", self.valid_until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(model: &str, category: &str) -> ProviderDef {
        toml::from_str(&format!(
            "[provider]\nid = \"x\"\nname = \"X\"\ncategory = \"{category}\"\nlicense_model = \"{model}\"\n[acquisition]\nmethod = \"local-import\"\n\
             [compatibility]\nformats = [\"ndb\"]\n[policy]\nauthorization_required = true\nredistribution = false\n\
             allow_local_compilation = false\n[retention]\nexpiry_policy = \"provider-defined\"\n"
        ))
        .unwrap()
    }
    #[test]
    fn only_real_dates_are_dates() {
        assert_eq!(day_number("1970-01-01"), Some(0));
        assert_eq!(day_number("2028-03-01").unwrap() - day_number("2028-02-28").unwrap(), 2);
        assert_eq!(day_number("2027-03-01").unwrap() - day_number("2027-02-28").unwrap(), 1);
        for bad in [
            "2027-02-29",
            "2100-02-29",
            "2027-04-31",
            "2027-13-01",
            "2027-00-10",
            "2027-01-00",
            "never",
            "",
            "2027-1-01",
            "31.12.2027",
            "+027-01-01",
            "2027-01-01Z",
            "2027-01-0\u{e9}",
        ] {
            assert_eq!(day_number(bad), None, "{bad}");
        }
    }

    /// Every boundary: the notice changes exactly 30, 14, 7 and 1 days before the last valid day.
    #[test]
    fn the_notice_changes_at_30_14_7_and_1_days_and_the_last_day_counts() {
        for (today, left, notice, state) in [
            ("2027-02-12", 31, None, "valid"),
            ("2027-02-13", 30, Some(30), "valid"),
            ("2027-02-28", 15, Some(30), "valid"),
            ("2027-03-01", 14, Some(14), "valid"),
            ("2027-03-07", 8, Some(14), "valid"),
            ("2027-03-08", 7, Some(7), "valid"),
            ("2027-03-13", 2, Some(7), "valid"),
            ("2027-03-14", 1, Some(1), "valid"),
            ("2027-03-15", 0, Some(1), "valid"),
            ("2027-03-16", -1, None, "expired"),
        ] {
            let l = Licence::of(Some("2027-03-15"), today).unwrap();
            assert_eq!((l.days_left, l.renewal_notice, l.state), (left, notice, state), "{today}");
            assert_eq!(l.notice_text().is_some(), notice.is_some());
        }
    }

    #[test]
    fn only_a_plainly_free_provider_is_free() {
        for (model, category, want) in [
            ("free", "community", false),
            ("free", "official", false),
            ("byol", "community", true),
            ("free+byol", "free+commercial", true),
            ("free", "commercial", true),
            ("something-new", "community", true),
        ] {
            assert_eq!(commercial(&def(model, category)), want, "{model} {category}");
        }
    }

    #[test]
    fn without_a_date_there_is_no_statement() {
        assert_eq!(Licence::of(None, "2027-01-01"), None);
        assert_eq!(Licence::of(Some("soon"), "2027-01-01"), None);
    }
}
