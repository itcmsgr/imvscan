// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Which providers of a generation may be used now, and why the others may not
// Implements: ADR-037, ADR-041, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — eligibility evaluation at load, activation and rollback
// =============================================================================
//! Which providers of a generation may be used now (ADR-056).
//!
//! Fresh and permitted are two questions. Old data of an authorized provider is used, with a warning.
//! Data of a provider that is expired, disabled, revoked or not authorized is not used, however new
//! it is: not in a scan, not by activation, not by rollback.
//!
//! * The settings of now decide, not those at the time of the compile.
//! * Asked once per use: when a scan loads its rules, and before `current` changes. A scan keeps the
//!   rules it started with to its end; the next one asks again.
//! * A scan leaves the sources of such a provider closed and uses all others: exactly the rules that a
//!   compile without that provider has. Nothing on disk changes. Activation refuses the generation.
//! * What cannot be decided (settings that cannot be read, a source without a provider) is "no".
//! * The administrator's own rules (provider `local`) need no authorization.
//! * A commercial provider that is switched on is expected. If it may not be used, every scan says so,
//!   also when a compile has already left it out: a compile that runs with a package update must not
//!   turn an incomplete result into a clean one. Such a provider does not concern activation.
//! * The same holds for settings without a provider definition, unless they switch the provider off. That
//!   provider is left out and named; the settings of one provider never stop the others.
//! * What does not stop the rules (a licence that ends soon, old data, no data yet) is a warning and
//!   changes no result.
//! * The clock can be wrong. For the end of an authorization the latest time counts that this
//!   installation has recorded, in a generation or as the start of the last scan.

use std::collections::BTreeSet;

use serde::Serialize;

use super::GenManifest;
use crate::feeds::validity::Licence;
use crate::feeds::{LOCAL, ProviderStatus, Registry, Unusable, data_date, effective_snapshot, first_import};
use crate::metrics::parse_rfc3339;
use crate::platform::paths::Paths;
use crate::state::Db;

/// A provider that is in the generation, or that the administrator expects, and may not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotUsed {
    /// Empty: the generation does not record it.
    pub provider: String,
    /// The state of [`ProviderStatus::state`], `settings_invalid` or `not_recorded`.
    pub state: &'static str,
    pub reasons: Vec<String>,
    /// Active rules of the provider when the generation was compiled; null if not recorded.
    pub rules_not_used: Option<u64>,
    /// False: a compile has already left the provider out.
    pub in_generation: bool,
}

/// A provider whose rules are used although something about them is not as it should be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    pub provider: String,
    /// One of [`WARNING_STATES`].
    pub state: &'static str,
    pub text: String,
}

/// Its rules are used all the same.
const USED: [&str; 3] = ["expired_permitted", "renewal_due", "stale"];
/// The provider is switched on and gives no rules to this scan.
const WITHOUT_RULES: [&str; 5] = ["no_data", "not_compiled", "no_active_rules", "not_supported", "left_out"];

pub fn warning_states() -> impl Iterator<Item = &'static str> {
    USED.into_iter().chain(WITHOUT_RULES)
}

/// Age of the imported data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Database {
    /// `no_data`, `not_judged` (no maximum age or no import time), `fresh` or `stale`.
    pub state: &'static str,
    /// First import of the data in the generation; if it has none, of the newest snapshot.
    pub imported_at: Option<String>,
    /// When the provider made the newest file, if its server said so ([`feeds::data_date`](crate::feeds::data_date)).
    #[serde(skip)]
    pub data_date: Option<String>,
    /// Days since `data_date`, without one since `imported_at`.
    pub age_days: Option<i64>,
    pub max_age_days: Option<u32>,
}

/// Whether the rules can work at all, whatever the licence says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Availability {
    /// `settings_invalid`, `disabled`, `not_supported`, `no_data`, `not_compiled`,
    /// `no_active_rules` or `available`.
    pub state: &'static str,
    /// Active rules in the generation; null if it has none of this provider.
    pub rules_active: Option<u64>,
}

/// The separate states of a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderState {
    pub provider: String,
    /// Its rules are in the generation and may be used now.
    pub used: bool,
    /// Null: no end date is recorded.
    pub licence: Option<Licence>,
    pub database: Database,
    pub availability: Availability,
}

impl ProviderState {
    /// False: nothing about it is known that a person needs to see.
    pub fn worth_a_line(&self) -> bool {
        self.licence.is_some() || self.database.state != "not_judged" || self.availability.state != "available"
    }
}

/// A provider of the registry with everything that is known about it.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderReport {
    #[serde(flatten)]
    pub status: ProviderStatus,
    pub database: Database,
    pub availability: Availability,
}

/// The name of a provider for a person.
pub fn provider_name(p: &str) -> &str {
    if p.is_empty() { "(not recorded)" } else { p }
}

impl NotUsed {
    /// `PROVIDER: REASON; REASON`
    pub fn text(&self) -> String {
        format!("{}: {}", provider_name(&self.provider), self.reasons.join("; "))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Eligibility {
    pub not_used: Vec<NotUsed>,
    pub warnings: Vec<Warning>,
    /// The providers of the generation and those that are switched on.
    pub states: Vec<ProviderState>,
}

impl Eligibility {
    /// Only what concerns the data in the generation: the question of activation.
    pub fn of_generation(mut self) -> Self {
        self.not_used.retain(|n| n.in_generation);
        self
    }

    pub fn allows(&self, provider: &str) -> bool {
        self.not_used.iter().all(|n| n.provider != provider)
    }

    pub fn reasons(&self) -> String {
        self.not_used.iter().map(NotUsed::text).collect::<Vec<_>>().join(" | ")
    }

    /// What the administrator can do about the providers that are not used.
    pub fn next_step(&self, paths: &Paths) -> String {
        let compile = "run `imvscan signatures compile`";
        let reg = Registry::load_usable(paths).0;
        let undefined = |n: &NotUsed| reg.undefined.get(&n.provider) == Some(&true);
        // Switched off, removed or not recorded: nothing to correct in a settings file.
        let settled = |n: &&NotUsed| n.provider.is_empty() || n.state == "withdrawn_by_admin";
        let mut steps = Vec::new();
        let mut without = Vec::new();
        for n in self.not_used.iter().filter(|n| undefined(n)) {
            let file = paths.etc_feeds.join(format!("{}.toml", n.provider));
            let then = if n.in_generation { format!(", then {compile}") } else { String::new() };
            without.push(format!(
                "to go on without {}, which has no definition any more, run `{}` or delete {}{then}",
                n.provider,
                crate::reporting::command("imvscan-update disable", &n.provider, "PROVIDER"),
                file.display()
            ));
        }
        for n in self.not_used.iter().filter(|n| !settled(n)) {
            let correct = match n.state {
                "settings_invalid" => "correct the settings (a compile needs them too)",
                _ => "record the valid authorization",
            };
            let then = if n.in_generation { String::new() } else { format!(", then {compile}") };
            let file = paths.etc_feeds.join(format!("{}.toml", n.provider));
            steps.push(format!("to use the rules of {}, {correct} in {}{then}", n.provider, file.display()));
        }
        if steps.is_empty() && without.is_empty() {
            return format!("{compile} to go on without them");
        }
        if !steps.is_empty() {
            steps.push(format!("to go on without them, set `enabled = false` under [feed] in that file and {compile}"));
        }
        steps.extend(without);
        steps.join("; ")
    }
}

/// The date that decides about the end of an authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    /// Now, RFC 3339 UTC.
    pub now: String,
    /// A later time that this installation has recorded, and where.
    pub later: Option<(String, String)>,
}

/// A clock that is behind by less than this is not worth a warning; its later time counts all the same.
const CLOCK_WARN_S: i64 = 86_400;

impl Clock {
    /// Asks what is recorded only if an authorization with an end depends on it.
    pub fn of(paths: &Paths, reg: &Registry, now: &str) -> Clock {
        let ends = reg.admin.values().any(|a| a.authorization.as_ref().is_some_and(|x| x.expires.is_some()));
        let mut c = Clock { now: now.to_string(), later: None };
        if !ends {
            return c;
        }
        let mut latest = parse_rfc3339(now).unwrap_or(i64::MIN);
        let mut seen = |t: String, what: String| {
            if let Some(s) = parse_rfc3339(&t).filter(|s| *s > latest) {
                latest = s;
                c.later = Some((t, what));
            }
        };
        for id in super::list(paths).unwrap_or_default() {
            if let Ok(m) = super::read_manifest(paths, &id) {
                seen(m.created_at, format!("generation {id}"));
            }
        }
        // No database yet, or one that cannot be read: nothing is recorded.
        if let Ok(Some(row)) = Db::open_read(&paths.db_file()).and_then(|d| d.last_scan(false)) {
            seen(row.started_at, format!("scan {}", row.id));
        }
        c
    }

    fn latest(&self) -> &str {
        self.later.as_ref().map_or(&self.now, |l| &l.0)
    }

    /// YYYY-MM-DD (UTC)
    pub fn date(&self) -> &str {
        let t = self.latest();
        t.get(..10).unwrap_or(t)
    }

    fn text(&self) -> Option<String> {
        let (t, what) = self.later.as_ref()?;
        Some(format!("the clock says {}, but {what} was recorded at {t}: the later time counts", self.now))
    }

    pub fn warning(&self) -> Option<String> {
        let behind = parse_rfc3339(&self.later.as_ref()?.0)?.saturating_sub(parse_rfc3339(&self.now)?);
        self.text().filter(|_| behind > CLOCK_WARN_S)
    }
}

/// The registry as it is now, for one or more generations.
pub struct Evaluator<'a> {
    paths: &'a Paths,
    reg: Registry,
    pub unusable: Unusable,
    pub clock: Clock,
}

impl<'a> Evaluator<'a> {
    pub fn new(paths: &'a Paths) -> Self {
        let (reg, unusable) = Registry::load_usable(paths);
        let clock = Clock::of(paths, &reg, &crate::state::now());
        Evaluator { paths, reg, unusable, clock }
    }

    pub fn providers(&self) -> Vec<ProviderStatus> {
        self.reg.status(self.paths, self.clock.date())
    }

    /// Why the settings of `provider` cannot be used, if so.
    fn broken(&self, provider: &str) -> Option<&String> {
        let u = &self.unusable;
        let known = self.reg.defs.contains_key(provider);
        u.defs.get(provider).or_else(|| u.defs.get("")).or_else(|| u.admin.get("")).or_else(|| u.admin.get(provider).filter(|_| known))
    }

    /// The reasons of a provider that is not eligible, with the clock if it made the difference.
    fn reasons(&self, st: &ProviderStatus) -> Vec<String> {
        let mut v = st.blocked_by.clone();
        let today = self.clock.now.get(..10).unwrap_or_default();
        if st.authorization_expires.as_deref().is_some_and(|e| e >= today && e < self.clock.date()) {
            v.extend(self.clock.text());
        }
        v
    }

    fn provider(&self, provider: &str) -> Result<ProviderStatus, (&'static str, Vec<String>)> {
        if provider.is_empty() {
            return Err(("not_recorded", vec!["the generation does not record whose rules these are".into()]));
        }
        if let Some(e) = self.broken(provider) {
            return Err(("settings_invalid", vec![format!("its settings cannot be used: {e}")]));
        }
        match self.reg.get(provider, self.paths, self.clock.date()) {
            None => Err(("withdrawn_by_admin", self.reg.undefined_reasons(self.paths, provider))),
            Some(st) if !st.eligible => Err((st.state, self.reasons(&st))),
            Some(st) => Ok(st),
        }
    }

    /// The rules of `provider` in `m`: the snapshot they come from and how many are active.
    fn in_generation<'m>(m: &'m GenManifest, provider: &str) -> Option<(Option<&'m str>, Option<u64>)> {
        let s = m.sources.iter().find(|s| s.provider == provider)?;
        Some((s.snapshot.as_deref(), m.coverage["by_provider"][provider]["rules_active"].as_u64()))
    }

    fn database(&self, st: &ProviderStatus, m: Option<&GenManifest>) -> Database {
        let used = m.and_then(|m| Self::in_generation(m, &st.id)).and_then(|g| g.0).map(String::from);
        let inside = used.is_some();
        let newest = if inside { None } else { effective_snapshot(self.paths, st).ok().flatten().map(|x| x.1) };
        let data_date = match (&newest, m.filter(|_| inside)) {
            (Some(n), _) => data_date(self.paths, &st.id, &n.id, n.files.iter().map(|f| (f.name.as_str(), f.sha256.as_str()))),
            (None, m) => m.and_then(|m| m.data_date(self.paths, &st.id)),
        };
        let snapshot = used.or(newest.map(|n| n.id));
        // Importing the same files again does not make them newer.
        let imported_at = snapshot.as_deref().and_then(|id| first_import(self.paths, &st.id, id));
        let now = parse_rfc3339(self.clock.latest());
        let age_days =
            data_date.as_deref().or(imported_at.as_deref()).and_then(parse_rfc3339).zip(now).map(|(t, now)| now.saturating_sub(t) / 86_400);
        let state = match (&snapshot, age_days, st.max_age_days) {
            (None, ..) => "no_data",
            (_, Some(age), Some(max)) => {
                if age > i64::from(max) {
                    "stale"
                } else {
                    "fresh"
                }
            }
            _ => "not_judged",
        };
        Database { state, imported_at, data_date, age_days, max_age_days: st.max_age_days }
    }

    fn availability(&self, st: &ProviderStatus, m: Option<&GenManifest>, data: &Database) -> Availability {
        let inside = m.and_then(|m| Self::in_generation(m, &st.id));
        let rules_active = inside.and_then(|g| g.1);
        let state = if self.broken(&st.id).is_some() {
            "settings_invalid"
        } else if !st.enabled {
            "disabled"
        } else if st.formats_supported.is_empty() {
            "not_supported"
        } else if inside.is_some() {
            if rules_active == Some(0) { "no_active_rules" } else { "available" }
        } else if data.state == "no_data" {
            "no_data"
        } else {
            "not_compiled"
        };
        Availability { state, rules_active }
    }

    /// Every provider of the registry, seen with the generation `m`.
    pub fn report(&self, m: Option<&GenManifest>) -> Vec<ProviderReport> {
        let one = |status: ProviderStatus| {
            let database = self.database(&status, m);
            let availability = self.availability(&status, m, &database);
            ProviderReport { status, database, availability }
        };
        self.providers().into_iter().map(one).collect()
    }

    /// Providers that are switched on and have no definition: what they would add is not known.
    fn undefined(&self, inside: &BTreeSet<&str>) -> Vec<NotUsed> {
        let expected = self.reg.undefined.iter().filter(|(id, on)| **on && !inside.contains(id.as_str()));
        let one = |(id, _): (&String, &bool)| NotUsed {
            provider: id.clone(),
            state: "withdrawn_by_admin",
            reasons: self.reg.undefined_reasons(self.paths, id),
            rules_not_used: None,
            in_generation: false,
        };
        expected.map(one).collect()
    }

    /// [`Evaluator::check`], also before there is a generation.
    pub fn check_active(&self, m: Option<&GenManifest>) -> Eligibility {
        m.map_or_else(|| Eligibility { not_used: self.undefined(&BTreeSet::new()), ..Default::default() }, |m| self.check(m))
    }

    pub fn check(&self, m: &GenManifest) -> Eligibility {
        let mut out = Eligibility::default();
        let inside: BTreeSet<&str> = m.sources.iter().map(|s| s.provider.as_str()).filter(|p| *p != LOCAL).collect();
        for provider in &inside {
            if let Err((state, reasons)) = self.provider(provider) {
                out.not_used.push(NotUsed {
                    provider: provider.to_string(),
                    state,
                    reasons,
                    rules_not_used: Self::in_generation(m, provider).and_then(|g| g.1),
                    in_generation: true,
                });
            }
        }
        out.not_used.extend(self.undefined(&inside));
        for r in self.report(Some(m)) {
            let (st, id) = (&r.status, r.status.id.as_str());
            let inside = inside.contains(id);
            if !inside && !st.enabled {
                // Settings that cannot be read do not say whether it is switched on: its data does.
                if st.commercial && self.broken(id).is_some() && self.snapshots(id) {
                    let (state, reasons) = self.provider(id).err().unwrap_or_default();
                    out.not_used.push(NotUsed { provider: id.into(), state, reasons, rules_not_used: None, in_generation: false });
                }
                continue;
            }
            let used = inside && out.allows(id);
            if !inside && !st.eligible && st.commercial && st.state != "not_supported" {
                let reasons = self.reasons(st);
                out.not_used.push(NotUsed { provider: id.into(), state: st.state, reasons, rules_not_used: None, in_generation: false });
            } else if used || !inside {
                out.warnings.extend(self.warnings(&r, inside));
            }
            out.states.push(ProviderState {
                provider: id.into(),
                used,
                licence: st.licence.clone(),
                database: r.database,
                availability: r.availability,
            });
        }
        out
    }

    /// What there is to say about a provider that may be used, or that no scan expects.
    fn warnings(&self, r: &ProviderReport, inside: bool) -> Vec<Warning> {
        let (st, id) = (&r.status, &r.status.id);
        let mut v: Vec<(&'static str, String)> = Vec::new();
        if st.eligible {
            v.extend(st.warnings.iter().map(|w| (w.state, w.text.clone())));
        }
        let (what, at) = match (&r.database.data_date, &r.database.imported_at) {
            (Some(at), _) => ("its newest file is from", Some(at)),
            (None, at) => ("its rules were imported on", at.as_ref()),
        };
        if let (true, Some(at), Some(max)) = (inside && r.database.state == "stale", at, r.database.max_age_days) {
            v.push(("stale", format!("{what} {} and older than {max} days; import new ones and compile", &at[..10])));
        }
        let compile = "run `imvscan signatures compile`";
        match r.availability.state {
            // A free provider that was never authorized is no news; one with data that is left out is.
            _ if !inside && !st.eligible && !st.commercial => {
                if self.snapshots(id) {
                    v.push((
                        "left_out",
                        format!("it is switched on, but its imported rules may not be used: {}", self.reasons(st).join("; ")),
                    ));
                }
            }
            _ if !st.commercial => {}
            "no_data" => v.push((
                "no_data",
                format!(
                    "it is switched on, but no rules are imported: `{} DIRECTORY`, then {compile}",
                    crate::reporting::command("imvscan feeds import", id, "PROVIDER")
                ),
            )),
            "not_compiled" => v.push(("not_compiled", format!("its imported rules are not in the active generation: {compile}"))),
            "no_active_rules" => v.push(("no_active_rules", "none of its rules can be used by this version".into())),
            "not_supported" => v.push(("not_supported", "it is switched on, but this version can read none of its formats".into())),
            _ => {}
        }
        v.into_iter().map(|(state, text)| Warning { provider: id.clone(), state, text }).collect()
    }

    fn snapshots(&self, id: &str) -> bool {
        std::fs::read_dir(crate::feeds::handoff_dir(self.paths, id)).is_ok_and(|mut d| d.next().is_some())
    }

    /// Data that the terms of a provider demand to delete: the provider and the places. Nothing here
    /// deletes it.
    pub fn to_delete(&self) -> Vec<(String, Vec<String>)> {
        let mut v: Vec<(String, Vec<String>)> = Vec::new();
        for st in self.providers().into_iter().filter(|st| st.deletion_required) {
            let mut places = Vec::new();
            if self.snapshots(&st.id) {
                places.push(crate::feeds::handoff_dir(self.paths, &st.id).display().to_string());
            }
            for id in super::list(self.paths).unwrap_or_default() {
                if super::read_manifest(self.paths, &id).is_ok_and(|m| m.sources.iter().any(|s| s.provider == st.id)) {
                    places.push(super::gens_dir(self.paths).join(&id).display().to_string());
                }
            }
            if !places.is_empty() {
                v.push((st.id, places));
            }
        }
        v
    }
}

/// Which providers of `m` may be used now.
pub fn check(paths: &Paths, m: &GenManifest) -> Eligibility {
    Evaluator::new(paths).check(m)
}
