// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Which set of included rules a generation is made from: program package, signed set, or the files of the active generation
// Implements: ADR-037, ADR-040
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — choice of the included rule set and its state
// =============================================================================
//! The rules that come with iMVScan are one complete set: that of the program package, or a signed set
//! ([`crate::ruleset`]) with a higher version. Never a mix of two.
//!
//! What this program does on its own account never goes back to an older set. If the set of the active
//! generation is gone or refused and only an older one is left, the files are taken from the active
//! generation, which has its own copy; the other providers are updated as before. The administrator goes
//! back with `imvscan signatures compile` after the set was removed.
//!
//! One exception: rules that were signed with a key that is revoked now are not kept. The next compile takes the
//! best good set, or the rules of the program package.

use serde::{Deserialize, Serialize};

use super::*;
use crate::feeds::{BUNDLED, FeedError, ProviderStatus, SnapshotFile, SnapshotManifest};
use crate::ruleset::openpgp::Signer;
use crate::ruleset::{self, Found, Origin, RuleSetError, SetSource, Sets, Verified, Version};

/// The set that the included rules of a generation come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenRuleSet {
    pub version: String,
    pub origin: Origin,
    /// Who signed the set; absent for the rules of the program package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
    /// What the list of the set says about each source. Empty: an older version compiled it, or the list names none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SetSource>,
    /// SHA-256 of the YARA files of a signed set that were not compiled (provider switched off). A scan of
    /// the whole system meets them in the set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_yara: Vec<String>,
}

impl GenRuleSet {
    pub fn version(&self) -> Option<Version> {
        Version::parse(&self.version)
    }
}

/// When the files of the active generation are kept although another set is there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Keep {
    /// The administrator asked for a compile: only if the set was refused. A set that was removed on
    /// purpose is given up.
    IfRefused,
    /// This program compiles on its own account: if every set that can be used is older.
    IfNewer,
    /// The update of one provider, which changes nothing else.
    Always,
}

/// Where a compile takes the included rules from.
pub(super) struct Included {
    sets: Sets,
    kept: Option<(PathBuf, GenManifest)>,
    /// The key of the rules in use is revoked: why.
    pub(super) revoked: Option<String>,
}

impl Included {
    pub(super) fn read(paths: &Paths, reg: &Registry, today: &str, keep: Keep) -> Result<Included, GenError> {
        let active = match current(paths)? {
            // One that cannot be read has nothing to keep.
            Some(id) => read_checked(paths, &id).ok(),
            None => None,
        };
        let signer = active.as_ref().and_then(|(_, m)| signer(m));
        let can_keep = active.as_ref().is_some_and(|(_, m)| can_keep(paths, reg, today, m));
        if keep == Keep::Always && can_keep && signer.is_none() {
            return Ok(Included { sets: Sets::default(), kept: active, revoked: None });
        }
        let sets = Sets::read(paths);
        let revoked = signer.and_then(|s| sets.revoked(s));
        let active = active.filter(|_| can_keep && revoked.is_none());
        if keep == Keep::Always && active.is_some() {
            return Ok(Included { sets, kept: active, revoked });
        }
        let newer = |m: &GenManifest| active_version(m) > sets.best_version();
        let kept = active.filter(|(_, m)| newer(m) && (keep != Keep::IfRefused || sets.refused().next().is_some()));
        Ok(Included { sets, kept, revoked })
    }

    /// Whether the key of the rules in `m` is revoked.
    pub(super) fn is_revoked(&self, m: &GenManifest) -> bool {
        signer(m).is_some_and(|s| self.sets.revoked(s).is_some())
    }

    /// The snapshot of a provider that a compile uses.
    pub(super) fn snapshot(&self, paths: &Paths, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
        if st.acquisition_method != BUNDLED {
            return feeds::latest_snapshot(paths, st);
        }
        if let Some((dir, m)) = &self.kept {
            return Ok(compiled(dir, m, &st.id));
        }
        match self.sets.best() {
            Some((f, v)) => signed(f, v, st),
            None => feeds::bundled_snapshot(&paths.share_signatures, st),
        }
    }

    pub(super) fn version(&self) -> Option<String> {
        match &self.kept {
            Some((_, m)) => m.rule_set.as_ref().map(|r| r.version.clone()),
            None => self.sets.best_version().map(|v| v.to_string()),
        }
    }

    /// The sources of the set that a compile uses.
    fn sources(&self) -> &[SetSource] {
        match &self.kept {
            Some((_, m)) => m.rule_set.as_ref().map_or(&[], |r| &r.sources),
            None => self.sets.best_sources(),
        }
    }

    /// Whether the set says that this source is not used any more. Its rules then go without being damage.
    pub(super) fn withdrawn(&self, provider: &str) -> bool {
        self.sources().iter().any(|s| s.id == provider && s.withdrawn.is_some())
    }

    /// What the manifest of the new generation records.
    pub(super) fn record(&self, sources: &[GenSource]) -> Option<GenRuleSet> {
        if let Some((_, m)) = &self.kept {
            return m.rule_set.clone();
        }
        let version = self.version()?;
        let (origin, signer, other_yara) = match self.sets.best() {
            None => (Origin::Program, None, Vec::new()),
            Some((f, v)) => {
                let compiled = |sha: &str| sources.iter().any(|s| s.sha256 == sha);
                (f.origin, Some(v.signer.clone()), v.set.yara().map(|f| f.sha256.clone()).filter(|s| !compiled(s)).collect())
            }
        };
        Some(GenRuleSet { version, origin, signer, sources: self.sources().to_vec(), other_yara })
    }

    /// Files that the kept generation had left out: a later selection can want them.
    pub(super) fn left_out(&self, reg: &Registry) -> Vec<GenDatabase> {
        let included = |id: &str| reg.defs.get(id).is_some_and(|d| d.acquisition.method == BUNDLED);
        let all = self.kept.iter().flat_map(|(_, m)| &m.databases);
        all.filter(|d| !d.selected && included(&d.provider)).cloned().collect()
    }
}

pub(super) fn active_version(m: &GenManifest) -> Option<Version> {
    m.rule_set.as_ref()?.version()
}

fn signer(m: &GenManifest) -> Option<&Signer> {
    m.rule_set.as_ref()?.signer.as_ref()
}

/// Whether the key of the rules in `m` is known as revoked. Without OpenPGP: a scan asks this every time.
pub(super) fn known_revoked(paths: &Paths, m: &GenManifest) -> bool {
    signer(m).is_some_and(|s| matches!(ruleset::known_revoked(paths, s), Ok(Some(_))))
}

/// Whether `m` has all included rules that may be used now. A provider that was switched off when it was
/// compiled is missing in it, and so is a file that was not selected.
fn can_keep(paths: &Paths, reg: &Registry, today: &str, m: &GenManifest) -> bool {
    let absent = |id: &str| {
        let e = m.excluded_providers.iter().find(|e| e.provider == id && m.snapshot_of(id).is_none());
        e.is_some_and(|e| !e.reasons.iter().all(|r| r == NO_SNAPSHOT || r == NONE_SELECTED))
    };
    let missing = |st: &ProviderStatus| {
        absent(&st.id) || m.databases.iter().any(|d| d.provider == st.id && !d.selected && st.selection.uses(&d.file))
    };
    m.sources.iter().all(|s| !s.provider.is_empty())
        && !reg.status(paths, today).iter().filter(|s| s.acquisition_method == BUNDLED && s.eligible).any(missing)
}

/// The files of an included provider in a generation, as a snapshot.
pub fn compiled(dir: &Path, m: &GenManifest, provider: &str) -> Option<(PathBuf, SnapshotManifest)> {
    let id = m.snapshot_of(provider)?.to_string();
    let base = format!("sources/{provider}/");
    let files = m.sources.iter().filter(|s| s.provider == provider).filter_map(|s| {
        let name = s.path.strip_prefix(&base)?.to_string();
        Some(SnapshotFile { name, format: s.format.clone(), size: s.size, sha256: s.sha256.clone() })
    });
    let files = files.collect();
    let manifest = SnapshotManifest { provider: provider.into(), id, imported_at: m.created_at.clone(), files, skipped: Vec::new() };
    Some((dir.join(&base), manifest))
}

/// The snapshot of a provider in a set that passed its check. Its list is compared again with the signed
/// digest, because it is read again; the compile does the same with every rule file.
fn signed(f: &Found, v: &Verified, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    let Some(list) = v.set.file(&format!("signatures/{}/manifest.json", st.id)) else { return Ok(None) };
    let p = f.dir.join(&list.path);
    // One small list: it is read in one go also in a job.
    let (_, sha256) = sha256_file(&p, &Gate::open()).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
    let snapshot = feeds::bundled_snapshot(&f.dir.join("signatures"), st)?;
    let Some((dir, m)) = snapshot.filter(|_| sha256 == list.sha256) else {
        return Err(FeedError(format!("{}: was changed after the check of the rule set", p.display())));
    };
    let listed = |x: &SnapshotFile| v.set.file(&format!("signatures/{}/{}", st.id, x.name)).is_some_and(|l| l.sha256 == x.sha256);
    match m.files.iter().find(|x| !listed(x)) {
        Some(x) => Err(FeedError(format!("{}: {} is not the file of the signed list", p.display(), x.name))),
        None => Ok(Some((dir, m))),
    }
}

/// What changed in the included rules, with numbers: the version, and every provider that has fewer rules.
/// `revoked`: why the rules of `before` could not stay.
pub(super) fn changes(reg: &Registry, before: &GenManifest, after: &GenManifest, revoked: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let version = |m: &GenManifest| m.rule_set.as_ref().map(|r| (r.version(), format!("{} ({})", r.version, r.origin.text())));
    match (version(before), version(after)) {
        (Some((_, from)), Some((_, to))) if revoked.is_some() => out.push(format!(
            "the included rules of version {from} are not used any more, REVOKED: {}. In use now: {to}",
            revoked.unwrap_or_default()
        )),
        (Some((a, from)), Some((b, to))) if a != b => out.push(if b > a {
            format!("the included rules went from version {from} to {to}")
        } else {
            format!("the included rules went BACK from version {from} to {to}: the newer set is not installed any more")
        }),
        _ => return out,
    }
    for d in reg.defs.values().filter(|d| d.acquisition.method == BUNDLED) {
        let id = &d.provider.id;
        let ((a, _), (b, _)) = (before.rules_of(id), after.rules_of(id));
        let sources = after.rule_set.iter().flat_map(|r| &r.sources);
        if let Some(why) = sources.filter(|s| s.id == *id).find_map(|s| s.withdrawn.as_deref()) {
            if a > 0 {
                out.push(format!("{id} is not part of the included rules any more: {why}. Its {a} rules are not used"));
            }
            continue;
        }
        if b < a && !after.excluded_providers.iter().any(|e| e.provider == *id && e.reasons.iter().all(|r| r != NO_SNAPSHOT)) {
            out.push(format!("{id} has fewer active rules in the new set: {a} before, {b} now"));
        }
    }
    out
}

/// Rules older than this give a warning, if their list has no dates of its own. The number is chosen, not measured.
pub const OLD_AFTER_DAYS: i64 = 90;

/// The included rules in use, for `status`, `signatures status` and `doctor`. Made in the same run: a
/// signature is called verified only if it was checked now.
#[derive(Debug, Clone, Serialize)]
pub struct IncludedRules {
    /// Null: no active generation, or it does not record its set.
    pub in_use: Option<InUse>,
    /// Version of the rules in the program package.
    pub program_package: Option<String>,
    pub not_used: Vec<SetNotUsed>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InUse {
    pub version: String,
    pub date: String,
    /// Null: the clock is before that date.
    pub age_days: Option<i64>,
    pub origin: Origin,
    /// `verified`: checked in this run. `program_package`: part of the program, no signature of its own.
    /// `revoked`: the key that signed them is revoked now, see `detail`. `not_checked`: see `detail`.
    pub signature: &'static str,
    /// Fingerprint of the signing key.
    pub signed_by: Option<String>,
    pub detail: Option<String>,
    /// Empty: the list of the set names no sources.
    pub sources: Vec<SourceState>,
}

/// One source of the rules in use. Everything except `checked_days` and `state` comes from the list of the set.
#[derive(Debug, Clone, Serialize)]
pub struct SourceState {
    pub provider: String,
    pub revision: String,
    /// Day of the content.
    pub data_date: String,
    pub licence: String,
    pub rules: u64,
    /// Version of the set in which this content came first.
    pub since: String,
    /// When iMVScan last compared the source with the set. Not a check by this server.
    pub checked_at: String,
    /// Null: the clock is before that day.
    pub checked_days: Option<i64>,
    pub valid_until: String,
    /// `checked`, `check_overdue`, `withdrawn`, or `unknown` if the clock cannot be right.
    pub state: &'static str,
    /// Why it was withdrawn.
    pub reason: Option<String>,
}

fn source_state(s: &SetSource, today: &str) -> SourceState {
    let day = |d: &str| crate::feeds::validity::day_number(d);
    let checked_days = day(today).zip(day(&s.checked_at)).map(|(t, d)| t - d).filter(|n| *n >= 0);
    let state = match (&s.withdrawn, checked_days) {
        (Some(_), _) => "withdrawn",
        (None, None) => "unknown",
        (None, Some(_)) if day(today) > day(&s.valid_until) => OVERDUE,
        (None, Some(_)) => "checked",
    };
    SourceState {
        provider: s.id.clone(),
        revision: s.revision.clone(),
        data_date: s.revision_date.clone(),
        licence: s.licence.clone(),
        rules: s.rules,
        since: s.since.clone(),
        checked_at: s.checked_at.clone(),
        checked_days,
        valid_until: s.valid_until.clone(),
        state,
        reason: s.withdrawn.clone(),
    }
}

const OVERDUE: &str = "check_overdue";

/// What is said about the age of the included rules. A set with dates of its own sources is judged by them, another by its day.
fn too_old(version: &str, sources: &[SourceState], age_days: Option<i64>) -> Option<String> {
    if !sources.is_empty() {
        return overdue(version, sources);
    }
    // Only the age is known: not whether a newer version exists, nor whether these rules miss anything.
    let days = age_days.filter(|d| *d >= OLD_AFTER_DAYS)?;
    Some(format!("the included rules {version} are {days} days old; look for a newer version of iMVScan"))
}

/// Days from the version of a set until today. None: a clock that is behind it.
fn age(v: &Version, today: &str) -> Option<i64> {
    let day = |d: &str| crate::feeds::validity::day_number(d);
    day(today).zip(day(&v.date())).map(|(t, d)| t - d).filter(|n| *n >= 0)
}

/// The same for the rules of a generation, without a look at sets and signatures.
fn age_warning(m: &GenManifest, today: &str) -> Option<String> {
    let r = m.rule_set.as_ref()?;
    let sources: Vec<SourceState> = r.sources.iter().map(|s| source_state(s, today)).collect();
    too_old(&r.version, &sources, age(&r.version()?, today))
}

/// One text for all sources whose check is too old. Only that is known: not whether a source has changed.
fn overdue(version: &str, sources: &[SourceState]) -> Option<String> {
    let late: Vec<&SourceState> = sources.iter().filter(|s| s.state == OVERDUE).collect();
    let oldest = late.iter().min_by(|a, b| a.checked_at.cmp(&b.checked_at))?;
    let names: Vec<&str> = late.iter().map(|s| s.provider.as_str()).collect();
    Some(format!(
        "the included rules {version}: iMVScan last looked for changes of {} on {}, {} days ago; look for a newer version of iMVScan",
        names.join(", "),
        oldest.checked_at,
        oldest.checked_days.unwrap_or_default()
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct SetNotUsed {
    pub origin: Origin,
    /// As the set says itself; not proven if it was refused.
    pub version: Option<String>,
    /// `older`, `not_compiled`, or why it was refused ([`ruleset::RuleSetError::state`]).
    pub state: &'static str,
    pub text: String,
}

/// `today`: YYYY-MM-DD.
pub fn included_rules(paths: &Paths, today: &str) -> IncludedRules {
    look(paths, today).0
}

/// [`included_rules`], and those of its warnings that are about signed sets.
fn look(paths: &Paths, today: &str) -> (IncludedRules, Vec<String>) {
    let active = current(paths).ok().flatten().and_then(|id| read_manifest(paths, &id).ok());
    let sets = Sets::read(paths);
    let version = active.as_ref().and_then(active_version);
    let in_use = active.as_ref().and_then(|m| in_use(m, &sets, today));
    let old = in_use.as_ref().and_then(|u| too_old(&u.version, &u.sources, u.age_days));
    let mut warnings: Vec<String> = sets.problem.iter().map(|e| e.to_string()).collect();
    let revoked = in_use.as_ref().filter(|u| u.signature == REVOKED);
    if let Some(u) = revoked {
        let why = u.detail.as_deref().unwrap_or_default();
        warnings.push(format!(
            "the included rules in use, version {}, are REVOKED: {why}. Do not rely on them; to replace them: imvscan signatures compile",
            u.version
        ));
    }
    let signed_in_use = in_use.as_ref().filter(|u| u.origin != Origin::Program).and(version);
    let mut not_used = Vec::new();
    for f in &sets.signed {
        let name = f.claimed().map(|v| v.to_string());
        let shown = format!("the rule set {} of {}", name.as_deref().unwrap_or("(version not known)"), f.origin.text());
        let (state, text) = match &f.result {
            Ok(v) if Some(v.version) == version => continue,
            Ok(v) if Some(v.version) < version => ("older", format!("{shown} is older and is not used")),
            Ok(_) => {
                let t = format!("{shown} is newer than the rules in use, but not compiled; to use it: imvscan signatures compile");
                if active.is_some() {
                    warnings.push(t.clone());
                }
                ("not_compiled", t)
            }
            // The rules in use come from it.
            Err(e) if f.claimed() == signed_in_use && signed_in_use.is_some() => {
                if revoked.is_none() && sets.problem.is_none() {
                    warnings.push(format!("{shown} is refused now: {e}. Its rules were good when they were compiled and stay in use"));
                }
                continue;
            }
            Err(e) => {
                let t = format!("{shown} is NOT USED: {e}");
                if !matches!(e, RuleSetError::KeyStore { .. }) {
                    warnings.push(t.clone());
                }
                (e.state(), t)
            }
        };
        not_used.push(SetNotUsed { origin: f.origin, version: name, state, text });
    }
    let all = old.into_iter().chain(warnings.iter().cloned()).collect();
    (IncludedRules { in_use, program_package: sets.program.map(|v| v.to_string()), not_used, warnings: all }, warnings)
}

const REVOKED: &str = "revoked";

fn in_use(m: &GenManifest, sets: &Sets, today: &str) -> Option<InUse> {
    let r = m.rule_set.as_ref()?;
    let v = r.version()?;
    let age_days = age(&v, today);
    let of_version = |f: &&Found| f.claimed() == Some(v);
    // The signature speaks for the files of the generation only if they are the files of the signed list.
    let same = |s: &Verified| {
        let mut l = m.sources.iter().filter(|x| x.snapshot.as_deref().is_some_and(|i| i.starts_with("bundled-")));
        l.all(|x| {
            x.path.strip_prefix("sources/").and_then(|p| s.set.file(&format!("signatures/{p}"))).is_some_and(|f| f.sha256 == x.sha256)
        })
    };
    let revoked = r.signer.as_ref().and_then(|s| Some((s, sets.revoked(s)?)));
    let (signature, signed_by, detail) = match sets.signed.iter().find(of_version).map(|f| &f.result) {
        _ if r.origin == Origin::Program => ("program_package", None, None),
        _ if revoked.is_some() => (REVOKED, revoked.as_ref().map(|(s, _)| s.signing_key.clone()), revoked.map(|(_, why)| why)),
        Some(Ok(s)) if same(s) => ("verified", Some(s.signer.signing_key.clone()), None),
        Some(Ok(_)) => ("not_checked", None, Some("the installed set of this version has other files than the generation".to_string())),
        Some(Err(e)) => ("not_checked", None, Some(format!("the installed set of this version is refused: {e}"))),
        None => ("not_checked", None, Some("the set is not installed any more; it was checked when the generation was compiled".into())),
    };
    let sources = r.sources.iter().map(|s| source_state(s, today)).collect();
    Some(InUse { version: r.version.clone(), date: v.date(), age_days, origin: r.origin, signature, signed_by, detail, sources })
}

/// Warnings about signed sets, for a command that has just looked for newer rules: every set that is refused,
/// and one whose rules are in use although it is refused now.
pub fn set_warnings(paths: &Paths, now: &str) -> Vec<String> {
    look(paths, &now[..10.min(now.len())]).1
}

/// The same for a scan, and the age of the rules in use, because only the scan may write to somebody, for example by cron. It checks no signature if the active generation has the newest rules, their key is not
/// known as revoked, and the list of revoked keys can be read.
pub fn scan_warnings(paths: &Paths, now: &str) -> Vec<String> {
    let active = current(paths).ok().flatten().and_then(|id| read_manifest(paths, &id).ok());
    let revoked = active.as_ref().and_then(signer).map_or(Ok(None), |s| ruleset::known_revoked(paths, s));
    let mut out: Vec<String> = active.as_ref().and_then(|m| age_warning(m, &now[..10.min(now.len())])).into_iter().collect();
    if !matches!(revoked, Ok(None)) || ruleset::offers_newer(paths, active.as_ref().and_then(active_version)) {
        out.extend(set_warnings(paths, now));
    }
    out
}
