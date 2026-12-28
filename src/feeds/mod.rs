// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Single Feed Registry, eligibility evaluation and the local-import staging handoff
// Implements: ADR-037, ADR-034, ADR-040, ADR-041, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — registry and handoff implementation and lifecycle tests
// Assisted-by: ChatGPT (OpenAI) — signature-provider, BYOL and staging-handoff design
// Assisted-by: Claude Code (Anthropic) — managed-directory mode changes and same-descriptor import copy
// =============================================================================
//! Single Feed Registry (ADR-037) and the local-import staging handoff (ADR-034).
//!
//! * Package-owned provider definitions: `<share_feeds>/<id>.toml`.
//! * Administrator settings: `<etc_feeds>/<id>.toml` (enablement, authorization
//!   record, credential *reference*).
//! * Technical compatibility (which declared formats iMVScan can execute) is
//!   reported separately from legal eligibility (enabled + authorization +
//!   local-compilation permission). No provider is eligible by default.
//! * P1 acquisition is `local-import` only: files placed by the administrator are
//!   copied into an immutable handoff snapshot with a digest manifest.
//! * Credentials are never read in P1; only their presence and file mode are checked.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::governor::heavy::Gate;
use crate::platform::paths::Paths;
use crate::signatures::Format;

pub mod cost;
pub mod databases;
pub mod download;
pub mod validity;
pub mod view;
pub mod ways;

use databases::{Database, Selection};
use validity::{Licence, day_number};

/// Provider id reserved for administrator custom rules (`rules.d`).
pub const LOCAL: &str = "local";
/// Acquisition method of a provider whose snapshot is part of the package.
pub const BUNDLED: &str = "bundled";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDef {
    pub provider: ProviderInfo,
    pub acquisition: Acquisition,
    pub compatibility: Compatibility,
    pub policy: Policy,
    pub retention: Retention,
    /// The files of the provider that are known, with their class ([`databases`]).
    #[serde(default)]
    pub databases: Vec<Database>,
    /// Rules that are not for malware by the provider's own word in their names. Never for included rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_names: Vec<databases::RuleName>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    /// official | community | commercial | free+commercial | local
    pub category: String,
    /// free | byol | free+byol
    pub license_model: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acquisition {
    /// local-import (P1). Provider-mandated tools (e.g. freshclam) are recorded in `provider_tool`.
    pub method: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub credential_ref: Option<String>,
    #[serde(default)]
    pub provider_tool: Option<String>,
    /// How the files may be obtained ([`ways`]); absent: only by an import of the administrator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ways: Vec<ways::Way>,
    /// Address for `native-https`, with `{file}` and, for a provider with a key, `{key}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// A file of `databases` that the provider permits to request once, to see whether a new key is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    pub formats: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub authorization_required: bool,
    pub redistribution: bool,
    pub allow_local_compilation: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    /// What the terms say about the data after the authorization ends: `delete-on-expiry`,
    /// `continued-use-permitted` (with the administrator's reference to that term), or any other
    /// value (`none`, `provider-defined`, `not-documented`): not to be used any more.
    pub expiry_policy: String,
    /// Imported data older than this is used with a warning. Absent: age is not judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_days: Option<u32>,
}

pub const DELETE_ON_EXPIRY: &str = "delete-on-expiry";
pub const CONTINUED_USE: &str = "continued-use-permitted";

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminFeed {
    #[serde(default)]
    pub feed: AdminFeedSection,
    #[serde(default)]
    pub authorization: Option<Authorization>,
    #[serde(default)]
    pub exclusions: Option<ExclusionPolicy>,
    /// The files to use. Absent: see [`databases::Selection`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub databases: Option<databases::Enabled>,
}

/// Scope of this provider's `.ign/.ign2` exclusions (ADR-041). Default `provider`:
/// entries suppress only this provider's rules. `global` suppresses rules of every
/// provider; it is an explicit administrator decision, recorded in each generation
/// manifest together with every cross-provider suppression it caused (audit).
/// For the exclusion lists of the administrator's own rules (rules.d) it stands in feeds.d/local.toml.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionPolicy {
    pub scope: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminFeedSection {
    /// Absent: the package default (on only for a bundled free provider, see [`default_on`]).
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// Directory into which the provider's own tool writes; `feeds update` reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// authorized | evaluation | pending | revoked | none
    pub status: String,
    /// Evidence reference (contract, e-mail, ticket id). Required for authorized/evaluation.
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub granted: Option<String>,
    /// YYYY-MM-DD, inclusive.
    #[serde(default)]
    pub expires: Option<String>,
    /// Provider permission to normalize/compile locally (recorded evidence).
    #[serde(default)]
    pub local_compilation: bool,
    /// Where the provider expressly permits use after `expires` (contract, e-mail). Counts only
    /// with the expiry policy `continued-use-permitted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_use_reference: Option<String>,
    /// YYYY-MM-DD, inclusive: end of that permission. Absent: no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_use_until: Option<String>,
}

/// Something about a provider that does not prevent its use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusWarning {
    pub state: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub license_model: String,
    pub acquisition_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_tool: Option<String>,
    /// Technical compatibility: declared formats split by iMVScan support.
    pub formats_supported: Vec<String>,
    pub formats_deferred: Vec<String>,
    pub formats_unknown: Vec<String>,
    /// Legal/administrative eligibility, independent of technical support.
    pub enabled: bool,
    pub authorization_status: String,
    pub authorization_reference: String,
    pub local_compilation_permitted: bool,
    pub credential: String,
    /// Exclusion scope (`provider` default, `global` only by administrator policy).
    pub exclusion_scope: String,
    pub eligible: bool,
    pub blocked_by: Vec<String>,
    /// One word for the above (ADR-056): `eligible`, `expired_permitted` (in use, with a warning),
    /// `withdrawn_by_admin`, `unauthorized`, `revoked`, `expired`, `withdrawal_required`,
    /// `not_supported`.
    pub state: &'static str,
    pub authorization_expires: Option<String>,
    pub expiry_policy: String,
    pub warnings: Vec<StatusWarning>,
    /// It sells its data, or part of it ([`validity::commercial`]).
    pub commercial: bool,
    /// Null: no end date is recorded, or the authorization is revoked.
    pub licence: Option<Licence>,
    /// The authorization has ended and the terms demand that the data is deleted.
    pub deletion_required: bool,
    #[serde(skip)]
    pub max_age_days: Option<u32>,
    /// The known files of the provider and the choice of the administrator.
    #[serde(rename = "databases", skip_serializing_if = "Selection::is_empty")]
    pub selection: Selection,
    #[serde(skip)]
    pub import_dir: Option<PathBuf>,
    #[serde(skip)]
    pub ways: Vec<ways::Way>,
    #[serde(skip)]
    pub address: Option<String>,
    #[serde(skip)]
    pub test_file: Option<String>,
    /// Name of the key file in `secrets.d`.
    #[serde(skip)]
    pub credential_ref: Option<String>,
}

impl ProviderStatus {
    /// Whether new data of this provider may be imported now; if not, why.
    pub fn importable(&self) -> Result<(), String> {
        if !self.eligible {
            return Err(self.blocked_by.join("; "));
        }
        // Permission to go on using what is there is not permission to take new data.
        if self.state == "expired_permitted" {
            return Err(self.warnings.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join("; "));
        }
        Ok(())
    }

    /// What a refusal of files depends on besides the files: another program version or another
    /// selection may be able to use them.
    fn basis(&self) -> String {
        let files = self.selection.chosen().map(|v| v.join(",")).unwrap_or_default();
        format!("{}+{files}", env!("CARGO_PKG_VERSION"))
    }
}

#[derive(Debug)]
pub struct FeedError(pub String);
impl std::fmt::Display for FeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
fn err<T>(s: impl Into<String>) -> Result<T, FeedError> {
    Err(FeedError(s.into()))
}

/// Provider that is on without an administrator file: part of the package, free, and with a
/// licence that permits redistribution and needs no authorization. A definition of any other
/// provider that says `enabled = true` stays off.
fn default_on(d: &ProviderDef) -> bool {
    d.acquisition.enabled
        && d.acquisition.method == BUNDLED
        && d.provider.license_model == "free"
        && d.policy.redistribution
        && !d.policy.authorization_required
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn toml_files(dir: &Path) -> Result<Vec<PathBuf>, FeedError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return err(format!("{}: {e}", dir.display())),
    };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
    v.sort();
    Ok(v)
}

fn read_toml<T: for<'de> Deserialize<'de>>(p: &Path) -> Result<T, FeedError> {
    // An administrator may link to a settings file kept elsewhere.
    let s = crate::platform::read_regular_text(p, false, 1 << 20).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
    toml::from_str(&s).map_err(|e| FeedError(format!("{}: {}", p.display(), e.message())))
}

/// Whether `s` is a date YYYY-MM-DD; only such values can be compared as text.
fn is_date(s: &str) -> bool {
    day_number(s).is_some()
}

/// Files of the registry that cannot be used, by file name without `.toml` ("" = a directory that
/// cannot be read).
#[derive(Default)]
pub struct Unusable {
    pub defs: BTreeMap<String, String>,
    pub admin: BTreeMap<String, String>,
}

fn read_def(p: &Path, stem: &str) -> Result<ProviderDef, FeedError> {
    let d: ProviderDef = read_toml(p)?;
    if !valid_id(&d.provider.id) || d.provider.id != stem {
        return err(format!("{}: provider.id must equal the file name and match [a-z0-9_-]", p.display()));
    }
    if d.provider.id == LOCAL {
        return err(format!("{}: provider id '{LOCAL}' is reserved for rules.d", p.display()));
    }
    let a = &d.acquisition;
    if a.method == BUNDLED && !d.rule_names.is_empty() {
        return err(format!("{}: rule_names is not for included rules", p.display()));
    }
    databases::check(&d.databases, &d.compatibility.formats)
        .and_then(|()| databases::check_names(&d.rule_names))
        .and_then(|()| ways::check(&a.ways, a.address.as_deref(), a.credential_ref.is_some()))
        .map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
    if let Some(f) = a.test_file.as_ref().filter(|f| !d.databases.iter().any(|x| x.file == **f)) {
        return err(format!("{}: acquisition.test_file: '{f}' is not one of its databases", p.display()));
    }
    Ok(d)
}

fn read_admin(p: &Path) -> Result<AdminFeed, FeedError> {
    let a: AdminFeed = read_toml(p)?;
    if let Some(x) = &a.exclusions
        && !matches!(x.scope.as_str(), "provider" | "global")
    {
        return err(format!("{}: exclusions.scope must be provider|global", p.display()));
    }
    if let Some(x) = &a.databases {
        x.check().map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
    }
    if let Some(au) = &a.authorization
        && !matches!(au.status.as_str(), "authorized" | "evaluation" | "pending" | "revoked" | "none")
    {
        return err(format!("{}: authorization.status must be authorized|evaluation|pending|revoked|none", p.display()));
    }
    Ok(a)
}

/// feeds.d/local.toml: the own rules have no provider definition, only the scope of their exclusion lists.
fn read_own(p: &Path) -> Result<AdminFeed, FeedError> {
    let a = read_admin(p)?;
    if read_toml::<toml::Table>(p)?.keys().any(|k| k != "exclusions") {
        return err(format!("{}: only [exclusions] can be set for '{LOCAL}', the own rules in rules.d", p.display()));
    }
    Ok(a)
}

pub struct Registry {
    pub defs: BTreeMap<String, ProviderDef>,
    pub admin: BTreeMap<String, AdminFeed>,
    /// Settings without a provider definition, and whether they expect the provider: all do that do not
    /// switch it off, also those that cannot be read. This concerns only that provider.
    pub undefined: BTreeMap<String, bool>,
}

impl Registry {
    /// The registry; an error if any of its files cannot be used.
    pub fn load(paths: &Paths) -> Result<Registry, FeedError> {
        let (reg, bad) = Registry::load_usable(paths);
        match bad.defs.into_values().next().or(bad.admin.into_values().next()) {
            Some(e) => err(e),
            None => Ok(reg),
        }
    }

    /// What can be used of the registry, and what cannot: one damaged file says nothing about the
    /// other providers.
    pub fn load_usable(paths: &Paths) -> (Registry, Unusable) {
        let (mut defs, mut admin, mut undefined, mut bad) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), Unusable::default());
        let files = |dir: &Path, bad: &mut BTreeMap<String, String>| match toml_files(dir) {
            Ok(v) => v,
            Err(e) => {
                bad.insert(String::new(), e.0);
                Vec::new()
            }
        };
        let stem = |p: &Path| p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
        for p in files(&paths.share_feeds, &mut bad.defs) {
            match read_def(&p, &stem(&p)) {
                Ok(d) => drop(defs.insert(d.provider.id.clone(), d)),
                Err(e) => drop(bad.defs.insert(stem(&p), e.0)),
            }
        }
        for p in files(&paths.etc_feeds, &mut bad.admin) {
            let id = stem(&p);
            let settings = if id == LOCAL { read_own(&p) } else { read_admin(&p) };
            if id != LOCAL && !defs.contains_key(&id) {
                // A definition that is there and cannot be used is named as that.
                if !bad.defs.contains_key(&id) && !bad.defs.contains_key("") {
                    undefined.insert(id, settings.map_or(true, |a| a.feed.enabled != Some(false)));
                }
                continue;
            }
            match settings {
                Ok(a) => drop(admin.insert(id, a)),
                Err(e) => drop(bad.admin.insert(id, e.0)),
            }
        }
        (Registry { defs, admin, undefined }, bad)
    }

    /// Why a provider without a definition is not used, and the way out if its settings expect it.
    pub fn undefined_reasons(&self, paths: &Paths, id: &str) -> Vec<String> {
        let mut v = vec![format!("no definition of this provider in {}", paths.share_feeds.display())];
        if self.undefined.get(id) == Some(&true) {
            let file = paths.etc_feeds.join(format!("{id}.toml"));
            v.push(format!(
                "its settings are still in {}: to go on without it, set `enabled = false` under [feed] there, or delete that file",
                file.display()
            ));
        }
        v
    }

    /// The providers that are expected and left out because they have no definition, one text for each.
    pub fn left_out(&self, paths: &Paths) -> Vec<String> {
        let expected = self.undefined.iter().filter(|x| *x.1);
        expected.map(|(id, _)| format!("{id} is left out: {}", self.undefined_reasons(paths, id).join("; "))).collect()
    }

    /// What to say about a provider that [`Registry::get`] does not find.
    pub fn unknown(&self, paths: &Paths, id: &str) -> String {
        if self.undefined.contains_key(id) {
            return format!("provider '{id}' cannot be used: {}", self.undefined_reasons(paths, id).join("; "));
        }
        format!("unknown provider '{id}'")
    }

    /// The administrator lets the exclusion lists in rules.d apply to the rules of every provider.
    pub fn own_exclusions_are_global(&self) -> bool {
        self.admin.get(LOCAL).and_then(|a| a.exclusions.as_ref()).is_some_and(|x| x.scope == "global")
    }

    pub fn status(&self, paths: &Paths, today: &str) -> Vec<ProviderStatus> {
        self.defs.values().map(|d| self.one(d, paths, today)).collect()
    }

    pub fn get(&self, id: &str, paths: &Paths, today: &str) -> Option<ProviderStatus> {
        self.defs.get(id).map(|d| self.one(d, paths, today))
    }

    fn one(&self, d: &ProviderDef, paths: &Paths, today: &str) -> ProviderStatus {
        let a = self.admin.get(&d.provider.id).cloned().unwrap_or_default();
        let (mut sup, mut def, mut unk) = (Vec::new(), Vec::new(), Vec::new());
        for f in &d.compatibility.formats {
            match format_support(f) {
                Support::Native => sup.push(f.clone()),
                Support::Deferred => def.push(f.clone()),
                Support::Unknown => unk.push(f.clone()),
            }
        }
        let auth = a.authorization.clone();
        let auth_status = auth.as_ref().map(|x| x.status.clone()).unwrap_or_else(|| "none".into());
        let reference = auth.as_ref().map(|x| x.reference.clone()).unwrap_or_default();
        let expires = auth.as_ref().and_then(|x| x.expires.clone());
        let bad_date = expires.as_deref().filter(|e| !is_date(e));
        let expired = expires.as_deref().filter(|e| is_date(e) && *e < today);
        let revoked = auth_status == "revoked";
        // Use after the end needs both: the provider's terms permit it, and the administrator
        // recorded where. The permission can end too.
        let continued = auth.as_ref().filter(|_| d.retention.expiry_policy == CONTINUED_USE).and_then(|x| {
            let until = x.continued_use_until.as_deref();
            let reference = x.continued_use_reference.as_deref().filter(|r| !r.trim().is_empty())?;
            until.is_none_or(|u| is_date(u) && u >= today).then_some((reference, until))
        });
        let local_comp = d.policy.allow_local_compilation || auth.as_ref().is_some_and(|x| x.local_compilation && !x.reference.is_empty());
        let cred_ref = a.feed.credential_ref.clone().or(d.acquisition.credential_ref.clone());
        let credential = match &cred_ref {
            None => "not required".to_string(),
            Some(r) if !valid_id(r) => "invalid reference".to_string(),
            Some(r) => match crate::platform::open_path(&paths.secrets.join(r)) {
                Ok((_, st)) if st.st_mode & 0o077 != 0 => "present, permissions too open".to_string(),
                Ok(_) => "present".to_string(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing".to_string(),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => "not known: this user may not see it".to_string(),
                Err(e) => format!("not known: {}", e.kind()),
            },
        };
        let licence = Licence::of(expires.as_deref(), today).filter(|_| !revoked);
        // Every reason is listed; the first one names the state.
        let mut blocked: Vec<(&'static str, String)> = Vec::new();
        let mut warnings = Vec::new();
        let enabled = a.feed.enabled.unwrap_or_else(|| default_on(d));
        let file = paths.etc_feeds.join(format!("{}.toml", d.provider.id));
        // Without the file nothing else is recorded either: what follows from that is no reason of its own.
        let no_settings = !enabled
            && !self.admin.contains_key(&d.provider.id)
            && matches!(crate::platform::open_path(&file), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        if no_settings {
            blocked.push(("withdrawn_by_admin", format!("not enabled by administrator: there is no settings file {}", file.display())));
        } else if !enabled {
            blocked.push(("withdrawn_by_admin", "not enabled by administrator".to_string()));
        }
        // A recorded end or revocation counts for every provider, whether or not it needs an authorization.
        if revoked {
            blocked.push(("revoked", "authorization revoked".into()));
        } else if d.policy.authorization_required && !no_settings {
            match auth_status.as_str() {
                "authorized" | "evaluation" if reference.is_empty() => {
                    blocked.push(("unauthorized", "authorization has no evidence reference".into()));
                }
                "authorized" | "evaluation" => {}
                s => blocked.push(("unauthorized", format!("authorization status '{s}'"))),
            }
        }
        if !local_comp && !no_settings {
            blocked.push(("unauthorized", "local compilation not permitted by recorded provider policy".into()));
        }
        if let Some(e) = bad_date {
            blocked.push(("unauthorized", format!("authorization.expires '{e}' is not a date (YYYY-MM-DD)")));
        }
        let delete = d.retention.expiry_policy == DELETE_ON_EXPIRY;
        match (expired, continued) {
            (None, _) => {}
            (Some(e), Some((reference, until))) => warnings.push(StatusWarning {
                state: "expired_permitted",
                text: format!(
                    "authorization expired on {e}; continued use is permitted by its terms ({reference}){}",
                    until.map(|u| format!(" until {u}")).unwrap_or_default()
                ),
            }),
            (Some(e), None) if delete => {
                blocked.push(("withdrawal_required", format!("authorization expired on {e}; its terms demand that the data is deleted")));
            }
            (Some(e), None) => blocked.push(("expired", format!("authorization expired on {e}"))),
        }
        if sup.is_empty() {
            blocked.push(("not_supported", "no declared format is supported natively".into()));
        }
        let state = blocked.first().map_or(if warnings.is_empty() { "eligible" } else { "expired_permitted" }, |b| b.0);
        if enabled {
            warnings.extend(licence.as_ref().and_then(Licence::notice_text).map(|text| StatusWarning { state: "renewal_due", text }));
        }
        let deletion_required = delete && (revoked || expired.is_some());
        ProviderStatus {
            id: d.provider.id.clone(),
            name: d.provider.name.clone(),
            category: d.provider.category.clone(),
            license_model: d.provider.license_model.clone(),
            acquisition_method: d.acquisition.method.clone(),
            provider_tool: d.acquisition.provider_tool.clone(),
            formats_supported: sup,
            formats_deferred: def,
            formats_unknown: unk,
            enabled,
            authorization_status: auth_status,
            authorization_reference: reference,
            local_compilation_permitted: local_comp,
            credential,
            exclusion_scope: a.exclusions.as_ref().map(|x| x.scope.clone()).unwrap_or_else(|| "provider".into()),
            eligible: blocked.is_empty(),
            blocked_by: blocked.into_iter().map(|b| b.1).collect(),
            state,
            authorization_expires: expires,
            expiry_policy: d.retention.expiry_policy.clone(),
            warnings,
            commercial: validity::commercial(d),
            licence,
            deletion_required,
            max_age_days: d.retention.max_age_days,
            selection: Selection::new(&d.databases, a.databases.as_ref()),
            import_dir: a.feed.import_dir.clone(),
            ways: d.acquisition.ways.clone(),
            address: d.acquisition.address.clone(),
            test_file: d.acquisition.test_file.clone(),
            credential_ref: cred_ref,
        }
    }
}

enum Support {
    Native,
    Deferred,
    Unknown,
}

/// Whether files of this format give rules or exclusions to a scan.
fn executable(format: &str) -> bool {
    matches!(format_support(format), Support::Native)
}

/// Format names as used in provider definitions.
fn format_support(f: &str) -> Support {
    match f {
        "hdb" | "hsb" | "ndb" | "ldb" | "yara" | "lmd_md5" | "lmd_sha256" | "lmd_hex" | "ign" | "ign2" => Support::Native,
        "fp" | "sfp" | "mdb" | "msb" | "imp" | "pdb" | "gdb" | "wdb" | "cdb" | "idb" | "ftm" | "cbc" | "lmd_csig" | "cvd" | "cld"
        | "cud" | "hash_csv" => Support::Deferred,
        _ => Support::Unknown,
    }
}

// ───────────────────────── handoff snapshots ─────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub name: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub provider: String,
    pub id: String,
    pub imported_at: String,
    pub files: Vec<SnapshotFile>,
    #[serde(default)]
    pub skipped: Vec<String>,
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Size and SHA-256 of the regular file `p` (opened once, [`crate::platform::open_regular`]).
/// For a check only: a caller that also uses the content reads it from the descriptor it
/// hashed ([`copy_hashed`]), never by opening the path again.
pub fn sha256_file(p: &Path, gate: &Gate) -> std::io::Result<(u64, String)> {
    let mut f = gate.reads(crate::platform::open_regular(p, false)?);
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h)?;
    Ok((n, hex_digest(h)))
}

fn hex_digest(h: Sha256) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes through to `out` and hashes exactly the bytes written.
struct HashingWriter<'a, W: Write> {
    out: &'a mut W,
    h: Sha256,
    n: u64,
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.out.write(buf)?;
        self.h.update(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Copy `inp` to `out` in one pass and return the size and SHA-256 of the bytes copied:
/// what is verified is exactly what was written, read from the one open descriptor.
pub fn copy_hashed(inp: &mut std::fs::File, out: &mut impl Write, gate: &Gate) -> std::io::Result<(u64, String)> {
    let mut w = HashingWriter { out, h: Sha256::new(), n: 0 };
    std::io::copy(&mut gate.reads(inp), &mut w)?;
    let n = w.n;
    Ok((n, hex_digest(w.h)))
}

fn fsync_dir(p: &Path) -> std::io::Result<()> {
    crate::platform::sync_dir(p)
}

pub fn handoff_dir(paths: &Paths, provider: &str) -> PathBuf {
    paths.feeds_state.join(provider).join("handoff")
}

/// Id of a snapshot imported at `now` (RFC 3339 UTC, milliseconds) by process `pid`. The import
/// time is part of the id: a generation records the snapshot id of every source and with it
/// when that source was imported ([`snapshot_time`]).
fn snapshot_id(now: &str, pid: u32) -> String {
    format!("{}-{pid}", now.replace([':', '-', '.'], ""))
}

/// Import time recorded in a snapshot id (see `snapshot_id`), or `None` if the id has any other
/// form: the time is read, never guessed.
pub fn snapshot_time(id: &str) -> Option<String> {
    let (t, pid) = id.split_once('-')?;
    let b = t.as_bytes();
    let digits = |r: &[u8]| !r.is_empty() && r.iter().all(u8::is_ascii_digit);
    if b.len() != 19 || b[8] != b'T' || b[18] != b'Z' || !digits(&b[..8]) || !digits(&b[9..18]) || !digits(pid.as_bytes()) {
        return None;
    }
    Some(format!("{}-{}-{}T{}:{}:{}.{}Z", &t[..4], &t[4..6], &t[6..8], &t[9..11], &t[11..13], &t[13..15], &t[15..18]))
}

/// What a set of signature files contains: a digest over their names and contents. Two snapshots with
/// the same value hold the same data, whenever they were imported.
pub fn content_id<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut v: Vec<(&str, &str)> = files.into_iter().collect();
    v.sort_unstable();
    let mut h = Sha256::new();
    for (name, sha256) in v {
        h.update(format!("{name}\0{sha256}\n").as_bytes());
    }
    hex_digest(h)
}

impl SnapshotManifest {
    pub fn content(&self) -> String {
        content_id(self.files.iter().map(|f| (f.name.as_str(), f.sha256.as_str())))
    }
}

/// Files copied from the administrator's directory and not yet published. Removed when dropped.
pub struct Staged {
    pub dir: PathBuf,
    pub manifest: SnapshotManifest,
    hand: PathBuf,
    published: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Import the signature files found directly in `src` as a new immutable snapshot. Files with the
/// content of the snapshot in use are not stored again (the second value is then true), so the age of
/// the data does not start again. Content that left the provider without rules is refused.
pub fn import(paths: &Paths, st: &ProviderStatus, src: &Path, now: &str) -> Result<(SnapshotManifest, bool), FeedError> {
    let s = stage(paths, &st.id, src, None, now, &Gate::open())?;
    let content = s.manifest.content();
    if let Some((_, m)) = latest_snapshot(paths, st)?.filter(|(_, m)| m.content() == content) {
        return Ok((m, true));
    }
    if let Some(r) = rejection(paths, st, &content).filter(Rejection::blocks) {
        return err(format!("{}: these files were refused on {} and have not changed: {}", src.display(), r.at, r.text));
    }
    publish(s).map(|m| (m, false))
}

/// Copy the signature files found directly in `src`, with a digest of what was copied. With `only`, files
/// of other names are not looked at: the directory can hold those of other providers.
pub fn stage(paths: &Paths, provider: &str, src: &Path, only: Option<&[String]>, now: &str, gate: &Gate) -> Result<Staged, FeedError> {
    let base = paths.feeds_state.join(provider);
    let hand = handoff_dir(paths, provider);
    app_dir(&hand)?;
    remove_abandoned(&base);
    let id = snapshot_id(now, std::process::id());
    let staging = base.join(format!("{STAGING}{id}"));
    std::fs::create_dir(&staging).map_err(|e| FeedError(format!("{}: {e}", staging.display())))?;
    let mut s = Staged {
        dir: staging.clone(),
        manifest: SnapshotManifest { provider: provider.into(), id, imported_at: now.into(), files: Vec::new(), skipped: Vec::new() },
        hand,
        published: false,
    };
    {
        // Regular files only, as listed (symlinks are not followed); the type is checked
        // again on the descriptor that is copied.
        let entries = crate::platform::regular_entries(src).map_err(|e| FeedError(format!("{}: {e}", src.display())))?;
        let mut files = Vec::new();
        let mut skipped = Vec::new();
        for p in entries {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if only.is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            let Some(fmt) = Format::detect(&p) else {
                skipped.push(name);
                continue;
            };
            let dst = staging.join(&name);
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .open(&dst)
                .map_err(|e| FeedError(format!("{}: {e}", dst.display())))?;
            // One open (no symlink followed, regular file checked on the descriptor): the
            // digest recorded is that of the bytes copied from it.
            let mut inp = crate::platform::open_regular(&p, true).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
            let (size, sha256) = copy_hashed(&mut inp, &mut out, gate).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
            out.sync_all().map_err(|e| FeedError(e.to_string()))?;
            files.push(SnapshotFile { name, format: fmt.name().into(), size, sha256 });
        }
        if files.is_empty() {
            return err(format!("{}: no recognised signature files", src.display()));
        }
        (s.manifest.files, s.manifest.skipped) = (files, skipped);
        let mp = staging.join("manifest.json");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&mp).map_err(|e| FeedError(e.to_string()))?;
        f.write_all(serde_json::to_string_pretty(&s.manifest).unwrap().as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| FeedError(e.to_string()))?;
        fsync_dir(&staging).map_err(|e| FeedError(e.to_string()))?;
    }
    crate::platform::failure::fault_point("import_before_publish");
    Ok(s)
}

/// Make a staged import the newest snapshot of its provider.
pub fn publish(mut s: Staged) -> Result<SnapshotManifest, FeedError> {
    let io = |e: std::io::Error| FeedError(e.to_string());
    let hand_dir = app_dir(&s.hand)?;
    let id = s.manifest.id.clone();
    std::fs::rename(&s.dir, s.hand.join(&id)).map_err(io)?;
    s.published = true;
    fsync_dir(&s.hand).map_err(io)?;
    // Handoff: published snapshots are read-only (enforced by identity separation in P5):
    // the snapshot files and manifest 0440, the directory 0550, set on descriptors, only
    // on what this import created (anything else is refused and left unchanged).
    crate::platform::set_tree_mode(&hand_dir, std::ffi::OsStr::new(&id), 0o550, Some(0o440)).map_err(|e| FeedError(e.to_string()))?;
    Ok(s.manifest.clone())
}

fn app_dir(d: &Path) -> Result<crate::platform::AppDir, FeedError> {
    crate::platform::ensure_app_dir(d, crate::platform::DIR_MODE, &crate::platform::paths::TrustPolicy::for_process())
        .map_err(|e| FeedError(e.to_string()))
}

const STAGING: &str = ".staging-";

/// Remove what an import left behind whose process was killed. The name ends with its process id.
fn remove_abandoned(base: &Path) {
    let gone = |name: &str| {
        let pid = name.strip_prefix(STAGING)?.rsplit_once('-')?.1.parse().ok().and_then(rustix::process::Pid::from_raw)?;
        Some(rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH))
    };
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if gone(&e.file_name().to_string_lossy()) == Some(true) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Files that left their provider with fewer rules than permitted. Kept beside the snapshots, so
/// that no later compile takes them again. It counts for the program version that recorded it:
/// another one may be able to use the files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rejection {
    pub content: String,
    pub at: String,
    /// Program version and selected files at that time.
    pub basis: String,
    /// `no_active_rules`, `database_lost` or `fewer_rules`.
    pub reason: String,
    pub text: String,
}

impl Rejection {
    /// Fewer rules are the administrator's decision; an explicit import takes them.
    pub fn blocks(&self) -> bool {
        self.reason != "fewer_rules"
    }
}

fn rejection_file(paths: &Paths, provider: &str, content: &str) -> PathBuf {
    paths.feeds_state.join(provider).join("rejected").join(format!("{content}.json"))
}

pub fn reject(paths: &Paths, st: &ProviderStatus, content: &str, reason: &str, text: &str, now: &str) -> Result<(), FeedError> {
    let f = rejection_file(paths, &st.id, content);
    app_dir(f.parent().unwrap())?;
    let r = Rejection { content: content.into(), at: now.into(), basis: st.basis(), reason: reason.into(), text: text.into() };
    crate::platform::write_atomic(&f, serde_json::to_string_pretty(&r).unwrap().as_bytes())
        .map_err(|e| FeedError(format!("{}: {e}", f.display())))
}

pub fn rejection(paths: &Paths, st: &ProviderStatus, content: &str) -> Option<Rejection> {
    let b = crate::platform::read_regular(&rejection_file(paths, &st.id, content), true, 1 << 20).ok()?;
    serde_json::from_slice::<Rejection>(&b).ok().filter(|r| r.content == content && r.basis == st.basis())
}

/// The administrator wants these files all the same.
pub fn forget_rejection(paths: &Paths, provider: &str, content: &str) {
    let _ = std::fs::remove_file(rejection_file(paths, provider, content));
}

/// Ids of the published snapshots of `provider`, oldest first.
pub fn snapshots(paths: &Paths, provider: &str) -> Result<Vec<String>, FeedError> {
    let hand = handoff_dir(paths, provider);
    let rd = match std::fs::read_dir(&hand) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return err(format!("{}: {e}", hand.display())),
    };
    let mut ids: Vec<String> =
        rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect();
    ids.sort();
    Ok(ids)
}

/// Digest over the files of a snapshot, if it is still there.
pub fn snapshot_content(paths: &Paths, provider: &str, id: &str) -> Option<String> {
    read_manifest(&handoff_dir(paths, provider).join(id)).ok().map(|m| m.content())
}

/// When the data of snapshot `id` was imported for the first time: importing the same files again
/// does not make them newer.
pub fn first_import(paths: &Paths, provider: &str, id: &str) -> Option<String> {
    first_with_same_files(paths, provider, id).and_then(|i| snapshot_time(&i)).or_else(|| snapshot_time(id))
}

/// When the provider made the newest of `files` (name, SHA-256) of a snapshot, RFC 3339: from the id of an included
/// snapshot or from the server. None: not known.
pub fn data_date<'a>(paths: &Paths, provider: &str, snapshot: &str, files: impl Iterator<Item = (&'a str, &'a str)>) -> Option<String> {
    if let Some((_, day)) = crate::reporting::bundled_version(snapshot) {
        return Some(format!("{day}T00:00:00Z"));
    }
    let dates = download::ServerDates::read(paths, provider);
    files.filter_map(|(f, sha256)| dates.of(f, sha256)).max().map(download::date_text)
}

/// The oldest snapshot with the same files as `id`, which can be `id` itself.
pub fn first_with_same_files(paths: &Paths, provider: &str, id: &str) -> Option<String> {
    let content = snapshot_content(paths, provider, id)?;
    // Ids sort by time.
    let same = |i: &String| snapshot_content(paths, provider, i).is_some_and(|c| c == content);
    snapshots(paths, provider).ok()?.into_iter().filter(|i| snapshot_time(i).is_some()).find(same)
}

/// Remove one snapshot (retention). It leaves its place first: an interrupted removal is finished by the
/// next one or by the next import ([`remove_abandoned`]).
pub fn remove_snapshot(paths: &Paths, provider: &str, id: &str) -> Result<(), FeedError> {
    let base = paths.feeds_state.join(provider);
    remove_abandoned(&base);
    let (from, to) = (handoff_dir(paths, provider), base.join(format!("{STAGING}{id}-{}", std::process::id())));
    crate::platform::set_tree_mode(&app_dir(&from)?, std::ffi::OsStr::new(id), 0o750, None).map_err(|e| FeedError(e.to_string()))?;
    let io = |e: std::io::Error| FeedError(e.to_string());
    std::fs::rename(from.join(id), &to).map_err(io)?;
    fsync_dir(&from).map_err(io)?;
    crate::platform::failure::fault_point("retention_snapshot_moved");
    std::fs::remove_dir_all(&to).map_err(io)
}

/// Most recent published snapshot of `provider` that was not refused, if any.
pub fn latest_snapshot(paths: &Paths, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    let provider = st.id.as_str();
    for id in snapshots(paths, provider)?.into_iter().rev() {
        let dir = handoff_dir(paths, provider).join(&id);
        let m = read_manifest(&dir)?;
        if m.provider != provider || m.id != id {
            return err(format!("{}: manifest does not match its location", dir.display()));
        }
        if !rejection(paths, st, &m.content()).is_some_and(|r| r.blocks()) {
            return Ok(Some((dir, m)));
        }
    }
    Ok(None)
}

/// Snapshot of a bundled provider in a set of included rules, whose directory is `signatures`.
pub fn bundled_snapshot(signatures: &Path, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    let dir = signatures.join(&st.id);
    if st.acquisition_method != BUNDLED {
        return Ok(None);
    }
    let Some(m) = manifest_if_present(&dir)? else { return Ok(None) };
    if m.provider != st.id || !m.id.starts_with("bundled-") {
        return err(format!("{}: manifest does not match its location", dir.display()));
    }
    Ok(Some((dir, m)))
}

/// Files listed by the manifests of the package's own snapshots.
pub fn bundled_files(paths: &Paths) -> Vec<SnapshotFile> {
    let Ok(rd) = std::fs::read_dir(&paths.share_signatures) else { return Vec::new() };
    rd.filter_map(|e| read_manifest(&e.ok()?.path()).ok()).flat_map(|m| m.files).collect()
}

/// The snapshot that is there without a look at signed rule sets: that of the program package for a bundled
/// provider, otherwise the administrator's last import. A compile asks `generation::included`.
pub fn effective_snapshot(paths: &Paths, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    if st.acquisition_method == BUNDLED { bundled_snapshot(&paths.share_signatures, st) } else { latest_snapshot(paths, st) }
}

fn read_manifest(dir: &Path) -> Result<SnapshotManifest, FeedError> {
    manifest_if_present(dir)?.ok_or_else(|| FeedError(format!("{}: no manifest.json", dir.display())))
}

/// `None`: there is no manifest. One that cannot be read is an error, never "absent".
fn manifest_if_present(dir: &Path) -> Result<Option<SnapshotManifest>, FeedError> {
    let p = dir.join("manifest.json");
    let bytes = match crate::platform::read_regular(&p, false, 64 << 20) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| FeedError(format!("{}: {e}", p.display())))?,
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|e| FeedError(format!("{}: {e}", p.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_import_time_is_read_back_from_a_snapshot_id_and_never_guessed() {
        let now = crate::platform::rfc3339_utc(std::time::SystemTime::now());
        assert_eq!(snapshot_time(&snapshot_id(&now, 4711)), Some(now));
        assert_eq!(snapshot_time("20261222T124310385Z-4711").as_deref(), Some("2026-12-22T12:43:10.385Z"));
        for other in ["", "-", "20261222T124310385Z", "20261222T124310385Z-", "20261222T124310Z-1", "2026122xT124310385Z-1", "main-83"] {
            assert_eq!(snapshot_time(other), None, "{other:?}");
        }
    }
}
