// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Revocations and newer statements of the release key from accepted rule sets, kept for ever in the state directory
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — known revocations
// =============================================================================
//! What is known for ever about the release key: every revocation and every newer statement of the main key that
//! came with an accepted rule set, in one file below the state directory. It is only added to, so the removal of an
//! old set or a new version of the program loses nothing. A set that was signed with a revoked key stays refused,
//! also when it comes with an old copy of the public key.
//!
//! Only what the main key signed is taken. The file has a SHA-256 of its content: a damaged one is an error, and
//! no signed set is accepted without it.

use super::*;
use openpgp::{Revocation, Signer};
use pgp::composed::SignedPublicKey;

/// Below `Paths.rule_sets`.
pub const FILE: &str = "known-keys.json";
const KNOWN_SCHEMA: &str = "imvscan-known-keys-1";
const MAX_KNOWN: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Known {
    schema: String,
    /// SHA-256 of `content` as JSON.
    sha256: String,
    content: Content,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Content {
    keys: Vec<KnownKey>,
    /// The revocations in all of `keys` and in the program: a scan compares with this list, without OpenPGP.
    revoked: Vec<Revocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct KnownKey {
    main_key: String,
    public_key: String,
}

fn digest(c: &Content) -> String {
    format!("{:x}", Sha256::digest(serde_json::to_vec(c).unwrap_or_default()))
}

/// `None`: nothing was accepted yet.
fn read(paths: &Paths) -> Result<Option<Content>> {
    let f = paths.rule_sets.join(FILE);
    let bad = |why: &str| RuleSetError::KeyStore { file: f.clone(), why: why.into(), denied: false };
    let data = match crate::platform::read_regular(&f, true, MAX_KNOWN) {
        Ok(d) => d,
        // It is written before the first set.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if signed_dirs(paths).iter().any(|(o, _)| *o == Origin::Download) { Err(bad("it is missing")) } else { Ok(None) };
        }
        Err(e) => {
            let denied = e.kind() == std::io::ErrorKind::PermissionDenied;
            return Err(RuleSetError::KeyStore { file: f, why: e.to_string(), denied });
        }
    };
    let k: Known = serde_json::from_slice(&data).map_err(|_| bad("it is damaged"))?;
    if k.schema != KNOWN_SCHEMA {
        return Err(bad("its format is not known"));
    }
    if k.sha256 != digest(&k.content) {
        return Err(bad("it is damaged"));
    }
    Ok(Some(k.content))
}

/// Why the signer of the rules in use counts as revoked, from the list only: for a scan.
pub fn revoked(paths: &Paths, s: &Signer) -> Result<Option<String>> {
    Ok(read(paths)?.and_then(|c| openpgp::revoked_by(&c.revoked, s)))
}

impl Trust {
    /// With everything that earlier sets brought.
    pub(super) fn with_known(mut self, paths: &Paths) -> Result<Trust> {
        if let Some(c) = read(paths)? {
            self.more = c.keys.into_iter().filter(|k| k.main_key == self.main_key).map(|k| k.public_key).collect();
            self.revoked = c.revoked;
        }
        Ok(self)
    }

    /// The copies of the release key: of the program, and from accepted sets.
    pub(super) fn keys(&self) -> std::result::Result<Vec<SignedPublicKey>, String> {
        let mut keys = openpgp::read_keys(&self.armored, &self.main_key)?;
        for k in &self.more {
            keys.extend(openpgp::read_keys(k, &self.main_key)?);
        }
        Ok(keys)
    }

    /// Take over what the public key file of an accepted set says.
    pub(super) fn learn(&mut self, key_file: &str) {
        let read = || openpgp::news(&self.keys()?, &openpgp::read_keys(key_file, &self.main_key)?);
        // It was read before, when the signature of the set was checked.
        let new = read().unwrap_or_default();
        self.more.extend(new);
    }

    fn revocations(&self) -> Vec<Revocation> {
        let mut all = self.keys().map(|k| openpgp::revocations(&k)).unwrap_or_default();
        all.extend(self.revoked.iter().cloned());
        all.sort();
        all.dedup();
        all
    }

    pub(super) fn revoked_by(&self, s: &Signer) -> Option<String> {
        openpgp::revoked_by(&self.revocations(), s)
    }

    /// Keep what is known now. `accepted`: a signed set passed its check, so the file must be there from now on.
    pub(super) fn remember(&self, paths: &Paths, accepted: bool) -> Result<()> {
        let missing = |have: Option<Content>| -> Option<Content> {
            let mut c = have.clone().unwrap_or_default();
            let known: Vec<_> = c.keys.iter().map(|k| k.public_key.clone()).collect();
            let new = self.more.iter().filter(|k| !known.contains(k)).cloned();
            c.keys.extend(new.map(|public_key| KnownKey { main_key: self.main_key.clone(), public_key }));
            c.revoked.extend(self.revocations());
            c.revoked.sort();
            c.revoked.dedup();
            let wanted = accepted || !c.revoked.is_empty();
            (if have.is_none() { wanted } else { have.as_ref() != Some(&c) }).then_some(c)
        };
        if missing(read(paths)?).is_none() {
            return Ok(());
        }
        let own = TrustPolicy::for_process();
        for d in [&paths.locks, &paths.rule_sets] {
            crate::platform::ensure_dir(d, 0o750, &own).map_err(|e| RuleSetError::Io(e.to_string()))?;
        }
        let f = paths.rule_sets.join(FILE);
        let io = |e: std::io::Error| RuleSetError::Io(format!("{}: {e}", f.display()));
        let _lock = crate::platform::lock_exclusive(&paths.locks.join("known-keys.lock")).map_err(io)?;
        if let Some(content) = missing(read(paths)?) {
            let k = Known { schema: KNOWN_SCHEMA.into(), sha256: digest(&content), content };
            let text = serde_json::to_vec_pretty(&k).map_err(|e| RuleSetError::Io(e.to_string()))?;
            if text.len() as u64 > MAX_KNOWN {
                return Err(RuleSetError::KeyStore { file: f, why: "it would be larger than permitted".into(), denied: false });
            }
            crate::platform::write_atomic(&f, &text).map_err(io)?;
        }
        Ok(())
    }
}
