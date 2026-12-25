// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Check of the OpenPGP signature of a rule set: Ed25519 with SHA-256 or SHA-512, one fixed main key, expiry and revocation
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — signature policy
// =============================================================================
//! Is a detached OpenPGP signature good, and was its key allowed to make it?
//!
//! The `pgp` crate reads the packets and does the cryptography. It does not judge expiry,
//! revocation or the purpose of a key, so these rules are here:
//!
//! * Only Ed25519 keys, and only SHA-256 or SHA-512, for the signature and for every
//!   signature of the key on itself that permits something.
//! * The main key is the one with the fixed fingerprint. The signature comes from a signing
//!   key below it, or from the main key itself if that key may sign.
//! * All copies of the public key are read together. The newest statement of the main key
//!   about an expiry date counts, and a revocation in any copy counts.
//! * Main key and signing key must be valid at the time of the signature. A key that is revoked
//!   because it was stolen, or without a reason, counts as revoked for all time: the thief
//!   chooses the date in a signature.

use pgp::composed::{ArmorOptions, Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{PublicKey, PublicSubkey, RevocationCode, Signature, SignatureType, SubpacketData};
use pgp::types::{EddsaLegacyPublicParams, KeyDetails, PublicParams, SignedUser, Tag};
use serde::{Deserialize, Serialize};

/// A clock that is a little behind must not refuse a new signature.
const CLOCK_TOLERANCE: u32 = 24 * 60 * 60;

/// Who made a signature that was checked, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub main_key: String,
    pub signing_key: String,
    /// Seconds since 1970.
    pub signed_at: u32,
}

/// Why a signature is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub text: String,
    /// The signature is genuine, but its key is revoked.
    pub revoked: bool,
}
impl From<String> for Refusal {
    fn from(text: String) -> Self {
        Refusal { text, revoked: false }
    }
}
impl From<&str> for Refusal {
    fn from(text: &str) -> Self {
        text.to_string().into()
    }
}

/// A revoked main key or signing key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub key: String,
    /// Replaced or retired: what it signed before this second stays good. Null: revoked for all time.
    pub from: Option<u32>,
}

/// Why `s` counts as revoked, if it does.
pub fn revoked_by(all: &[Revocation], s: &Signer) -> Option<String> {
    let covers = |key: &str| all.iter().any(|r| r.key == key && r.from.is_none_or(|t| t <= s.signed_at));
    if covers(&s.main_key) {
        return Some(format!("the release key {} is revoked", s.main_key));
    }
    covers(&s.signing_key).then(|| format!("the signing key {} is revoked", s.signing_key))
}

/// The public keys in an armored text that have this main key.
pub fn read_keys(armored: &str, main_key: &str) -> Result<Vec<SignedPublicKey>, String> {
    let (keys, _) = SignedPublicKey::from_string_many(armored).map_err(|_| "the public key file cannot be read".to_string())?;
    let keys: Vec<_> = keys.flatten().filter(|k| k.fingerprint().to_string() == main_key).collect();
    if keys.is_empty() {
        return Err(format!("the public key file does not hold the release key {main_key}"));
    }
    Ok(keys)
}

fn ed25519(k: &impl KeyDetails) -> bool {
    matches!(k.public_params(), PublicParams::Ed25519(_) | PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. }))
}

/// Whether the algorithms are permitted, and nothing in the signature that must be understood is
/// unknown to us.
fn acceptable(s: &Signature) -> bool {
    matches!(s.hash_alg(), Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha512))
        && s.config().is_some_and(|c| {
            !c.hashed_subpackets().any(|p| {
                p.is_critical && matches!(p.data, SubpacketData::Other(..) | SubpacketData::Experimental(..) | SubpacketData::Notation(_))
            })
        })
}

fn created(s: &Signature) -> u32 {
    s.created().map_or(0, |t| t.as_secs())
}

/// The newest of the statements, which replaces the older ones.
fn newest<'a>(v: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    v.max_by_key(|s| created(s))
}

/// Whether the main key made this statement about itself: about its own use, or its revocation.
fn revokes_main(r: &Signature, main: &PublicKey) -> bool {
    r.typ() == Some(SignatureType::KeyRevocation) && r.verify_key(main).is_ok()
}
fn direct(s: &Signature, main: &PublicKey) -> bool {
    s.typ() == Some(SignatureType::Key) && acceptable(s) && s.verify_key(main).is_ok()
}
fn certifies(s: &Signature, main: &PublicKey, u: &SignedUser) -> bool {
    s.is_certification()
        && s.typ() != Some(SignatureType::CertRevocation)
        && acceptable(s)
        && s.verify_certification(main, Tag::UserId, &u.id).is_ok()
}

/// Whether the main key made this statement about the key `k`: it signs files, or it is revoked.
fn revokes_sub(r: &Signature, main: &PublicKey, k: &PublicSubkey) -> bool {
    r.typ() == Some(SignatureType::SubkeyRevocation) && r.verify_subkey_binding(main, k).is_ok()
}
fn binds(b: &Signature, main: &PublicKey, k: &PublicSubkey) -> bool {
    b.typ() == Some(SignatureType::SubkeyBinding)
        && acceptable(b)
        && b.verify_subkey_binding(main, k).is_ok()
        && b.key_flags().sign()
        && b.embedded_signature().is_some_and(|e| acceptable(e) && e.verify_primary_key_binding(k, main).is_ok())
}

/// Every good revocation in these copies.
pub fn revocations(keys: &[SignedPublicKey]) -> Vec<Revocation> {
    let one = |key: String, r: &Signature| {
        let ended = matches!(r.revocation_reason_code(), Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired));
        Revocation { key, from: ended.then(|| created(r)) }
    };
    let mut out = Vec::new();
    for k in keys {
        let main = &k.primary_key;
        let of_main = k.details.revocation_signatures.iter().filter(|r| revokes_main(r, main));
        out.extend(of_main.map(|r| one(main.fingerprint().to_string(), r)));
        for s in &k.public_subkeys {
            let of_sub = s.signatures.iter().filter(|r| revokes_sub(r, main, &s.key));
            out.extend(of_sub.map(|r| one(s.key.fingerprint().to_string(), r)));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `k` with nothing in it but the good statements of its main key.
fn checked(mut k: SignedPublicKey) -> SignedPublicKey {
    let main = k.primary_key.clone();
    k.details.revocation_signatures.retain(|r| revokes_main(r, &main));
    k.details.direct_signatures.retain(|s| direct(s, &main));
    for i in 0..k.details.users.len() {
        let u = k.details.users[i].clone();
        k.details.users[i].signatures.retain(|s| certifies(s, &main, &u));
    }
    k.details.users.retain(|u| !u.signatures.is_empty());
    k.details.user_attributes.clear();
    for s in &mut k.public_subkeys {
        let key = s.key.clone();
        s.signatures.retain(|x| revokes_sub(x, &main, &key) || binds(x, &main, &key));
    }
    k.public_subkeys.retain(|s| !s.signatures.is_empty());
    k
}

fn statements(k: &SignedPublicKey) -> impl Iterator<Item = &Signature> {
    let users = k.details.users.iter().flat_map(|u| &u.signatures);
    let subs = k.public_subkeys.iter().flat_map(|s| &s.signatures);
    k.details.revocation_signatures.iter().chain(&k.details.direct_signatures).chain(users).chain(subs)
}

/// The copies in `theirs` that hold a good statement of the main key which is not in `known`, armored and without
/// anything that was not checked. The bytes of the signature itself decide what is new: a part of the packet
/// that is not signed can be changed by anybody.
pub fn news(known: &[SignedPublicKey], theirs: &[SignedPublicKey]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for k in theirs.iter().cloned().map(checked) {
        let is_known = |s: &Signature| known.iter().flat_map(statements).any(|o| o.signature() == s.signature());
        if !statements(&k).all(is_known) {
            out.push(k.to_armored_string(ArmorOptions::default()).map_err(|_| "the public key cannot be written".to_string())?);
        }
    }
    Ok(out)
}

/// `what` was made at `from`; `rule` says how long it is valid.
fn valid_at(what: &str, from: u32, rule: &Signature, at: u32) -> Result<(), String> {
    if at < from {
        return Err(format!("the signature is older than {what}"));
    }
    let end = rule.key_expiration_time().and_then(|d| d.as_secs()).map(|d| from.saturating_add(d));
    match end {
        Some(end) if at >= end => Err(format!("{what} had expired when the signature was made")),
        _ => Ok(()),
    }
}

/// Check the detached signature `armored` over `data`. `keys` are copies of one main key.
pub fn verify(data: &[u8], armored: &str, keys: &[SignedPublicKey], now: u32) -> Result<Signer, Refusal> {
    let main = &keys.first().ok_or("no public key")?.primary_key;
    let main_key = main.fingerprint().to_string();
    if keys.iter().any(|k| k.fingerprint() != main.fingerprint()) {
        return Err("the public keys have different main keys".into());
    }
    let (sigs, _) = DetachedSignature::from_string_many(armored).map_err(|_| "the signature file cannot be read".to_string())?;
    let mut sigs: Vec<_> = sigs.collect();
    let sig = match (sigs.pop(), sigs.is_empty()) {
        (Some(Ok(s)), true) => s.signature,
        (Some(_), false) => return Err("the signature file holds more than one signature".into()),
        _ => return Err("the signature file cannot be read".into()),
    };
    if sig.typ() != Some(SignatureType::Binary) || !acceptable(&sig) {
        return Err("the signature is of a kind that is not permitted (only Ed25519 with SHA-256 or SHA-512)".into());
    }

    // Which key made it?
    let (ids, prints) = (sig.issuer_key_id(), sig.issuer_fingerprint());
    let named = |k: &dyn KeyDetails| {
        if prints.is_empty() { ids.contains(&&k.legacy_key_id()) } else { prints.contains(&&k.fingerprint()) }
    };
    let subs: Vec<&SignedPublicSubKey> = keys.iter().flat_map(|k| &k.public_subkeys).filter(|s| named(&s.key)).collect();
    let by_main = named(main);
    let signing_key = match (by_main, subs.first()) {
        (true, _) => main.fingerprint().to_string(),
        (false, Some(s)) => s.key.fingerprint().to_string(),
        (false, None) => return Err(format!("the signature is from a key that does not belong to the release key {main_key}").into()),
    };
    let good = match (by_main, subs.first()) {
        (true, _) => ed25519(main) && sig.verify(main, data).is_ok(),
        (false, Some(s)) => ed25519(main) && ed25519(&s.key) && sig.verify(&s.key, data).is_ok(),
        (false, None) => false,
    };
    if !good {
        return Err("the signature is wrong: the signed file was changed, or the signature belongs to another file".into());
    }
    let at = created(&sig);
    if at == 0 || at > now.saturating_add(CLOCK_TOLERANCE) {
        return Err("the signature is from the future; check the clock of this server".into());
    }
    if sig.signature_expiration_time().and_then(|d| d.as_secs()).is_some_and(|d| now >= at.saturating_add(d)) {
        return Err("the signature has expired".into());
    }

    let signer = Signer { main_key, signing_key, signed_at: at };
    if let Some(text) = revoked_by(&revocations(keys), &signer) {
        return Err(Refusal { text, revoked: true });
    }

    // Was the main key valid at that time?
    let about_itself = keys.iter().flat_map(|k| &k.details.direct_signatures).filter(|s| direct(s, main));
    let users = keys.iter().flat_map(|k| &k.details.users).flat_map(|u| u.signatures.iter().filter(|s| certifies(s, main, u)));
    let about_main = newest(about_itself.chain(users)).ok_or("the release key has no valid statement about itself")?;
    valid_at("the release key", main.created_at().as_secs(), about_main, at)?;

    if by_main {
        if !about_main.key_flags().sign() {
            return Err("the release key may not sign files itself, only through a signing key".into());
        }
    } else {
        // The signing key: bound by the main key, for signing, and in agreement with that.
        let all = subs.iter().flat_map(|s| s.signatures.iter().map(move |b| (&s.key, b)));
        let bound = all.filter(|(k, b)| binds(b, main, k));
        let (key, binding) = bound
            .max_by_key(|(_, b)| created(b))
            .ok_or_else(|| format!("the key {} is not a signing key of the release key", signer.signing_key))?;
        valid_at("the signing key", key.created_at().as_secs(), binding, at)?;
    }
    Ok(signer)
}
