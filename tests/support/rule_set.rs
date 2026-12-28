// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Signed rule sets for tests: a key in memory, a signed set and its archive
// Implements: ADR-037, ADR-048
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test helper for signed rule sets
// =============================================================================
//! The key is made in memory from a fixed number and signs only test data. It is no secret.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;

use imvscan::ruleset::{self, Trust};
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
    SubpacketConfig,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{RevocationCode, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{KeyDetails, Password, SigningKey, Timestamp};
use sha2::{Digest, Sha256};

/// Files of a set, by path.
pub type Set = BTreeMap<String, Vec<u8>>;

pub struct Key {
    pub pair: SignedSecretKey,
    pub public: String,
    pub trust: Trust,
    /// Number of the signing key below the main key; without one the main key signs.
    pub sub: Option<usize>,
}

/// The keys are from 2026-01-01, and a check with `Key::trust` is made on 2028-01-01.
const CREATED: u32 = 1_767_225_600;
pub const CHECKED: u32 = 1_830_297_600;

fn at(secs: u32) -> Timestamp {
    Timestamp::try_from(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.into())).unwrap()
}

/// Noon on the day of a version; today if it is not a version.
pub fn noon(version: &str) -> u32 {
    let day = ruleset::Version::parse(version).and_then(|v| imvscan::feeds::validity::day_number(&v.date()));
    day.and_then(|d| u32::try_from(d * 86_400 + 43_200).ok()).unwrap_or_else(now)
}

pub fn now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32
}

/// Numbers for a key that signs only test data in memory: the same in every run, not secret.
pub struct TestNumbers(u64);
impl rand::TryRng for TestNumbers {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.try_next_u64().map(|n| n as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 += 1 << 8;
        let d = Sha256::digest(self.0.to_le_bytes());
        Ok(u64::from_le_bytes(d[..8].try_into().unwrap()))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for c in dst.chunks_mut(8) {
            let n = self.try_next_u64()?.to_le_bytes();
            c.copy_from_slice(&n[..c.len()]);
        }
        Ok(())
    }
}
impl rand::TryCryptoRng for TestNumbers {}

pub fn key(seed: u64) -> Key {
    let mut rng = TestNumbers(seed);
    let pair = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .created_at(at(CREATED))
        .primary_user_id("Test key in memory <test@example.invalid>".into())
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let public = pair.to_public_key().to_armored_string(ArmorOptions::default()).unwrap();
    let trust = Trust::new(&pair.fingerprint().to_string(), &public, CHECKED);
    Key { pair, public, trust, sub: None }
}

/// One main key after its signing key was stolen: the thief, who signs with the first signing key and has the old
/// public key file, and the owner, who signs with the second one and whose key file revokes the first. The
/// program of both knows only the old file.
pub fn stolen(seed: u64) -> (Key, Key) {
    let mut rng = TestNumbers(seed);
    let sub = || SubkeyParamsBuilder::default().key_type(KeyType::Ed25519Legacy).can_sign(true).created_at(at(CREATED)).build().unwrap();
    let pair = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .created_at(at(CREATED))
        .primary_user_id("Test key in memory <test@example.invalid>".into())
        .subkeys(vec![sub(), sub()])
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let all = pair.to_public_key();
    let mut old = all.clone();
    old.public_subkeys.truncate(1);
    let new = with_revocation(&all, &pair, 0);
    let old = armored(&old);
    let trust = Trust::new(&pair.fingerprint().to_string(), &old, CHECKED);
    (Key { pair: pair.clone(), public: old, trust: trust.clone(), sub: Some(0) }, Key { pair, public: armored(&new), trust, sub: Some(1) })
}

pub fn armored(k: &SignedPublicKey) -> String {
    k.to_armored_string(ArmorOptions::default()).unwrap()
}

/// `k` with a revocation of its signing key `n` that `by` has signed. It counts only if `by` is the main key.
pub fn with_revocation(k: &SignedPublicKey, by: &SignedSecretKey, n: usize) -> SignedPublicKey {
    let mut c = SignatureConfig::v4(SignatureType::SubkeyRevocation, by.primary_key.algorithm(), HashAlgorithm::Sha256);
    let data = [
        SubpacketData::SignatureCreationTime(at(CREATED + 86_400)),
        SubpacketData::IssuerFingerprint(by.fingerprint()),
        SubpacketData::RevocationReason(RevocationCode::KeyCompromised, Vec::new().into()),
    ];
    c.hashed_subpackets = data.map(|d| Subpacket::regular(d).unwrap()).to_vec();
    let mut out = k.clone();
    let key = out.public_subkeys[n].key.clone();
    let s = c.sign_subkey_binding(&by.primary_key, by.primary_key.public_key(), &Password::empty(), &key).unwrap();
    out.public_subkeys[n].signatures.push(s);
    out
}

impl Key {
    pub fn pair_fingerprint(&self) -> String {
        self.pair.fingerprint().to_string()
    }

    pub fn sign(&self, data: &[u8], time: u32) -> String {
        match self.sub {
            Some(n) => sign(&self.pair.secret_subkeys[n].key, data, time),
            None => sign(&self.pair.primary_key, data, time),
        }
    }

    /// The files of a set, signed on the day of its version.
    pub fn set(&self, version: &str, program: &str, files: &[(&str, &str)]) -> Set {
        self.set_at(version, program, files, noon(version))
    }

    pub fn set_at(&self, version: &str, program: &str, files: &[(&str, &str)], time: u32) -> Set {
        self.set_of(version, program, files, time, &[])
    }

    /// The same with an entry for each source.
    pub fn set_of(&self, version: &str, program: &str, files: &[(&str, &str)], time: u32, sources: &[serde_json::Value]) -> Set {
        let mut m: Set = files.iter().map(|(n, d)| (n.to_string(), d.as_bytes().to_vec())).collect();
        let list: Vec<_> =
            m.iter().map(|(p, d)| serde_json::json!({"path": p, "size": d.len(), "sha256": format!("{:x}", Sha256::digest(d))})).collect();
        let mut json = serde_json::json!({"schema": ruleset::SCHEMA, "version": version, "min_program": program, "files": list});
        if !sources.is_empty() {
            json["sources"] = sources.into();
        }
        let json = serde_json::to_vec(&json).unwrap();
        m.insert(ruleset::SIGNATURE.into(), self.sign(&json, time).into_bytes());
        m.insert(ruleset::MANIFEST.into(), json);
        m.insert(ruleset::KEY.into(), self.public.clone().into_bytes());
        m
    }
}

fn sign(key: &impl SigningKey, data: &[u8], time: u32) -> String {
    let hashed = [SubpacketData::SignatureCreationTime(at(time)), SubpacketData::IssuerFingerprint(key.fingerprint())];
    let subpackets = SubpacketConfig::UserDefined { hashed: hashed.map(|d| Subpacket::regular(d).unwrap()).to_vec(), unhashed: Vec::new() };
    DetachedSignature::sign_binary_data_with_subpackets(
        &mut TestNumbers(7),
        key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        data,
        subpackets,
    )
    .unwrap()
    .to_armored_string(ArmorOptions::default())
    .unwrap()
}

/// What a list says about a source, checked on the day `checked` and valid until `until`.
pub fn source(id: &str, since: &str, checked: &str, until: &str) -> serde_json::Value {
    serde_json::json!({"id": id, "revision": "0123456789abcdef0123456789abcdef01234567", "revision_date": "2026-12-01", "licence": "MIT",
        "rules": 2, "since": since, "checked_at": checked, "valid_until": until})
}

pub const RULES: &[(&str, &str)] = &[("signatures/a/LICENSE", "MIT"), ("signatures/a/x.yar", "rule a { condition: false }")];

pub fn header(name: &str, size: usize, kind: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[156] = kind;
    h[257..265].copy_from_slice(b"ustar\x0000");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

pub fn tar(entries: &[(String, Vec<u8>, u8)]) -> Vec<u8> {
    let mut t = Vec::new();
    for (name, data, kind) in entries {
        t.extend(header(name, data.len(), *kind));
        t.extend(data);
        t.resize(t.len().next_multiple_of(512), 0);
    }
    t.resize(t.len() + 1024, 0);
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(&t).unwrap();
    z.finish().unwrap()
}

pub fn entries(set: &Set) -> Vec<(String, Vec<u8>, u8)> {
    let mut v = vec![("top/".into(), Vec::new(), b'5'), ("top/usr/share/doc/imvscan-rules/README".into(), b"text".to_vec(), b'0')];
    v.extend(set.iter().map(|(n, d)| (format!("top/usr/share/imvscan-rules/{n}"), d.clone(), b'0')));
    v
}
