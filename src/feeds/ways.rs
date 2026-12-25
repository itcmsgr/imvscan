// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Ways in which the files of a provider may be obtained, as its definition declares them
// Implements: ADR-034, ADR-040
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — permitted ways of each provider
// =============================================================================
//! Whether a provider may be asked over the network is a fact about its terms. It belongs to the definition,
//! for each provider alone, and a key does not change it.

use serde::{Deserialize, Serialize};

pub const NATIVE_HTTPS: &str = "native-https";
pub const LOCAL_IMPORT: &str = "local-import";
/// Files that a tool of the provider keeps up to date on this computer. They are only read.
pub const VENDOR_MANAGED: &str = "vendor-managed";
const WAYS: &[&str] = &[NATIVE_HTTPS, LOCAL_IMPORT, VENDOR_MANAGED];

/// Placeholders of an address.
pub const FILE: &str = "{file}";
pub const KEY: &str = "{key}";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Way {
    pub way: String,
    pub allowed: bool,
    /// Why not. Required if it is not allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Without a list only the local import is allowed.
pub(super) fn check(ways: &[Way], address: Option<&str>, has_key: bool) -> Result<(), String> {
    for (i, w) in ways.iter().enumerate() {
        if !WAYS.contains(&w.way.as_str()) {
            return Err(format!("acquisition.ways: way must be one of {}", WAYS.join("|")));
        }
        if ways[..i].iter().any(|o| o.way == w.way) {
            return Err(format!("acquisition.ways: {} is there twice", w.way));
        }
        if !w.allowed && w.reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
            return Err(format!("acquisition.ways: {} is not allowed: reason is missing", w.way));
        }
    }
    match address {
        None if ways.iter().any(|w| w.way == NATIVE_HTTPS && w.allowed) => {
            Err("acquisition.address is missing, but native-https is allowed".into())
        }
        Some(a) if !a.starts_with("https://") => Err("acquisition.address must begin with https://".into()),
        Some(a) if a.matches(FILE).count() != 1 || a.matches(KEY).count() != usize::from(has_key) => {
            Err("acquisition.address must contain {file} once, and {key} once if there is a credential_ref".into())
        }
        // The host is fixed: neither a key nor a file name may change where the request goes.
        Some(a) if a["https://".len()..].find('/').is_none_or(|p| a["https://".len()..][..p].contains(['{', '@'])) => {
            Err("acquisition.address: the host must be written out".into())
        }
        _ => Ok(()),
    }
}

/// Whether `way` is allowed; if not, why.
pub fn allowed(ways: &[Way], way: &str) -> Result<(), String> {
    match ways.iter().find(|w| w.way == way) {
        Some(w) if w.allowed => Ok(()),
        Some(w) => Err(w.reason.clone().unwrap_or_default()),
        None if ways.is_empty() && way == LOCAL_IMPORT => Ok(()),
        None => Err("the definition of the provider does not offer it".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(way: &str, allowed: bool, reason: Option<&str>) -> Way {
        Way { way: way.into(), allowed, reason: reason.map(String::from) }
    }

    #[test]
    fn a_refusal_needs_a_reason_and_an_address_a_fixed_host() {
        let https = |a| check(&[way(NATIVE_HTTPS, true, None)], a, true);
        assert_eq!(https(Some("https://example.com/{key}/{file}")), Ok(()));
        for bad in [
            None,
            Some("http://example.com/{key}/{file}"),
            Some("https://example.com/{file}"),
            Some("https://example.com/{key}/{file}/{file}"),
            Some("https://{key}.example.com/{file}"),
            Some("https://{key}@example.com/{file}"),
            Some("https://example.com{key}{file}"),
        ] {
            assert!(https(bad).is_err(), "{bad:?}");
        }
        assert!(check(&[way(NATIVE_HTTPS, false, None)], None, false).is_err());
        assert!(check(&[way("ftp", true, None)], None, false).is_err());
        assert!(check(&[way(LOCAL_IMPORT, true, None), way(LOCAL_IMPORT, true, None)], None, false).is_err());
    }

    #[test]
    fn only_what_is_declared_is_allowed() {
        let v = [way(NATIVE_HTTPS, false, Some("pending")), way(LOCAL_IMPORT, true, None)];
        assert_eq!(allowed(&v, NATIVE_HTTPS), Err("pending".into()));
        assert_eq!(allowed(&v, LOCAL_IMPORT), Ok(()));
        assert!(allowed(&v, VENDOR_MANAGED).is_err());
        assert_eq!(allowed(&[], LOCAL_IMPORT), Ok(()));
        assert!(allowed(&[], NATIVE_HTTPS).is_err());
    }
}
