// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The only network code: HTTPS requests to a provider or to the source of the free rules
// Implements: ADR-034, ADR-060
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — HTTPS client of the updater
// =============================================================================
//! The only file of iMVScan that opens a connection (architecture rule NET-001).
//!
//! * https only, the certificate is always checked, with the certificate store of the system. SSL_CERT_FILE and
//!   SSL_CERT_DIR replace it, as for other programs; the guide says so.
//! * A provider with a key: no redirect, so the key goes to no other address.
//! * Without a key: redirects only to hosts of a fixed list, over https and port 443.
//! * Size is counted while the body is read. Nothing is decompressed.
//! * An error is a code and an HTTP number. The library's texts are dropped: they can contain the address,
//!   and the address contains the key.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use imvscan::config::UpdateCfg;
use imvscan::feeds::download::{Failure, Reply, Validators};
use imvscan::platform::failure::fault_error;
use rustls::pki_types::CertificateDer;
use ureq::http::{Response, Uri, header};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

const CONNECT: Duration = Duration::from_secs(20);
/// Without an answer, or without another piece of the body.
const SILENCE: Duration = Duration::from_secs(60);
const TOTAL: Duration = Duration::from_secs(15 * 60);
const REDIRECTS: usize = 3;

pub struct Https {
    agent: ureq::Agent,
    /// Bytes per second; 0 = no limit.
    rate: u64,
    /// The right to download, if it is held as long as the connection.
    _turn: Option<std::fs::File>,
}

/// Keeps a download at a number of bytes per second, on average. The time it waits does not count for the time limit.
struct Pace {
    rate: u64,
    from: Instant,
    bytes: u64,
    slept: Duration,
}

impl Pace {
    fn new(rate: u64) -> Self {
        Pace { rate, from: Instant::now(), bytes: 0, slept: Duration::ZERO }
    }

    /// How long to wait after so many bytes in this time.
    fn owed(rate: u64, bytes: u64, elapsed: Duration) -> Duration {
        if rate == 0 { Duration::ZERO } else { Duration::from_secs_f64(bytes as f64 / rate as f64).saturating_sub(elapsed) }
    }

    fn took(&mut self, bytes: usize) {
        self.bytes += bytes as u64;
        let wait = Self::owed(self.rate, self.bytes, self.from.elapsed());
        if !wait.is_zero() {
            std::thread::sleep(wait);
            self.slept += wait;
        }
    }

    fn over(&self) -> bool {
        self.from.elapsed().saturating_sub(self.slept) > TOTAL
    }
}

/// Where a redirect may lead.
#[derive(Clone, Copy)]
pub enum Redirects {
    Never,
    /// Exact host names.
    Hosts(&'static [&'static str]),
}

impl Https {
    /// The settings of the administrator. Proxy variables of the environment are ignored.
    pub fn new(cfg: &UpdateCfg) -> Result<Self, Failure> {
        let proxy = Some(cfg.proxy.as_str()).filter(|s| !s.is_empty());
        let h = Self::with_roots(&rustls_native_certs::load_native_certs().certs, proxy)?;
        Ok(Https { rate: cfg.max_download_kib_per_second.saturating_mul(1024), ..h })
    }

    /// Hold the right to download as long as the connection.
    pub fn holding(self, turn: std::fs::File) -> Self {
        Https { _turn: Some(turn), ..self }
    }

    /// Another set of certificates that are trusted: tests.
    pub(crate) fn with_roots(roots: &[CertificateDer<'_>], proxy: Option<&str>) -> Result<Self, Failure> {
        // The provider of the cryptography: the one place where it is chosen. An error: it was set before.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        if roots.is_empty() {
            return Err(Failure::new("no_certificate_store"));
        }
        let own = |c: &CertificateDer<'_>| Certificate::from_der(c.as_ref()).to_owned();
        let roots: Vec<Certificate<'static>> = roots.iter().map(own).collect();
        let tls = TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::Specific(Arc::new(roots))).build();
        let proxy = proxy.map(ureq::Proxy::new).transpose().map_err(|_| Failure::new("proxy_setting"))?;
        // Tests do not wait a minute; a release build has only the fixed time.
        let silence = if fault_error("short_timeouts") { Duration::from_millis(500) } else { SILENCE };
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .proxy(proxy)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .user_agent(concat!("iMVScan/", env!("CARGO_PKG_VERSION")))
            .accept_encoding("identity")
            .timeout_connect(Some(CONNECT))
            .timeout_recv_response(Some(silence))
            .timeout_per_read(Some(silence))
            // The time limit of a body is kept in [`Pace`], which knows how long it waited itself.
            .timeout_global(None)
            .timeout_resolve(Some(CONNECT))
            .timeout_send_request(Some(silence))
            .build()
            .new_agent();
        Ok(Https { agent, rate: 0, _turn: None })
    }

    /// One file. `address` can contain a key.
    pub fn get(
        &self,
        address: Zeroizing<String>,
        redirects: Redirects,
        known: &Validators,
        out: &mut dyn Write,
        max: u64,
    ) -> Result<Reply, Failure> {
        let mut at = address;
        for _ in 0..=REDIRECTS {
            let mut q = self.agent.get(at.as_str());
            if let Some(t) = &known.etag {
                q = q.header(header::IF_NONE_MATCH, t);
            }
            if let Some(t) = &known.last_modified {
                q = q.header(header::IF_MODIFIED_SINCE, t);
            }
            let r = q.call().map_err(|e| failure(&e))?;
            let status = r.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                at = next(&r, redirects)?;
                continue;
            }
            return answer(r, status, out, max, Pace::new(self.rate));
        }
        Err(Failure::new("too_many_redirects"))
    }
}

fn text(r: &Response<ureq::Body>, name: header::HeaderName) -> Option<String> {
    r.headers().get(name).and_then(|v| v.to_str().ok()).filter(|v| v.len() <= 512).map(String::from)
}

fn answer(mut r: Response<ureq::Body>, status: u16, out: &mut dyn Write, max: u64, mut pace: Pace) -> Result<Reply, Failure> {
    let code = match status {
        200 => {
            // Nobody asked for a coded body, so it would not be what the digest is expected of.
            if text(&r, header::CONTENT_ENCODING).is_some_and(|c| !c.eq_ignore_ascii_case("identity")) {
                return Err(Failure { http: Some(200), ..Failure::new("unexpected_answer") });
            }
            let v = Validators { etag: text(&r, header::ETAG), last_modified: text(&r, header::LAST_MODIFIED) };
            let with = |code| Failure { http: Some(200), ..Failure::new(code) };
            if r.body().content_length().is_some_and(|n| n > max) {
                return Err(with("too_large"));
            }
            let mut body = r.body_mut().with_config().limit(u64::MAX).reader().take(max.saturating_add(1));
            // Under a limit pieces of at most a second, so that no wait is long.
            let piece = if pace.rate == 0 { 64 * 1024 } else { pace.rate.clamp(4 * 1024, 64 * 1024) };
            let mut buf = vec![0u8; piece as usize];
            let mut n = 0u64;
            loop {
                let k = match body.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(with("timeout")),
                    Err(_) => return Err(with("cut_off")),
                };
                n += k as u64;
                if n > max {
                    return Err(with("too_large"));
                }
                out.write_all(&buf[..k]).map_err(|_| Failure::new("not_stored"))?;
                pace.took(k);
                if pace.over() {
                    return Err(with("timeout"));
                }
            }
            return Ok(Reply::New(v));
        }
        304 => return Ok(Reply::NotModified),
        401 | 403 => "denied",
        404 | 410 => "not_found",
        429 => "rate_limited",
        500..=599 => "server_error",
        _ => "unexpected_answer",
    };
    let retry_after = text(&r, header::RETRY_AFTER).and_then(|v| retry_after(&v, std::time::SystemTime::now()));
    Err(Failure { code, http: Some(status), retry_after })
}

/// The target of a redirect, checked before anything is sent there.
fn next(r: &Response<ureq::Body>, redirects: Redirects) -> Result<Zeroizing<String>, Failure> {
    let no = |code| Failure { http: Some(r.status().as_u16()), ..Failure::new(code) };
    let to = r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).ok_or_else(|| no("unexpected_answer"))?;
    let uri: Uri = to.parse().map_err(|_| no("unexpected_answer"))?;
    if uri.scheme_str() == Some("http") {
        return Err(no("redirect_to_http"));
    }
    match redirects {
        Redirects::Hosts(hosts) if permitted(&uri, hosts) => Ok(Zeroizing::new(to.to_string())),
        _ => Err(no("redirect_refused")),
    }
}

fn permitted(uri: &Uri, hosts: &[&str]) -> bool {
    let Some(a) = uri.authority() else { return false };
    uri.scheme_str() == Some("https")
        && !a.as_str().contains('@')
        && a.port().is_none_or(|p| p.as_str() == "443")
        && hosts.iter().any(|h| a.host().eq_ignore_ascii_case(h))
}

/// Only the kind of the error is used.
fn failure(e: &ureq::Error) -> Failure {
    let tls = |e: &rustls::Error| if matches!(e, rustls::Error::InvalidCertificate(_)) { "certificate" } else { "tls" };
    Failure::new(match e {
        ureq::Error::HostNotFound => "host_not_found",
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::RequireHttpsOnly(_) => "not_https",
        ureq::Error::ConnectProxyFailed(_) | ureq::Error::InvalidProxyUrl => "proxy",
        ureq::Error::Rustls(e) => tls(e),
        ureq::Error::Tls(_) | ureq::Error::Pem(_) | ureq::Error::TlsRequired => "tls",
        ureq::Error::Io(e) => match e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
            Some(e) => tls(e),
            None if e.kind() == std::io::ErrorKind::TimedOut => "timeout",
            None if e.kind() == std::io::ErrorKind::UnexpectedEof => "cut_off",
            None => "no_connection",
        },
        ureq::Error::ConnectionFailed => "no_connection",
        _ => "unexpected_answer",
    })
}

/// Seconds to wait: a number, or a time in the form of RFC 9110. English names are part of that format;
/// the language of the system plays no role. What cannot be read is unknown.
fn retry_after(v: &str, now: std::time::SystemTime) -> Option<u64> {
    let v = v.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse().ok();
    }
    let at = imvscan::feeds::validity::http_date(v)?;
    let now = now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(at.saturating_sub(now))
}

#[cfg(test)]
#[path = "../tests/support/server.rs"]
mod server;

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::server::{Answer, Server};
    use super::*;

    /// The size counts while the body is read: the server names no length.
    #[test]
    fn a_body_without_a_length_is_cut_at_the_limit() {
        let s = Server::start(false);
        s.answer("a.ndb", Answer::NoLength(vec![b'x'; 200_000]));
        s.answer("b.ndb", Answer::NoLength(vec![b'x'; 200_000]));
        let h = Https::with_roots(&[CertificateDer::from(s.root.clone())], None).ok().unwrap();
        let get = |file: &str, max| {
            let mut out = Vec::new();
            let r = h.get(
                Zeroizing::new(format!("https://localhost:{}/{file}", s.port)),
                Redirects::Never,
                &Validators::default(),
                &mut out,
                max,
            );
            (r.err().map(|f| f.code), out.len())
        };
        let (code, n) = get("a.ndb", 100_000);
        assert!(code == Some("too_large") && n <= 100_000, "{code:?} {n}");
        assert_eq!(get("b.ndb", 200_000), (None, 200_000));
    }

    #[test]
    fn a_download_keeps_the_limit_and_without_one_never_waits() {
        let (ms, k) = (Duration::from_millis, 1024);
        assert_eq!(Pace::owed(0, 1 << 40, Duration::ZERO), Duration::ZERO);
        assert_eq!(Pace::owed(100 * k, 50 * k, ms(100)), ms(400));
        assert_eq!(Pace::owed(100 * k, 50 * k, ms(900)), Duration::ZERO, "slower than the limit already");
        let s = Server::start(false);
        s.answer("a.ndb", Answer::NoLength(vec![b'x'; 200 * 1024]));
        let h = Https { rate: 200 * k, ..Https::with_roots(&[CertificateDer::from(s.root.clone())], None).ok().unwrap() };
        let (mut out, from) = (Vec::new(), Instant::now());
        let address = Zeroizing::new(format!("https://localhost:{}/a.ndb", s.port));
        assert!(h.get(address, Redirects::Never, &Validators::default(), &mut out, u64::MAX).is_ok());
        assert_eq!(out.len(), 200 * 1024);
        assert!(from.elapsed() >= ms(950), "{:?}", from.elapsed());
    }

    #[test]
    fn free_rules_follow_only_known_hosts() {
        let s = Server::start(false);
        s.answer("a", Answer::Status(302, "Location: https://localhost:1/b\r\n".into()));
        let h = Https::with_roots(&[CertificateDer::from(s.root.clone())], None).ok().unwrap();
        let r = h.get(
            Zeroizing::new(format!("https://localhost:{}/a", s.port)),
            Redirects::Hosts(&["localhost"]),
            &Validators::default(),
            &mut Vec::new(),
            10,
        );
        // The host is right, the port is not.
        assert_eq!(r.err().map(|f| (f.code, f.http)), Some(("redirect_refused", Some(302))));
        assert_eq!(s.requests().len(), 1);
    }

    #[test]
    fn a_waiting_time_is_read_or_unknown() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777 - 100);
        for (v, want) in [
            ("120", Some(120)),
            (" 0 ", Some(0)),
            ("Sun, 06 Nov 1994 08:49:37 GMT", Some(100)),
            ("Sun, 06 Nov 1993 08:49:37 GMT", Some(0)),
            ("Κυρ, 06 Νοε 1994 08:49:37 GMT", None),
            ("Sun, 06 Nov 1994 08:49:37 CET", None),
            ("Sun, 31 Feb 1994 08:49:37 GMT", None),
            ("-5", None),
            ("soon", None),
            ("", None),
        ] {
            assert_eq!(retry_after(v, now), want, "{v}");
        }
    }

    #[test]
    fn a_redirect_needs_the_exact_host_over_https_and_port_443() {
        let hosts = &["objects.example.com"];
        let ok = |u: &str| permitted(&u.parse().unwrap(), hosts);
        assert!(ok("https://objects.example.com/x") && ok("https://OBJECTS.example.com:443/x"));
        for bad in [
            "http://objects.example.com/x",
            "https://objects.example.com:8443/x",
            "https://objects.example.com.evil.net/x",
            "https://x.objects.example.com/x",
            "https://user@objects.example.com/x",
            "https://example.com/x",
            "/relative",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
