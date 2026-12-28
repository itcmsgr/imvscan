// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: HTTPS server on the loopback address with certificates made for the test
// Implements: ADR-034
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — test server of the updater
// =============================================================================
//! Every certificate and key is made when the test runs and is worthless afterwards. The server gives each
//! path the answers it was told, one after the other, and keeps what was asked.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

#[derive(Clone)]
#[allow(dead_code)] // Each test program uses some of them.
pub enum Answer {
    /// 200 with a body and an ETag.
    File(Vec<u8>, &'static str),
    /// 200 without a length: the end of the connection ends the body.
    NoLength(Vec<u8>),
    /// 200 that announces this many bytes and sends the body only.
    Announce(u64, Vec<u8>),
    /// A status with more header lines and no body.
    Status(u16, String),
    /// Accept the request and say nothing.
    Silence,
}

type Script = Arc<Mutex<BTreeMap<String, VecDeque<Answer>>>>;

pub struct Server {
    pub port: u16,
    /// The certificate that a client has to trust, DER.
    pub root: Vec<u8>,
    script: Script,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    pub fn start(expired: bool) -> Self {
        let (root, leaf, key) = certificates(expired);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(leaf)], PrivateKeyDer::Pkcs8(key.into()))
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = Server { port: listener.local_addr().unwrap().port(), root, script: Script::default(), requests: Arc::default() };
        let (script, requests) = (s.script.clone(), s.requests.clone());
        std::thread::spawn(move || {
            for c in listener.incoming().flatten() {
                let (config, script, requests) = (config.clone(), script.clone(), requests.clone());
                std::thread::spawn(move || serve(c, config, &script, &requests));
            }
        });
        s
    }

    /// The next answer for the file at the end of the path.
    pub fn answer(&self, file: &str, a: Answer) {
        self.script.lock().unwrap().entry(file.into()).or_default().push_back(a);
    }

    /// Leave out the next answer for `file`; false: there was none.
    #[allow(dead_code)]
    pub fn skip(&self, file: &str) -> bool {
        self.script.lock().unwrap().get_mut(file).and_then(VecDeque::pop_front).is_some()
    }

    /// A proxy on the loopback address that brings every connection to port 443 of any host to this server.
    /// The program under test uses its real addresses, and nothing leaves this machine. Gives the port and the
    /// targets that were asked for.
    #[allow(dead_code)]
    pub fn proxy(&self) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, server, targets) = (listener.local_addr().unwrap().port(), self.port, Arc::<Mutex<Vec<String>>>::default());
        let seen = targets.clone();
        std::thread::spawn(move || {
            for c in listener.incoming().flatten() {
                let seen = seen.clone();
                std::thread::spawn(move || tunnel(c, server, &seen));
            }
        });
        (port, targets)
    }

    /// Every request so far, with its header lines.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn tunnel(mut c: TcpStream, server: u16, seen: &Mutex<Vec<String>>) -> Option<()> {
    let (mut head, mut b) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        c.read_exact(&mut b).ok()?;
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let target = head.strip_prefix("CONNECT ")?.split(' ').next()?.to_string();
    seen.lock().unwrap().push(target.clone());
    if !target.ends_with(":443") {
        return c.write_all(b"HTTP/1.1 403 X\r\nContent-Length: 0\r\n\r\n").ok();
    }
    let mut s = TcpStream::connect(("127.0.0.1", server)).ok()?;
    c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").ok()?;
    let (mut from, mut to) = (c.try_clone().ok()?, s.try_clone().ok()?);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut s, &mut c);
    c.shutdown(std::net::Shutdown::Write).ok()
}

fn serve(c: TcpStream, config: Arc<ServerConfig>, script: &Script, requests: &Mutex<Vec<String>>) {
    let Ok(tls) = ServerConnection::new(config) else { return };
    let mut s = StreamOwned::new(tls, c);
    let (mut head, mut b) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut b) {
            Ok(1) => head.push(b[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
    let file = path.rsplit('/').next().unwrap_or_default().to_string();
    requests.lock().unwrap().push(head);
    let next = script.lock().unwrap().get_mut(&file).and_then(VecDeque::pop_front);
    let ok = |more: &str| format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{more}\r\n").into_bytes();
    let (head, body) = match next.unwrap_or(Answer::Status(404, String::new())) {
        Answer::File(body, etag) => (ok(&format!("Content-Length: {}\r\nETag: \"{etag}\"\r\n", body.len())), body),
        Answer::NoLength(body) => (ok(""), body),
        Answer::Announce(n, body) => (ok(&format!("Content-Length: {n}\r\n")), body),
        Answer::Status(code, more) => {
            (format!("HTTP/1.1 {code} X\r\nConnection: close\r\nContent-Length: 0\r\n{more}\r\n").into_bytes(), Vec::new())
        }
        Answer::Silence => {
            std::thread::sleep(std::time::Duration::from_secs(30));
            return;
        }
    };
    // The client may have gone.
    let _ = s.write_all(&head).and_then(|()| s.write_all(&body));
    s.conn.send_close_notify();
    let _ = s.flush();
}

// ---- certificates: just enough DER for one root and one certificate of the server ----

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut v = vec![tag];
    match body.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend(body);
    v
}

fn name(s: &str) -> Vec<u8> {
    let cn = der(0x30, &[&[0x06, 3, 0x55, 4, 3], &der(0x0c, &[s.as_bytes()])]);
    der(0x30, &[&der(0x31, &[&cn])])
}

fn certificate(subject: &str, issuer: &str, until: &str, extension: &[u8], public: &[u8], signer: &EcdsaKeyPair, serial: u8) -> Vec<u8> {
    // ecdsa-with-SHA256; id-ecPublicKey with prime256v1.
    let algorithm = der(0x30, &[&[0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]]);
    let curve = der(0x30, &[&[0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1], &[0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]]);
    let tbs = der(
        0x30,
        &[
            &der(0xa0, &[&[2, 1, 2]]),
            &[2, 1, serial],
            &algorithm,
            &name(issuer),
            &der(0x30, &[&der(0x17, &[b"200101000000Z"]), &der(0x17, &[until.as_bytes()])]),
            &name(subject),
            &der(0x30, &[&curve, &der(0x03, &[&[0], public])]),
            &der(0xa3, &[&der(0x30, &[extension])]),
        ],
    );
    let signature = signer.sign(&SystemRandom::new(), &tbs).unwrap();
    der(0x30, &[&tbs, &algorithm, &der(0x03, &[&[0], signature.as_ref()])])
}

/// The names that the certificate of the server has: the loopback name, and the hosts of GitHub for tests that
/// reach the server through [`Server::proxy`].
const NAMES: [&str; 4] = ["localhost", "api.github.com", "github.com", "release-assets.githubusercontent.com"];

/// Root certificate, certificate of the server, key of the server.
fn certificates(expired: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let new = || {
        let p = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).unwrap();
        let k = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p.as_ref()).unwrap();
        (k, p.as_ref().to_vec())
    };
    let ((ca, _), (own, pkcs8)) = (new(), new());
    // basicConstraints, critical: CA. subjectAltName: DNS names.
    let names: Vec<u8> = NAMES.iter().flat_map(|n| der(0x82, &[n.as_bytes()])).collect();
    let is_ca = der(0x30, &[&[0x06, 3, 0x55, 0x1d, 0x13], &[1, 1, 0xff], &der(0x04, &[&der(0x30, &[&[1, 1, 0xff]])])]);
    let host = der(0x30, &[&[0x06, 3, 0x55, 0x1d, 0x11], &der(0x04, &[&der(0x30, &[&names])])]);
    let root = certificate("Test root", "Test root", "491231235959Z", &is_ca, ca.public_key().as_ref(), &ca, 1);
    let until = if expired { "210101000000Z" } else { "491231235959Z" };
    let leaf = certificate("localhost", "Test root", until, &host, own.public_key().as_ref(), &ca, 2);
    (root, leaf, pkcs8)
}

#[allow(dead_code)]
pub fn pem(der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in der.chunks(48) {
        for c in line.chunks(3) {
            let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..4 {
                s.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
            }
        }
        s.push('\n');
    }
    s + "-----END CERTIFICATE-----\n"
}
