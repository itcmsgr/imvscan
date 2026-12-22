#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Toolchain pins: requirements, version check, provenance against PyPI, signed ziglang.org release and crates.io
# Implements: ADR-008
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — toolchain provenance verifier and minisign self-test
# =============================================================================
"""Pinned zig / cargo-zigbuild toolchain (packaging/toolchain.toml): install inputs and provenance.

  toolchain.py requirements           pip requirement line with the pinned wheel hash
  toolchain.py zigbuild-version       pinned cargo-zigbuild version
  toolchain.py check-zig              every zig this host would use reports the pinned version
  toolchain.py verify --work DIR      download and prove the pins against independent sources:
      T1 PyPI's published SHA-256 for the wheel equals the pin, and the downloaded wheel matches;
      T2 the ziglang.org release matches its pin and its minisign signature verifies with the
         pinned Zig key (trusted comment names the file);
      T3 every file of the wheel's zig tree equals the signed release's file (byte identical);
         release files absent from the wheel are only the recorded ones (release_only);
      T4 crates.io's published checksum for cargo-zigbuild equals the pin.
  toolchain.py self-test              offline: minisign verification accepts a valid signature and
                                      rejects altered data, signature, trusted comment and key

Python 3.11+ standard library plus the openssl command (Ed25519). Network only in verify.
Exit: 0 pass, 1 a check failed, 2 could not run.
"""
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PINS = os.path.join(HERE, "..", "toolchain.toml")
UA = {"User-Agent": "imvscan-ci-toolchain-check"}
SHIMS = {"ziglang/__init__.py", "ziglang/__main__.py"}


def pins():
    with open(PINS, "rb") as fh:
        return tomllib.load(fh)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url, dest=None):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:
        data = r.read()
    if dest:
        with open(dest, "wb") as fh:
            fh.write(data)
    return data


def ed25519_verify(key32, msg, sig64):
    der = bytes.fromhex("302a300506032b6570032100") + key32
    with tempfile.TemporaryDirectory() as d:
        for n, b in (("k", der), ("m", msg), ("s", sig64)):
            with open(os.path.join(d, n), "wb") as fh:
                fh.write(b)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                            os.path.join(d, "k"), "-rawin", "-in", os.path.join(d, "m"), "-sigfile",
                            os.path.join(d, "s")], capture_output=True)
    return r.returncode == 0


def minisign_verify(data, sig_text, pubkey_b64):
    """Return the trusted comment if the minisign signature is valid, else None."""
    try:
        pk = base64.b64decode(pubkey_b64)
        lines = sig_text.strip("\n").split("\n")
        sig = base64.b64decode(lines[1])
        gsig = base64.b64decode(lines[3])
    except (ValueError, IndexError):
        return None
    if len(pk) != 42 or pk[:2] != b"Ed" or len(sig) != 74 or sig[2:10] != pk[2:10] or len(gsig) != 64:
        return None
    if not lines[2].startswith("trusted comment: "):
        return None
    trusted = lines[2][len("trusted comment: "):]
    msg = hashlib.blake2b(data, digest_size=64).digest() if sig[:2] == b"ED" else data
    if sig[:2] not in (b"ED", b"Ed") or not ed25519_verify(pk[10:], msg, sig[10:]):
        return None
    if not ed25519_verify(pk[10:], sig[10:] + trusted.encode(), gsig):
        return None
    return trusted


def zig_versions():
    out = {}
    for name, cmd in (("python3 -m ziglang", [sys.executable, "-m", "ziglang", "version"]), ("zig", ["zig", "version"])):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            out[name] = r.stdout.strip()
    return out


def verify(work):
    p = pins()
    z, cz = p["zig"], p["cargo_zigbuild"]
    os.makedirs(work, exist_ok=True)
    bad = []

    def check(ok, label):
        print(("PASS  " if ok else "FAIL  ") + label)
        if not ok:
            bad.append(label)
    # T1 PyPI published hash
    meta = json.loads(fetch(f"https://pypi.org/pypi/ziglang/{z['version']}/json"))
    pub = {u["filename"]: u["digests"]["sha256"] for u in meta["urls"]}
    check(pub.get(z["wheel"]) == z["wheel_sha256"], f"T1 PyPI publishes {z['wheel_sha256']} for {z['wheel']}")
    wurl = next(u["url"] for u in meta["urls"] if u["filename"] == z["wheel"])
    wheel = fetch(wurl, os.path.join(work, z["wheel"]))
    check(sha256(wheel) == z["wheel_sha256"], "T1 downloaded wheel matches the pin")
    # T2 signed release
    rel = fetch(z["release_url"], os.path.join(work, z["release"]))
    sig = fetch(z["release_url"] + ".minisig", os.path.join(work, z["release"] + ".minisig")).decode()
    check(sha256(rel) == z["release_sha256"], "T2 ziglang.org release matches the pin")
    trusted = minisign_verify(rel, sig, z["minisign_key"])
    check(trusted is not None, "T2 minisign signature verifies with the pinned Zig key")
    check(trusted is not None and f"file:{z['release']}" in trusted, "T2 trusted comment names the release file")
    # T3 wheel tree == signed release tree
    top = z["release"][:-len(".tar.xz")]
    with tarfile.open(fileobj=io.BytesIO(rel), mode="r:xz") as t:
        rfiles = {m.name[len(top) + 1:]: sha256(t.extractfile(m).read()) for m in t.getmembers()
                  if m.isfile() and m.name.startswith(top + "/")}
    with zipfile.ZipFile(io.BytesIO(wheel)) as w:
        wfiles = {n[len("ziglang/"):]: sha256(w.read(n)) for n in w.namelist()
                  if n.startswith("ziglang/") and not n.endswith("/") and n not in SHIMS}
    diff = sorted(k for k in wfiles if rfiles.get(k) != wfiles[k])
    check(not diff, f"T3 all {len(wfiles)} wheel files equal the signed release" + (f" (differ: {diff[:5]})" if diff else ""))
    check("zig" in wfiles and wfiles.get("zig") == rfiles.get("zig"), "T3 the zig binary is the signed release's binary")
    extra = sorted(set(rfiles) - set(wfiles))
    check(extra == sorted(z["release_only"]), f"T3 release files absent from the wheel are only {z['release_only']} (found {extra[:5]})")
    # T4 crates.io
    cmeta = json.loads(fetch(f"https://crates.io/api/v1/crates/cargo-zigbuild/{cz['version']}"))
    check(cmeta["version"]["checksum"] == cz["crate_sha256"], f"T4 crates.io publishes {cz['crate_sha256']} for cargo-zigbuild {cz['version']}")
    print(f"toolchain verify: {'OK' if not bad else 'FAILED'} ({len(bad)} failed)")
    return 1 if bad else 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        k = os.path.join(d, "k.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", k], check=True, capture_output=True)
        pub = subprocess.run(["openssl", "pkey", "-in", k, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout[-32:]

        def sign(msg):
            m = os.path.join(d, "m")
            with open(m, "wb") as fh:
                fh.write(msg)
            return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", m],
                                  check=True, capture_output=True).stdout
        keyid = b"\x01" * 8
        data = b"synthetic release bytes"
        s = sign(hashlib.blake2b(data, digest_size=64).digest())
        trusted = "timestamp:0\tfile:x.tar.xz\thashed"
        g = sign(s + trusted.encode())
        pk = base64.b64encode(b"Ed" + keyid + pub).decode()

        def text(sig=s, tc=trusted, gs=g):
            return "untrusted comment: test\n" + base64.b64encode(b"ED" + keyid + sig).decode() + \
                "\ntrusted comment: " + tc + "\n" + base64.b64encode(gs).decode() + "\n"
        other = base64.b64encode(b"Ed" + keyid + bytes(32 - 1) + b"\x01").decode()
        flip = bytes([s[0] ^ 1]) + s[1:]
        cases = [("valid", data, text(), pk, True), ("data altered", data + b"!", text(), pk, False),
                 ("signature altered", data, text(sig=flip), pk, False),
                 ("trusted comment altered", data, text(tc=trusted + "x"), pk, False),
                 ("other key", data, text(), other, False)]
        bad = [n for n, dt, st, key, want in cases if (minisign_verify(dt, st, key) is not None) != want]
    if bad:
        print("toolchain self-test: FAIL: " + ", ".join(bad))
        return 1
    print(f"toolchain self-test: OK ({len(cases)} minisign cases)")
    return 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "requirements":
        z = pins()["zig"]
        print(f"ziglang=={z['version']} --hash=sha256:{z['wheel_sha256']}")
        return 0
    if cmd == "zigbuild-version":
        print(pins()["cargo_zigbuild"]["version"])
        return 0
    if cmd == "check-zig":
        want = pins()["zig"]["version"]
        found = zig_versions()
        if not found:
            print("toolchain: no zig found (python3 -m ziglang or zig)")
            return 1
        wrong = {k: v for k, v in found.items() if v != want}
        for k, v in found.items():
            print(f"toolchain: {k} version {v}" + ("" if v == want else f" != pinned {want}"))
        return 1 if wrong else 0
    if cmd == "verify" and len(argv) == 4 and argv[2] == "--work":
        return verify(argv[3])
    if cmd == "self-test":
        return self_test()
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as e:  # fail closed: a check that could not run is not a pass
        print(f"toolchain: ERROR, could not run: {type(e).__name__}: {e}")
        sys.exit(2)
