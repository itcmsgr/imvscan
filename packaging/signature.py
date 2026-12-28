#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Signatures of releases: check with GnuPG against the one release key, and gate for the public key in the repository
# Implements: ADR-018, ADR-048
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
#
# Assisted-by: Claude Code (Anthropic) — signature check, key gate and negative tests
# =============================================================================
"""Signatures of releases, checked with GnuPG in an empty key ring. No private key is used here.

  signature.py verify FILE SIGNATURE    the signature is from the release key in data/release-key
  signature.py tag NAME COMMIT          the signed tag NAME of this repository is on COMMIT, by the release key
  signature.py key                      key file, fingerprint and documents agree; or there is no key yet
  signature.py self-test                each fault is refused (makes throwaway keys and deletes them)

The exit code of gpg is not enough: it is 0 for a signature of an expired key. The status lines count.
The program itself checks the signature of a rule set again, without gpg (src/ruleset).
Exit: 0 correct, 1 refused, 2 the check could not run.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ("README.md", "SECURITY.md", "docs/operations/INSTALLATION.md")
ED25519, SHA2 = {"22", "27"}, {"8", "10"}  # OpenPGP numbers: EdDSA and Ed25519; SHA-256 and SHA-512


class Refused(Exception):
    pass


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def fingerprint(tree):
    """The fixed fingerprint, or None as long as there is no release key."""
    lines = [x.strip() for x in read(os.path.join(tree, "data/release-key/fingerprint")).splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    if not lines:
        return None
    if len(lines) != 1 or not re.fullmatch(r"[0-9A-Fa-f]{40}", lines[0]):
        raise Refused("data/release-key/fingerprint: not one fingerprint of 40 hexadecimal digits")
    return lines[0].upper()


def gpg(home, *args, data=None):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "GNUPGHOME": home}
    return subprocess.run(["gpg", "--batch", "--no-tty", "--no-autostart", *args], env=env, capture_output=True, text=True, input=data)


class KeyRing:
    """An empty key ring with the release key of a tree in it."""

    def __init__(self, tree):
        self.fpr = fingerprint(tree)
        if self.fpr is None:
            raise Refused("there is no release key yet (data/release-key)")
        self.home = tempfile.mkdtemp(prefix="imvscan-gpg.")
        r = gpg(self.home, "--import", os.path.join(tree, "data/release-key/release-key.asc"))
        if r.returncode:
            self.close()
            raise Refused("data/release-key/release-key.asc cannot be imported")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def judge(self, status):
        """(signing key, day of the signature as YYYY-MM-DD in UTC) from the status lines of gpg, or Refused."""
        rows = [x.split()[1:] for x in status.splitlines() if x.startswith("[GNUPG:] ")]
        seen = [r[0] for r in rows]
        for word, why in (("BADSIG", "wrong signature: the file was changed"), ("NO_PUBKEY", "signed by another key"),
                          ("REVKEYSIG", "the key is revoked"), ("EXPKEYSIG", "the key has expired"), ("EXPSIG", "the signature has expired"),
                          ("ERRSIG", "the signature cannot be checked")):
            if word in seen:
                raise Refused(why)
        valid = [r for r in rows if r[0] == "VALIDSIG"]
        if seen.count("GOODSIG") != 1 or len(valid) != 1 or len(valid[0]) < 11:
            raise Refused("not exactly one good signature")
        _, sub, day, _, _, _, _, algorithm, digest, _, main = valid[0][:11]
        if main != self.fpr:
            raise Refused("signed by another key")
        if algorithm not in ED25519 or digest not in SHA2:
            raise Refused("not Ed25519 with SHA-256 or SHA-512")
        return sub, day

    def verify(self, path, sig):
        return self.verify_dated(path, sig)[0]

    def verify_dated(self, path, sig):
        """The signing key and the day of the signature."""
        if not os.path.isfile(sig):
            raise Refused(f"{os.path.basename(sig)} is missing")
        return self.judge(gpg(self.home, "--status-fd", "1", "--verify", sig, path).stdout)

    def tag(self, repo, name, commit):
        def git(*a):
            return subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, env={**os.environ, "GNUPGHOME": self.home, "LC_ALL": "C"})
        if git("cat-file", "-t", f"refs/tags/{name}").stdout.strip() != "tag":
            raise Refused(f"{name} is not a signed tag")
        if git("rev-parse", f"refs/tags/{name}^{{commit}}").stdout.strip() != commit:
            raise Refused(f"the tag {name} is on another commit")
        # The name inside the signed object, not only the name of the reference.
        if f"\ntag {name}\n" not in git("cat-file", "tag", f"refs/tags/{name}").stdout:
            raise Refused(f"the signed tag has another name than {name}")
        return self.judge(git("-c", "gpg.format=openpgp", "-c", "gpg.program=gpg", "verify-tag", "--raw", f"refs/tags/{name}").stderr)[0]


def verify(tree, path, sig):
    with KeyRing(tree) as k:
        return k.verify(path, sig)


def key_problems(tree):
    """(problems, fingerprint or None)"""
    try:
        fpr = fingerprint(tree)
    except Refused as e:
        return [str(e)], None
    text = read(os.path.join(tree, "data/release-key/release-key.asc"))
    if "PRIVATE KEY" in text:
        return ["data/release-key/release-key.asc holds a PRIVATE key: remove it and replace the key"], fpr
    if fpr is None:
        return (["there is a key file, but no fingerprint"] if "BEGIN PGP" in text else []), None
    bad = []
    with KeyRing(tree) as k:
        rows = [x.split(":") for x in gpg(k.home, "--with-colons", "--list-keys").stdout.splitlines()]
    mains = [i for i, r in enumerate(rows) if r[0] == "pub"]
    if len(mains) != 1 or rows[mains[0] + 1][9] != fpr:
        return ["release-key.asc is not the one key with this fingerprint"], fpr
    keys = [r for r in rows if r[0] in ("pub", "sub")]
    if any(r[3] not in ED25519 for r in keys if r[0] == "pub" or "s" in r[11]):
        bad.append("the main key and the signing keys must be Ed25519")
    if not any("s" in r[11] and r[1] not in "rei" for r in keys):
        bad.append("no key in release-key.asc can sign now (expired or revoked)")
    for d in DOCS:
        if fpr not in re.sub(r"[\s`]", "", read(os.path.join(tree, d))).upper():
            bad.append(f"{d} does not show the fingerprint {fpr}")
    return bad, fpr


# --- self-test ----------------------------------------------------------------------------------
class TestKey:
    """A throwaway key with a signing subkey, in a temporary directory."""

    def __init__(self, base, name, algorithm="ed25519"):
        self.home = os.path.join(base, name)
        os.mkdir(self.home, 0o700)
        self.run("--quick-gen-key", f"Throwaway test key {name} <{name}@example.invalid>", algorithm, "cert", "1y")
        self.fpr = next(r.split(":")[9] for r in self.run("--with-colons", "--list-keys").splitlines() if r.startswith("fpr:"))
        self.run("--quick-add-key", self.fpr, algorithm, "sign", "1y")

    def run(self, *args):
        env = {**os.environ, "LC_ALL": "C", "GNUPGHOME": self.home}
        return subprocess.run(["gpg", "--batch", "--no-tty", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "", *args],
                              env=env, check=True, capture_output=True, text=True).stdout

    def sign(self, path, *args):
        self.run("--yes", "--armor", "--local-user", self.fpr, *args, "--output", path + ".asc", "--detach-sign", path)

    def install(self, tree):
        """Make this key the release key of a tree."""
        d = os.path.join(tree, "data/release-key")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "fingerprint"), "w", encoding="utf-8") as fh:
            fh.write(f"# test key\n{self.fpr}\n")
        with open(os.path.join(d, "release-key.asc"), "w", encoding="utf-8") as fh:
            fh.write(self.run("--armor", "--export", self.fpr))

    def close(self):
        subprocess.run(["gpgconf", "--homedir", self.home, "--kill", "all"], check=False, capture_output=True)


def self_test():
    failed = done = 0

    def case(name, fn, why=None):
        nonlocal failed, done
        done += 1
        try:
            fn()
            got = None
        except Refused as e:
            got = str(e)
        if (got is None) != (why is None) or (why and why not in got):
            failed += 1
            print(f"signature self-test: FAIL, {name}: {got}")

    with tempfile.TemporaryDirectory(prefix="imvscan-sig.") as tmp:
        keys = []
        try:
            a, b, r = (keys.append(TestKey(tmp, n, alg)) or keys[-1] for n, alg in (("a", "ed25519"), ("b", "ed25519"), ("r", "rsa2048")))
            tree, f = os.path.join(tmp, "tree"), os.path.join(tmp, "SHA256SUMS")
            a.install(tree)
            for d in DOCS:
                os.makedirs(os.path.dirname(os.path.join(tree, d)), exist_ok=True)
                with open(os.path.join(tree, d), "w", encoding="utf-8") as fh:
                    fh.write("Fingerprint: `" + " ".join(a.fpr[i:i + 4] for i in range(0, 40, 4)) + "`\n")

            def content(text):
                with open(f, "w", encoding="utf-8") as fh:
                    fh.write(text)

            def check():
                verify(tree, f, f + ".asc")

            def gate(t=tree):
                bad, _ = key_problems(t)
                if bad:
                    raise Refused("; ".join(bad))
            content("list\n")
            case("no signature", check, "is missing")
            a.sign(f)
            case("good", check)
            content("lisT\n")
            case("changed file", check, "wrong signature")
            content("list\n")
            b.sign(f)
            case("another key", check, "another key")
            a.sign(f, "--digest-algo", "SHA384")
            case("another digest", check, "not Ed25519")
            with open(f + ".asc", "w", encoding="utf-8") as fh:
                fh.write("text\n")
            case("not a signature", check, "not exactly one")

            repo = os.path.join(tmp, "repo")
            env = {**os.environ, "GNUPGHOME": a.home, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}

            def git(*args):
                return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], env=env, check=True,
                                      capture_output=True, text=True).stdout.strip()
            os.mkdir(repo)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "1")
            first = git("rev-parse", "HEAD")
            git("tag", "-u", a.fpr, "-m", "rules-1", "rules-1")
            git("tag", "plain")
            git("tag", "-a", "-m", "x", "unsigned")
            git("update-ref", "refs/tags/rules-2", git("rev-parse", "refs/tags/rules-1"))

            def tag(name, commit=first):
                with KeyRing(tree) as k:
                    k.tag(repo, name, commit)
            case("good tag", lambda: tag("rules-1"))
            case("tag on another commit", lambda: tag("rules-1", "0" * 40), "another commit")
            case("plain tag", lambda: tag("plain"), "not a signed tag")
            case("tag without a signature", lambda: tag("unsigned"), "not exactly one")
            case("signed tag under another name", lambda: tag("rules-2"), "another name")

            case("key gate: good", gate)
            with open(os.path.join(tree, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("Fingerprint: " + b.fpr)
            case("key gate: another fingerprint in a document", gate, "README.md does not show")
            b_key = b.run("--armor", "--export", b.fpr)
            key_file, print_file = (os.path.join(tree, "data/release-key", n) for n in ("release-key.asc", "fingerprint"))

            def put(path, text):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            put(key_file, b_key)
            case("key gate: key of another fingerprint", gate, "not the one key")
            put(key_file, a.run("--armor", "--export", a.fpr) + b_key)
            case("key gate: two keys", gate, "not the one key")
            put(key_file, a.run("--armor", "--export-secret-keys", a.fpr))
            case("key gate: private key", gate, "PRIVATE key")
            put(key_file, b_key)
            put(print_file, "# none\n")
            case("key gate: key without a fingerprint", gate, "no fingerprint")
            put(key_file, "none\n")
            case("key gate: no key yet", gate)
            case("no key yet: nothing is accepted", check, "no release key yet")
            r.install(tree)
            case("key gate: RSA", gate, "must be Ed25519")
            put(f, "list\n")
            r.sign(f)
            case("RSA signature", check, "not Ed25519")
        finally:
            for k in keys:
                k.close()
    print(f"signature self-test: {'OK' if not failed else 'FAIL'} ({done} cases)")
    return 1 if failed else 0


def main(argv):
    try:
        if argv == ["self-test"]:
            return self_test()
        if argv == ["key"]:
            bad, fpr = key_problems(REPO)
            for b in bad:
                print(f"signature: {b}")
            if not bad:
                print(f"signature: OK, release key {fpr}" if fpr else "signature: OK, but there is NO RELEASE KEY YET: signed rules and signed releases are not possible")
            return 1 if bad else 0
        if len(argv) == 3 and argv[0] == "verify":
            print(f"signature: OK, {os.path.basename(argv[1])} is signed by {verify(REPO, argv[1], argv[2])}")
            return 0
        if len(argv) == 3 and argv[0] == "tag":
            with KeyRing(REPO) as k:
                print(f"signature: OK, tag {argv[1]} is signed by {k.tag(REPO, argv[1], argv[2])}")
            return 0
    except Refused as e:
        print(f"signature: REFUSED: {e}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"signature: ERROR, could not run: {e}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
