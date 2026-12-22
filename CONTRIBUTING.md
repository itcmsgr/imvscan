<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Contributing to iMVScan

iMVScan is a security tool. Its value depends on two things: what it reports is true, and its limits are stated. The rules below protect that.

The project is in a gated prototype phase. Scope is set by the project owner through recorded architecture decisions (the public identifiers are listed in `docs/IDS.md`). Before starting a feature or a change of behaviour, open an issue. Do not report security vulnerabilities in issues or pull requests; a private reporting channel will be published in `SECURITY.md` before the first public release.

## Build and test

```sh
make hooks          # once per clone: commit-msg and pre-push hooks
make check-code     # while working: fmt + clippy -D warnings + all tests
make check          # before every push: every local gate, with evidence for the exact tree
make remote-check   # maintainers: sync to the build host, verify the tree identity, run make check-code there
```

`make check` is mandatory before a push; the procedure and the shell rules are in [`docs/development/VALIDATION.md`](docs/development/VALIDATION.md). CI runs the same `make` targets. Three aggregate checks are required: `ci/quality`, `ci/tests` and `ci/security-policy`.

Every change comes with tests. A bug fix needs a regression test that fails before the fix. A parser change needs valid, malformed and boundary fixtures. Unsupported signature semantics are counted, never weakened into a broader rule.

## Commit attribution (mandatory)

Every commit carries one or more `Assisted-by:` trailers, as defined in [`AI_ASSISTED_DEVELOPMENT.md`](AI_ASSISTED_DEVELOPMENT.md):

```text
Assisted-by: Claude Code (parser implementation and fixtures)
Assisted-by: none
```

AI `Co-Authored-By:` trailers are rejected. Human co-authors are welcome. Check your branch with `make attribution-check`. `make hooks` installs the hook that checks each message.

**DCO sign-off is mandatory** for every published commit: `Signed-off-by: Your Name <email>`, equal to the commit author (`git commit -s`). It is your personal Developer Certificate of Origin 1.1 declaration. Nobody may add one on another person's behalf, and an AI tool never adds or makes one; AI-assisted commits stay unsigned until the responsible human has reviewed and signed them. Check with `make dco-check`.

## Pull requests

Complete the pull request template, including the AI-assistance disclosure, the evidence (commands run and results) and the security impact. Do not present locally passed tests as CI results, or the reverse.

## Never commit

- Provider signature databases or extracts (ClamAV/Talos, SecuriteInfo, LMD, Sanesecurity and others). Test fixtures are synthetic and small (`tests/`).
- Credentials, provider URLs containing tokens, private keys, `.env` files.
- Live malware, or samples taken from customer systems.
- Customer paths, hostnames or report contents.

## Licence

Contributions are accepted under the Mozilla Public License 2.0 (`LICENSE`). Third-party code must be compatible with the dependency policy in `deny.toml`.
