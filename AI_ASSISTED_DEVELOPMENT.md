<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# AI-Assisted Development

**Status:** Accepted policy (ADR-052, owner 2026-12-05). ITCMS-wide engineering standard shared with NFTBan and ISEDRAF.
**Authority:** This file is the single authoritative attribution policy for iMVScan. `CONTRIBUTING.md`, the pull request template and the release notes template refer to it; they do not restate it.

The structure follows the convention already established in the ITCMS projects NFTBan and ISEDRAF (inspected, not copied). One difference is deliberate: iMVScan **requires a release-specific acknowledgement in every public release** (see *Release attribution*).

## Project ownership and engineering responsibility

iMVScan — Intelligent Malware & Virus Scanner — is conceived, directed, owned and maintained by:

**Antonios Voulvoulis / ITCMS** — Founder, Principal Architect, Project Owner, Maintainer and final release authority.

The project follows a transparent, human-directed, AI-assisted engineering method. AI systems are engineering assistance tools. They do not determine project scope, approve architecture decisions, authorize deployments or control releases. Final architecture decisions, acceptance criteria, licensing, security responsibility and release authority remain with the human project owner.

*Note:* "Intelligent" in the product name describes the scanner's engineering approach. The iMVScan software itself does not use AI or machine learning. This policy concerns how the software is **developed**.

## AI tools and their actual contributions

Only tools that materially contributed to iMVScan are listed. A tool used in another ITCMS project is not listed here unless it contributes to iMVScan.

| Tool | Provider | Contribution to iMVScan (to date) |
|---|---|---|
| ChatGPT | OpenAI | Architecture development and design review; security architecture and privilege boundaries; portability, FHS and distribution strategy; signature-provider and BYOL strategy; operational architecture; OpenMetrics, reporting and notification design; CI/CD and release governance; documentation and acceptance-evidence review |
| Claude / Claude Code | Anthropic | Architecture review and technical challenges; native Rust implementation; repository engineering; dependency and build analysis; functional and security testing; debugging and benchmarking; build automation; preparation of acceptance evidence |

Additional tools are acknowledged when, and only when, they materially contribute. Attribution describes actual assistance. It does not imply authorship, ownership, endorsement, certification or decision authority.

## Development method

1. Human-defined requirements and architectural direction.
2. AI-assisted architecture proposals and technical challenges.
3. Human approval of architecture decisions (recorded by the project owner; public identifiers in `docs/IDS.md`).
4. Controlled implementation within an authorized phase (gate).
5. Functional and negative testing.
6. Security and dependency validation.
7. Performance measurement.
8. Distribution compatibility testing.
9. Evidence-based acceptance.
10. Explicit human release authorization.

An AI-generated proposal may be accepted, modified, rejected, superseded, deferred or recorded as an open question. Only requirements recorded in the authoritative project documentation become implementation requirements.

## Commit attribution

Two trailers with two different meanings:

| Trailer | Meaning | Policy |
|---|---|---|
| `Assisted-by: <tool> (<specific contribution>)` | **Disclosure** that the change was AI-assisted. Implies no authorship and no rights | **Required** on every new commit. One trailer per tool. `Assisted-by: none` when no AI was used |
| `Co-Authored-By: <AI tool or provider>` | **Authorship claim** | **Must not be added** for any AI tool or provider, in any form |

```text
feat(metrics): establish canonical metrics registry

Implement the approved single-producer metrics architecture.

Assisted-by: ChatGPT (metrics architecture and security requirements)
Assisted-by: Claude Code (Rust implementation and regression testing)
```

```text
docs: update project contact information

Assisted-by: none
```

Rules:

- The contribution in parentheses must be specific to the commit, for example "Rust implementation and regression testing", not "help". Never credit a tool that did not take part in that commit.
- AI tools are never Git authors, committers, maintainers, owners or co-authors.
- Human collaborators receive normal authorship and `Co-Authored-By` credit.
- `Signed-off-by:` is a personal declaration by the responsible human contributor. No AI tool may add one, and nobody may add one on another person's behalf.
- If an assistant or IDE adds an AI `Co-Authored-By:` trailer automatically, remove it before committing.
- **Automated commits:** commits authored by automation accounts (for example `dependabot[bot]`, `renovate[bot]`, `github-actions[bot]`) must carry `Assisted-by: none`. The list is maintained in `scripts/ci/check-attribution.sh` (`AUTOMATION_AUTHORS`).

### Enforcement

- `scripts/ci/check-attribution.sh` runs inside the existing `ci/security-policy` check on the incoming commit range. It is not an additional required status check. Locally, run `make attribution-check` (structure) and `make dco-check` (structure + human sign-off). The optional `git-hooks/commit-msg` hook runs the same rules.
- It rejects a missing or malformed `Assisted-by:` trailer, rejects an AI `Co-Authored-By:` trailer (case-insensitive), allows human co-authors and skips merge commits.
- The check verifies the *structure* of the attribution only. Whether a declared contribution actually happened is a human review responsibility, and a false or invented attribution is treated as a defect.

### Developer Certificate of Origin (DCO)

Owner decision 2026-12-06: every commit that is published carries a human sign-off.

- `Signed-off-by: Name <email>` is the responsible person's declaration under the Developer
  Certificate of Origin 1.1 (https://developercertificate.org/) that they have the right to submit
  the change under the project licence (MPL-2.0).
- It must equal the commit author identity. It is never added by an AI agent, never generated
  automatically on someone's behalf, and never names an AI tool or provider.
- Workflow: AI-assisted commits are created **unsigned**. The responsible human reviews them and
  signs off, either when committing (`git commit -s`) or before publication on unpublished
  commits (`scripts/release/owner-signoff.sh`, which changes messages only and verifies that
  trees and merge topology stay identical; `git rebase --signoff` would linearize or redo merges). Signing off is the human approval step; pushing
  requires it.
- Enforcement: `scripts/ci/check-attribution.sh --require-signoff` runs in `ci/security-policy`
  (no new required check) and as `make dco-check` before a push. An AI identity in a
  `Signed-off-by:` line is rejected in every mode.

### Historical commits

> These hashes predate the 2026-12-06 pre-publication redaction rewrite. Their current
> equivalents are recorded in the owner's history-correction record.

The first three local commits were created before this policy and carried an AI
`Co-Authored-By:` trailer. They were never published. With owner authorization (one-time
pre-publication exception, 2026-12-06) their messages were corrected: the trailer was replaced by
an accurate `Assisted-by:` line and a note. Source trees are byte-identical (verified per commit);
the full original history is preserved in a local backup bundle. Old → new mapping:

| Before | After | Subject |
|---|---|---|
| `a6b44ee` | `56aecee` | P0 accepted baseline |
| `23b0344` | `6436676` | P1: format contract, feed registry, signature generations |
| `1d76881` | `5987062` | P1 closeout: IGN/IGN2 exclusion lists |
| `63db8d2` | `e9e46ed` | docs: product engineering amendment and AI governance (parent changed only) |
| `82dcda0` | `88ed0d8` | P2 operational core (parent changed only) |
| `328b24a` | `f9bbd5e` | Architecture inventory; G-01…G-05 fixes (parent changed only) |
| `5f8f58f` | `4fdc979` | HEX matcher (parent changed only) |
| `83fee97` | `5b78dc6` | docs: P2 evidence report (parent changed only) |

Tags `p0-baseline`, `p1-accepted` and `p1-closeout` were moved to the corrected commits. This
operation is **never** repeated on published history. Attribution checking now covers all history
after the GitHub-created root commit.

## Release attribution

Every public release **must** contain a **Development & Acknowledgements** section (template: `docs/releases/RELEASE_NOTES_TEMPLATE.md`) that identifies:

- the human project owner and release authority;
- the AI tools that materially contributed to *this* release, and what each one actually did;
- external human contributors, where applicable;
- relevant third-party technologies (`THIRD_PARTY_NOTICES.md`);
- the statement that AI assistance does not imply authorship, ownership, endorsement or certification by any AI provider.

`make release-check` blocks release preparation if the section is missing or incomplete (`scripts/release/check-release-notes.sh`). Release notes must not suggest that OpenAI, Anthropic or any other provider endorses, certifies, maintains or validates iMVScan.

## Design provenance

Architecture decisions and acceptance records may identify where a material proposal, review finding or technical challenge came from: a human requirement, an AI-assisted proposal, an alternative considered, a review finding or an acceptance decision, together with its implementation and test evidence. This is informational provenance only.

Private prompts, confidential information, internal reasoning and raw conversation transcripts are **not** published. Transcripts may contain sensitive host data.

## Engineering assurance

AI-assisted work passes the same gates as any other contribution: `make check` before every push (all local gates, `docs/development/VALIDATION.md`), the same gates in CI, and evidence-based phase acceptance. AI assistance never justifies weakening a test, security policy, licensing requirement or acceptance criterion. Reported measurements must be backed by recorded evidence.

**Never accepted without human review:** architecture decisions, security claims and limitations, privilege and capability changes, signature-provider and licensing statements, release notes.

## Copyright and licensing

Copyright © 2026 Antonios Voulvoulis / ITCMS, to the extent permitted by applicable law.

iMVScan is distributed under the **Mozilla Public License 2.0 (MPL-2.0)**; see `LICENSE`. Third-party dependencies, signature databases, commercial feeds and other external assets remain under their own licences and ownership (`THIRD_PARTY_NOTICES.md`, `docs/feeds/FEED_REGISTER.md`). AI assistance is not a copyright assignment and grants no rights to any AI tool or provider.
