# iMVScan — Intelligent Malware & Virus Scanner

*Intelligent Detection. Minimal Footprint.*

iMVScan is an independent, daemonless, read-only Linux malware scanning engine
written in Rust. It comes with free detection rules for web shells and Linux
malware, works offline, and reports what it finds. It never changes, moves or
deletes a scanned file. Licence: MPL-2.0.

*"Intelligent" refers to iMVScan's engineering approach: adaptive incremental
scanning, content-based file classification, multi-source signature intelligence
and resource-aware execution. iMVScan does not use AI or machine learning.*

> **Status: v0.1.0 Preview, experimental.** Not for production use. No claim is made about how much
> malware it finds. Trademark clearance is pending. iMVScan is not affiliated with or endorsed by
> Cisco/ClamAV, R-fx Networks, the signature-base authors or any feed provider.

## First scan

```sh
sudo apt install ./imvscan_<version>_amd64.deb      # or: sudo dnf install ./imvscan-<version>.x86_64.rpm
sudo imvscan doctor
sudo imvscan scan --format human /var/www
```

The installation compiles the included rules; no subscription, configuration or network access is needed.
Exit codes: 0 no match and complete, 1 detection, 2 incomplete, 3 configuration or usage error, 4 internal failure.

What the rules cover, how to turn them off, how to add your own, and the known false positives:
[docs/operations/DETECTION_RULES.md](docs/operations/DETECTION_RULES.md). Limits of this version:
[docs/releases/0.1.0.md](docs/releases/0.1.0.md).

**AI-assisted development.** iMVScan is human-directed and owned by Antonios Voulvoulis / ITCMS,
who holds final architecture and release authority. Its development is assisted by ChatGPT (OpenAI)
and Claude / Claude Code (Anthropic). The iMVScan software itself does not use AI. Roles,
the commit attribution rules (`Assisted-by:`) and release acknowledgements are defined in
[AI_ASSISTED_DEVELOPMENT.md](AI_ASSISTED_DEVELOPMENT.md).

## Documents

| Document | Role |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Architecture overview |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Roadmap |
| [docs/feeds/PROVIDERS.md](docs/feeds/PROVIDERS.md) | Signature providers and their terms |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [CREDITS.md](CREDITS.md) | Projects and people we thank |
| [docs/IDS.md](docs/IDS.md) | Public index of the requirement and decision identifiers cited in source headers (generated) |
| [docs/reference/](docs/reference/) | Generated CLI, configuration, metrics and exit-code reference |
| [docs/compat/COMPATIBILITY_MATRIX.md](docs/compat/COMPATIBILITY_MATRIX.md) | Linux compatibility matrix (generated) |
| [docs/operations/DETECTION_RULES.md](docs/operations/DETECTION_RULES.md) | Included detection rules, updates, own rules, known false positives |
| [docs/operations/MONITORING.md](docs/operations/MONITORING.md) | Metrics, dashboards and alerts |
| [docs/development/HEADER_POLICY.md](docs/development/HEADER_POLICY.md) | Per-file source headers with `Assisted-by:` |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [AI_ASSISTED_DEVELOPMENT.md](AI_ASSISTED_DEVELOPMENT.md) | AI-assisted development policy and attribution |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Third-party notices (generated) |
| [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) | Third-party licence texts and copyright notices (generated) |

Design records, decision registers and engineering evidence are maintained by the project owner outside this
repository.

## Commands (portable mode)

```sh
imvscan --root ./iroot paths                       # resolved application paths
imvscan --root ./iroot feeds list                  # providers: compatibility vs authorization
imvscan --root ./iroot feeds import <id> <dir>     # only for an eligible provider
imvscan --root ./iroot signatures compile          # new immutable generation, activated
imvscan --root ./iroot signatures status|verify|activate <id>|rollback|history
imvscan --root ./iroot scan [--generation <id>] [--full|--no-cache] [--format human] <paths…>
imvscan --root ./iroot report latest|list|show <id>|detections|coverage|performance|feeds|health
imvscan --root ./iroot stats | status | doctor
imvscan --root ./iroot config validate|show|schema
imvscan --root ./iroot db info|check|migrate
imvscan --root ./iroot metrics show [--format prometheus|openmetrics|json] | publish | validate
imvscan help --all | help --json                    # every command with its implementation status
imvscan completion bash|zsh|fish|elvish|powershell
imvscan scan --rules <dir> <paths…>                # development: stateless, rules directory as provider `local`
```

Generated references: `docs/reference/` (CLI, configuration, metrics, exit codes), `docs/schemas/`,
`docs/man/`, `docs/completions/`; compatibility: `docs/compat/COMPATIBILITY_MATRIX.md`; monitoring:
`docs/operations/MONITORING.md`.

Generated reference (from the command tree and code authorities; `make docs` regenerates, `make docs-check`
fails on drift): `docs/reference/` (CLI, configuration, metrics, exit codes), `docs/man/` (man pages),
`docs/completions/` (bash, zsh, fish), `docs/schemas/` (JSON Schemas of every JSON output).

`THIRD_PARTY_NOTICES.md` is generated by
`make notices` and checked by `make notices-check`.
