<!--
Release notes template (ADR-052). Copy to docs/releases/<VERSION>.md, replace every <UPPER_CASE>
placeholder, delete lines that do not apply, then run `make release-check NOTES=docs/releases/<VERSION>.md`.
The Development & Acknowledgements section is mandatory and must be specific to this release.
-->
# iMVScan <VERSION>

Release date: <YYYY-MM-DD> · Licence: MPL-2.0 · Source tag: `<TAG>` · Artifact checksums: `<CHECKSUM_MANIFEST>`

## Highlights

- <CHANGE>

## Compatibility

<!-- Only BUILDABLE / COMPATIBLE / SUPPORTED levels backed by acceptance records (ADR-047). -->
- <PLATFORM_LEVEL_EVIDENCE>

## Known limitations

- <LIMITATION>

## Security notes

- <SECURITY_NOTE>

## Development & Acknowledgements

iMVScan is an independent, human-directed, AI-assisted open-source security project.

**Founder, Principal Architect and Project Owner:** Antonios Voulvoulis / ITCMS: project conception, architectural direction, requirements, engineering governance, infrastructure, licensing strategy, acceptance and release decisions. Release authority for this release: Antonios Voulvoulis / ITCMS.

**AI Engineering Assistance in this release** (actual contributions only; write "none" if no AI tool contributed):

- ChatGPT (OpenAI): <SPECIFIC_CONTRIBUTION_IN_THIS_RELEASE>
- Claude / Claude Code (Anthropic): <SPECIFIC_CONTRIBUTION_IN_THIS_RELEASE>

**Human contributors:** <NAMES_OR_NONE>

**Third-party technologies:** iMVScan builds on Rust, YARA-X (VirusTotal), Wasmtime/Pulley (Bytecode Alliance), Aho-Corasick, SQLite and the other components listed in `THIRD_PARTY_NOTICES.md`, each under its own licence. Signature databases other than the free rules listed there are not included.

AI assistance does not imply authorship, ownership, product endorsement or certification by OpenAI, Anthropic or any other provider. Final project responsibility and release authority remain with Antonios Voulvoulis / ITCMS.

License: Mozilla Public License 2.0 (MPL-2.0). See `AI_ASSISTED_DEVELOPMENT.md` and `THIRD_PARTY_NOTICES.md`.
