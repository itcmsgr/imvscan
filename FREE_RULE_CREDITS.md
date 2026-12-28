<!-- SPDX-License-Identifier: MPL-2.0 -->
# The people behind iMVScan's free detection rules

iMVScan finds malware with rules that other people wrote and shared for free. Each rule is the result of
research. Thank you to everyone named on this page.

This page names the authors of the rules that are part of iMVScan. The lists are in alphabetical order, not by size or
importance. A name here does not mean that the person or project endorses iMVScan, is a partner of iMVScan or has
certified it.

## The five collections

iMVScan includes a selection of each collection, not all of it. The rule files are not modified.

| Collection | Published by | What the included rules look for | Licence |
|---|---|---|---|
| [bartblaze Yara-rules](https://github.com/bartblaze/Yara-rules) | @bartblaze | Web shells hidden in image files, and changed Monero programs that contain malware | MIT |
| [ESET malware-ioc](https://github.com/eset/malware-ioc) | ESET Research | Three malware families for Linux servers: Mumblehard, Rakos and Onimiki | BSD-2-Clause |
| [ReversingLabs YARA rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | ReversingLabs | Backdoors, ransomware, a rootkit and programs that destroy data, all for Linux | MIT |
| [signature-base](https://github.com/Neo23x0/signature-base) | Florian Roth and contributors | Web shells in PHP, ASP, JSP and other languages; backdoors, miners and other malware for Linux; exploits for Linux; traces of attacks on hosting servers; npm and PyPI packages that attackers changed | Detection Rule License 1.1. Two files are BSD-2-Clause: `apt_lnx_kobalos.yar` and `apt_triton_mal_sshdoor.yar` |
| [Stratosphere yara-rules](https://github.com/stratosphereips/yara-rules) | Stratosphere | Backdoors, bots and a miner for Linux | CC BY-SA 4.0 |

The number of rules and the exact version of each collection are in
[Detection rules](docs/operations/DETECTION_RULES.md) and [Third-party notices](THIRD_PARTY_NOTICES.md).

## The authors

These names come from the `author` field of the included rules. Some authors write a company or a pseudonym. We keep
their choice.

| Author | Collection |
|---|---|
| Arnim Rupp (<https://github.com/ruppde>) | signature-base |
| @bartblaze | bartblaze Yara-rules |
| Florian Roth, Nextron Systems | signature-base |
| Frank Boldewin (@r3c0nst) | signature-base |
| Jeff Beley | signature-base |
| John Lambert (@JohnLaTwC) | signature-base |
| Jonathan Peters (cod3nym) | signature-base |
| Lisandro Ubiedo (@_lubiedo) | Stratosphere yara-rules |
| MalGamy, Nextron Systems | signature-base |
| Mandiant | signature-base |
| Marc-Etienne M.Léveillé | ESET malware-ioc, signature-base |
| Marius Benthin | signature-base |
| Max Altgelt | signature-base |
| Mehmet Ali Kerimoglu (CYB3RMX) | signature-base |
| Nils Kuhnert | signature-base |
| Olivier Bilodeau | ESET malware-ioc |
| Peter Kálnai | ESET malware-ioc |
| Pezier Pierre-Henri, Nextron Systems | signature-base |
| ReversingLabs | ReversingLabs YARA rules |
| RussianPanda | signature-base |
| Silas Cutler, Chronicle Security | signature-base |
| Stefan -dfate- Molls | signature-base |
| Tony Lambert, Red Canary | signature-base |

Florian Roth also modified some of the rules by other authors in signature-base. One of his rules for the XZ backdoor uses a
pattern by Vegard Nossum, as a comment in the rule file says.

## Licences

Each collection keeps its own licence. The licence of iMVScan does not replace it. The full licence text is in the file
`LICENSE` in the directory of the collection:

- after installation: `/usr/share/imvscan/signatures/`
- in the portable archive: `usr/share/imvscan/signatures/`
- in this repository: [`data/signatures/`](data/signatures/)

If a rule file has its own licence text, that text is at the top of the file.

## Find the author of a detection

- **Text report:** the line `Rule` shows the rule, the collection and `rule author`. The text report lists up to 10 rules for
  each file and says how many it left out.
- **JSON report:** every matched rule is listed. The fields are `author` and `provider` (the collection).
- **HTML report:** the author is next to the rule. The page lists up to 100 rules for each file and up to 1,000 files.

To see every matched rule of the latest scan with its author:

```sh
sudo imvscan report detections --json
```

Your own rules, and files that you import, can have no author. The report then shows none.

## Correct your entry

Did you write one of these rules? If your name is missing or wrong, or if you want another name or link, please write in
[Discussions](https://github.com/itcmsgr/imvscan/discussions). Give the name of the rule and the text that you want. Discussions are
public.

We do not change the rule files. If the name inside a rule is wrong, please also tell the project that publishes the rule.

## Other projects

[Credits](CREDITS.md) names all other projects that helped iMVScan.
