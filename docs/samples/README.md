<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Sample reports

Real reports of version 0.3.0, made with a pre-release build in the directory of the portable archive. This build has no commit number, so the pages say
`commit UNKNOWN`. Nothing in these files was changed.

| Result | Exit code | Page | Picture of the page | JSON |
|---|---|---|---|---|
| No rule matched | 0 | [no-match.html](no-match.html) | [no-match.png](no-match.png) | [no-match.json](no-match.json) |
| A rule matched | 1 | [detected.html](detected.html) | [detected.png](detected.png) | [detected.json](detected.json) |
| A file was not fully checked | 2 | [incomplete.html](incomplete.html) | [incomplete.png](incomplete.png) | [incomplete.json](incomplete.json) |

GitHub shows an HTML file as source text. To see the page, download the file and open it in a browser, or look at the picture.

[Reports](../operations/REPORTS.md) explains the fields. [First scan](../operations/FIRST_SCAN.md) shows how to make your own report.

![Report page with one detected file: summary, comparison with the previous scan, details of the file and the active rule sources](detected.png)

## The detected file is harmless

No malware was used. The detected file `note.txt` contains only the text `IMVSCAN-DOCUMENTATION-TEST`. We wrote this rule for it and put it into
`etc/imvscan/rules.d/example.yar`:

```yara
rule Example_Test_Text
{
    meta:
        author = "Example administrator"
        description = "Harmless test text"
    strings:
        $a = "IMVSCAN-DOCUMENTATION-TEST"
    condition:
        $a
}
```

This is why the reports count one more active rule than a new installation, 919 and not 918, and name a provider `local`. The included rules do
not match this file.

## How the reports were made

The scanned directory `/var/tmp/example` had two small files. `note.txt` was added for the second scan and removed again. For the third scan
`large.log` was added: 9 MiB, above the size limit of 8 MiB. That is why the second and third report also show a comparison.

Each report came from these two commands:

```sh
./usr/bin/imvscan --root "$PWD" scan --format json --output detected.json /var/tmp/example
./usr/bin/imvscan --root "$PWD" report html > detected.html
```

The owner of the files is `nobody`, because the test ran without a link to a real user account. The pictures were made with Chrome.

Your own reports contain real paths and digests. Keep them private.
