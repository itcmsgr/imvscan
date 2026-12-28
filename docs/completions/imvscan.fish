# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_imvscan_global_optspecs
    string join \n root= user h/help V/version
end

function __fish_imvscan_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_imvscan_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_imvscan_using_subcommand
    set -l cmd (__fish_imvscan_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c imvscan -n "__fish_imvscan_needs_command" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_needs_command" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_needs_command" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_needs_command" -s V -l version -d 'Print version'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "version" -d 'Version and build information'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "help" -d 'Help for one command, all commands (--all), or the machine-readable command tree (--json)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "completion" -d 'Print a shell completion script (generated from the command tree)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "scan" -d 'Scan files and directories (read-only, report-only: nothing is modified, moved or deleted)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "baseline" -d 'Local integrity baselines: what a directory was like at one time, to see later what changed'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "report" -d 'Persisted scan reports (all derived from the canonical scan report)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "maintenance" -d 'Work between scans: names scans that failed, were killed or did not start, and removes old records'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "stats" -d 'Statistics over recorded scans and cumulative counters'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "status" -d 'The installation at a glance: scanner, rules, health, last scan and next step'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "doctor" -d 'Check the installation and environment (exit 0: no check failed; 3: a check failed)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "selftest" -d 'Test the scanner itself with harmless test files (exit 0: passed)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "credits" -d 'The people and free projects whose work helped iMVScan'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "paths" -d 'Show resolved application paths (JSON)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "config" -d 'Configuration (layered, strict, versioned)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "db" -d 'Operational state database'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "metrics" -d 'Metrics snapshot (Single Metrics Authority)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "feeds" -d 'Feed registry (provider definitions, authorization, local import)'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "signatures" -d 'Signature generations'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "rules" -d 'Signature import diagnostics'
complete -c imvscan -n "__fish_imvscan_needs_command" -f -a "license" -d 'Licence and entitlement information'
complete -c imvscan -n "__fish_imvscan_using_subcommand version" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand version" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand version" -l verbose -d 'Also show what the program was built from; UNKNOWN: the build did not record it'
complete -c imvscan -n "__fish_imvscan_using_subcommand version" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand version" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand help" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand help" -l all -d 'Print the full help of every command'
complete -c imvscan -n "__fish_imvscan_using_subcommand help" -l json -d 'Command tree with options and implementation status (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand help" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand help" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand completion" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand completion" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand completion" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l rules -d 'Development: load signature files from this directory (provider `local`) instead of the active generation. Stateless: no record, no cache, no persisted report' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l generation -d 'Pin the scan to this generation id instead of `current`' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l workers -d 'Worker threads (config: scan.workers)' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l max-body-size -d 'Bounded body buffer in bytes (config: scan.max_body_size). Larger files: hashes only, partial coverage' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l yara-timeout -d 'Per-file YARA-X timeout in seconds (config: scan.yara_timeout_s)' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l sparse-hole-base -d 'Sparse-file hole budget base in bytes, or `unlimited` to disable the budget (config: scan.sparse_hole_base). Hole zeros hashed per file are bounded by base + factor x data bytes read; a file over it is PARTIAL hash_incomplete. Applies only where the filesystem reports holes (SEEK_DATA); elsewhere holes are read like data' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l sparse-hole-factor -d 'Sparse-file hole budget: hole bytes allowed per data byte read (config: scan.sparse_hole_factor)' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l max-duration -d 'Stop the scan this many seconds after its start; 0 = no limit (config: scan.max_duration_s)' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l wait-admission -d 'Only one scan runs at a time (config: limits.coordination, default "exclusive"). Wait up to this many seconds for the running scan to end, and with governor.preset "auto" for a server that is too loaded. Without it the scan is deferred at once: exit 2, no report; `imvscan status` names it' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l cms-reference -d 'Also compare WordPress, Joomla, Drupal and PrestaShop with this official release (repeatable; nothing is downloaded)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l cms-store -d 'Also compare WordPress plugins and themes with the references in this directory (nothing is downloaded)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l baseline -d 'Scan the directory of this local baseline and also report what is new, missing or different since it was made' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l duplicates-min-size -d 'Smallest file size to compare with --duplicates [default: 1]. Empty files are never duplicates' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l format -d 'Report format on stdout or in the --output file. Without it: human on a terminal, json in a pipe, in a file and with --output. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l output -d 'Write the report to this file (atomically) instead of stdout' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l full -d 'Read every file again and store the new results (the cache stays on). Files over the size limit are still not examined in full'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l no-cache -d 'Do not use the incremental cache at all'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l cross-mounts -d 'Descend into other mounted filesystems, never into pseudo filesystems such as proc or sysfs, nor into network filesystems such as NFS or SMB: name their directory to scan them (config: scan.cross_mounts)'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l cms-integrity -d 'Also list WordPress, Joomla, Drupal and PrestaShop with their PHP files outside the program, and WordPress plugins and themes'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l fail-on-change -d 'With --baseline: exit 5 instead of 0 if an object is new, missing or different'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l duplicates -d 'Also report exact duplicate files (report only: nothing is deleted, moved or linked)'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l observations -d 'Also report files that are unusual by their place or name, such as PHP code in an upload directory'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l no-php-analysis -d 'Do not analyse PHP code: suspicious files are then not looked for'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l php-analysis -d 'Accepted for scripts written for a preview of this version; the analysis is on by default. Hidden on purpose, so it is not in cli.md either: it is only the counterpart of --no-php-analysis and does nothing'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l all -d 'Include NO_MATCH and SKIPPED files and not-unpacked containers in the report (otherwise counted only)'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand scan" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -f -a "create" -d 'Scan a directory and record its files, directories and links as a new baseline'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -f -a "list" -d 'List the baselines. Seals are not checked here'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -f -a "show" -d 'Show one baseline and check its seal (exit 3: it does not match or there is no such baseline)'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and not __fish_seen_subcommand_from create list show delete" -f -a "delete" -d 'Delete one baseline, also a damaged one. Nothing else is deleted'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -l format -d 'Report format, as for `imvscan scan`' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -l output -d 'Write the report to this file, as for `imvscan scan`' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -l cross-mounts -d 'Descend into other mounted filesystems, except network filesystems; use the same for the comparison (config: scan.cross_mounts)'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from create" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from list" -l format -d 'Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from list" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from list" -l json -d 'The same as --format json'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from list" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from show" -l format -d 'Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from show" -l json -d 'The same as --format json'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from delete" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from delete" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand baseline; and __fish_seen_subcommand_from delete" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "latest" -d 'Most recent scan report (summary)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "list" -d 'Recorded scans, newest first'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "show" -d 'Full canonical report of one scan (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "detections" -d 'Detections of a scan (default: latest)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "compare" -d 'Changes since the previous scan of the same paths: new, still present and gone detections (default: latest)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "html" -d 'Report of a scan as one HTML page (default: latest)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "coverage" -d 'Coverage of a scan: complete / partial / not scanned, with reasons (default: latest)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "performance" -d 'Performance of a scan: time, throughput, memory, cache (default: latest)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "feeds" -d 'Signature feeds of the active generation: providers, rules, exclusions'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and not __fish_seen_subcommand_from latest list show detections compare html coverage performance feeds health" -f -a "health" -d 'Operational health: configuration, paths, database, last scans, generation, metrics freshness (exit 3 if a check fails)'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from latest" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from latest" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from latest" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from latest" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from list" -l limit -d 'Maximum number of scans to list' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from list" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from list" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from list" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from detections" -l limit -d 'Show at most N files (0: all). The number left out is stated; JSON always has all' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from detections" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from detections" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from detections" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from detections" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from compare" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from compare" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from compare" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from compare" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from html" -l output -d 'Write the page to this file (atomically, mode 0640) instead of stdout' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from html" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from html" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from html" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from coverage" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from coverage" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from coverage" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from coverage" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from performance" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from performance" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from performance" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from performance" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from feeds" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from feeds" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from feeds" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from feeds" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -l full-verify -d 'Also re-hash every source of the active generation against its manifest (as `signatures verify`) and run the database quick_check. Cost grows with the size of the rule set and the database'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -l record -d 'Record the result, so that `status` and `report health` show when the last full check was and what it found'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand report; and __fish_seen_subcommand_from health" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and not __fish_seen_subcommand_from run" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and not __fish_seen_subcommand_from run" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and not __fish_seen_subcommand_from run" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and not __fish_seen_subcommand_from run" -f -a "run" -d 'One run, for a timer or cron. It starts no scan and reads none of your files'
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and __fish_seen_subcommand_from run" -l expect-scan-within -d 'Also name it when no scan has completed for so many hours. iMVScan does not know when your scans start' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and __fish_seen_subcommand_from run" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and __fish_seen_subcommand_from run" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand maintenance; and __fish_seen_subcommand_from run" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand stats" -l days -d 'Only scans started in the last N days' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand stats" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand stats" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand stats" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand stats" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand status" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand status" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand status" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand status" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand doctor" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand doctor" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand doctor" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand doctor" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand selftest" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand selftest" -l json -d 'Output JSON instead of human-readable text'
complete -c imvscan -n "__fish_imvscan_using_subcommand selftest" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand selftest" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand credits" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand credits" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand credits" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand paths" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand paths" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand paths" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -f -a "validate" -d 'Validate the configuration layers (JSON; exit 0: valid; 3: invalid)'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -f -a "show" -d 'Effective configuration with the origin of every key (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and not __fish_seen_subcommand_from validate show schema" -f -a "schema" -d 'Configuration schema reference (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from validate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from validate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from validate" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from schema" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from schema" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand config; and __fish_seen_subcommand_from schema" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -f -a "info" -d 'Schema version, size and record counts (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -f -a "check" -d 'Integrity check of the state database (JSON; exit 0: ok; 2: not finished, for example because a scan was running; 3: problems found)'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and not __fish_seen_subcommand_from info check migrate" -f -a "migrate" -d 'Migrate an older database schema to the current version (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from info" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from info" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from info" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from check" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from check" -l record -d 'Also record the result in the state database (audit) and publish the metrics snapshot (`imvscan_database_integrity_ok`). Writes; never done for a damaged file'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from check" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from check" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -l lock-timeout -d 'Seconds to wait for running scan jobs before refusing (exit 3)' -r
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -l if-needed -d 'Non-interactive and idempotent (package scripts): exit 0 without any change when no state database exists or it is already current'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -l plan -d 'Only show what a migration would do now and what stands in its way: steps, rows, running scans, free space, name of the backup. Nothing is written or locked. Exit 0: ready, or nothing to do; 3: blocked'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand db; and __fish_seen_subcommand_from migrate" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -f -a "show" -d 'Render the snapshot from the authoritative records'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -f -a "publish" -d 'Rebuild and publish the snapshot files atomically (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and not __fish_seen_subcommand_from show publish validate" -f -a "validate" -d 'Validate the metric registry and the published Prometheus file (JSON; exit 3 on errors)'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from show" -l format -d 'Output format' -r -f -a "prometheus\t''
openmetrics\t''
json\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from publish" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from publish" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from publish" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from validate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from validate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand metrics; and __fish_seen_subcommand_from validate" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -f -a "status" -d 'Show what arrived from each provider and what is in use'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -f -a "list" -d 'List the signature providers: those in use first, then the others'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and not __fish_seen_subcommand_from status list import" -f -a "import" -d 'Import signature files placed by the administrator as an immutable snapshot (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from status" -l format -d 'Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from status" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from status" -l json -d 'The same as --format json'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from status" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from status" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from list" -l format -d 'Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from list" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from list" -l json -d 'The same as --format json'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from list" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from import" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from import" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand feeds; and __fish_seen_subcommand_from import" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "compile" -d 'Compile a new generation from eligible providers and local rules (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "activate" -d 'Activate (pin) an existing generation after verification and the memory-budget check (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "rollback" -d 'Roll back to the newest earlier generation that verifies (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "verify" -d 'Verify a generation\'s digests (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "status" -d 'The active rules: number, age and providers, and the generations that are kept'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and not __fish_seen_subcommand_from compile activate rollback verify status history" -f -a "history" -d 'Generation history with coverage summary (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from compile" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from compile" -l no-activate -d 'Publish the generation without activating it'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from compile" -l if-needed -d 'Do nothing (exit 0) when the active generation already has the current provider snapshots (package scripts)'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from compile" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from compile" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from activate" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from activate" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from activate" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from rollback" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from rollback" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from rollback" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from verify" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from verify" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from verify" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from status" -l format -d 'Output format. Without it: human on a terminal, json in a pipe or a file. Scripts should name the format' -r -f -a "json\t''
human\t''"
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from status" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from status" -l json -d 'The same as --format json'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from status" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from status" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from history" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from history" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand signatures; and __fish_seen_subcommand_from history" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and not __fish_seen_subcommand_from coverage" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and not __fish_seen_subcommand_from coverage" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and not __fish_seen_subcommand_from coverage" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and not __fish_seen_subcommand_from coverage" -f -a "coverage" -d 'Parse and compile a rules directory and print the coverage report (JSON; exit 2 if not reconciled)'
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and __fish_seen_subcommand_from coverage" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and __fish_seen_subcommand_from coverage" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand rules; and __fish_seen_subcommand_from coverage" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and not __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and not __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and not __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and not __fish_seen_subcommand_from show" -f -a "show" -d 'Product licence, signature-provider licence status and entitlements (JSON)'
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and __fish_seen_subcommand_from show" -l root -d 'Portable mode: resolve every application path below this directory (also IMVSCAN_ROOT)' -r -F
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and __fish_seen_subcommand_from show" -l user -d 'User mode: XDG directories'
complete -c imvscan -n "__fish_imvscan_using_subcommand license; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
