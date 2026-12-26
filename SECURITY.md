# Security policy

SYVORN PQ Readiness Check is a local, static triage tool. It never executes
target code, never uses the network, and never reads environment files.

## Reporting a vulnerability

Please use GitHub private vulnerability reporting on this repository
(Security tab -> Report a vulnerability). Do not open a public issue for
a vulnerability that could leak secrets from a scanned repository.

## Safety model

- Reads a directory, single file, or ZIP locally; target code is never run.
- `.env` files and credential/secret/key files are never read, including
  through a clean-named symlink or hardlink. A file symlink is followed
  only inside the scanned root, to a non-secret file outside skipped
  directories. Binary files and dependency/build directories are skipped
  and declared in the scan scope.
- Caps: 20,000 files, 8 MB per file, 100 MB total, 100,000 lines per file,
  30,000 ZIP entries, 200,000 directory entries; zip-bomb compression
  ratios are rejected. Report output is never written through a symlink
  or over the scanned target.
- Evidence excerpts are redacted (secret assignments, raw private keys,
  mnemonics, PEM headers, common token formats, URL passwords) and stripped
  of ANSI/control characters.
- An incomplete scan downgrades absence-based passes to `unknown`.

## Limits

This tool is not an audit, not a secret scanner, and not a post-quantum
certification. Pattern evidence can false-positive (quoted examples,
defensive documentation) and false-negative (indirect calls, generated code,
split-string secrets, variable timelock delays). `unknown` is not safe.
