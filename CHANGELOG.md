# Changelog

## 0.2.3

- Marketplace branding (shield icon) for the GitHub Action listing.
- No scanner rule changes; validation denominators unchanged.

## 0.2.2

Pre-publication self-audit blockers fixed (the cited
benchmarks/reaudit-v0.2.2.md is not in this repository; that report has no
recorded provenance here): empty CycloneDX/SPDX inventories no longer
pass; incomplete scans report proxy/timelock `unknown`, not
`not_applicable`; oversize non-code files downgrade absence verdicts
(lockfiles and generated analysis DBs excepted); symlink/hardlink routes
into secret files or skipped directories are refused and declared;
embedded instructions in markdown tables, with Cyrillic/Greek homoglyphs
or zero-width separators, are detected; a crafted huge timelock delay no
longer crashes the scan; bare mnemonic phrases and bare 32-byte hex are
redacted in excerpts; report output is never written through a symlink or
over the scanned target; the GitHub Action passes the path after `--` so
it cannot be parsed as an option; version/license/caps documentation
aligned across README, SECURITY.md and pyproject.toml. Contributions:
see CONTRIBUTING.md.

## 0.2.1

- Real-repo miss fixes: Safe/Unitroller/beacon proxy patterns, multisig
  outside comments with tight threshold, timelock-context delays,
  internal symlinks, lockfile/generated oversize handling, load priority
  (code before deployment artifacts), permit/EIP-712 as classical
  signature, known dev mnemonics, split-string keys, single-line ABI
  evidence, defensive-text injection false positives.
- Revalidated on new public repos: 74/80 and a fresh final batch 37/40
  (92.5% each, hand-labeled, single reviewer; recorded 2026-12-26). The
  cited benchmarks/real-repos-validation-2026-12-26-v2.md is not in this
  repository, so per-repository denominators have no recorded provenance
  here; do not quote these rates without that limit.

## 0.2.0 — hardening release candidate (not yet published)

- Fixed mnemonic/seed leakage in evidence excerpts; broader secret redaction
  (PEM, JWT, GitHub/AWS/Slack tokens, bearer tokens, URL passwords) and
  ANSI/control-character stripping.
- Empty repositories now report all checks `unknown` instead of a misleading
  pass denominator.
- Symlinks are never followed; ZIP traversal, duplicate, encrypted,
  zip-bomb-ratio and corrupt entries are skipped and reported; total size,
  file count, per-file size and line caps bound resource use.
- Incomplete scans (skipped/truncated files) downgrade absence-based passes
  to `unknown` and are declared in the report scope.
- Comments, string literals, tests and mocks no longer count as production
  classical-crypto dependencies; documentation mentioning BN254/BLS is not a
  dependency.
- CBOM presence now requires structurally valid CycloneDX 1.5+ or SPDX JSON,
  not a text mention. Negated PQ plans no longer pass.
- Timelock delays are parsed (seconds/minutes/hours/days/weeks, `24 * 60 * 60`,
  `7d`/`24h` shorthand) on timelock lines only; declared delays under 24h fail,
  unrelated delays elsewhere are ignored.
- Expanded detection: ECDSA library calls, assembly `ecrecover` precompile,
  ERC-2612, EIP-1967 implementation slot, 2-of-3 multisig wording,
  quantum-safe plans, Portuguese and zero-width embedded instructions.
- Placeholders, environment-variable references and public Hardhat/Anvil test
  keys no longer false-positive as raw key material.
- CLI returns exit code 2 with a clean error (no traceback) for corrupt ZIPs
  and unwritable output paths.
- GitHub Action inputs pass through environment variables, closing shell
  command injection through a crafted path input.
- Measured quality gate: labeled synthetic benchmark, fuzz invariants, unit
  tests and statement coverage, each gated at 90% (`benchmarks/run_quality.py`;
  provenance and denominators are recorded per run in
  `benchmarks/quality-results.json`).

## 0.1.0 — private prototype

Initial 10-check local scanner with text/JSON/SARIF/CBOM outputs.
