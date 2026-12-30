# SYVORN PQ Readiness Check

Local, static triage for EVM/Web3 repositories: where classical cryptography
still authorizes critical actions, whether a migration path is visible, whether
a formal CBOM exists, and whether repository text contains instructions aimed
at an auditor or AI agent.

> **Not an audit. Unknown is not safe.** This tool reports evidence and limits.
> It never issues a safety verdict, score seal, or production approval.

## Why

Post-quantum migration fails late when a protocol discovers that permits,
account signatures, proxy upgrades, or verifier contracts are hard-wired to
classical cryptography. This check makes those dependencies visible early,
with `file:line` evidence and an honest denominator:
`passed / verified`, plus explicit `unknown` and `not applicable` counts.

## Quick start

Python 3.10+, no runtime dependencies, no network, no target-code execution.

```bash
PYTHONPATH=src python3 -m syvorn_pq_check examples/classic-vault
PYTHONPATH=src python3 -m syvorn_pq_check examples/migration-ready --format json
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo.zip --format sarif --output results.sarif
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo --format cbom --output cbom.json
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:135adaaf9d28c781dae381c0f4e20203339560b36adce9f4794ecc17b6b929fe -->

Exit codes: `0` for a complete scan with no failed checks and no unknown
checks when `--fail-on-unknown` is set; `1` for any failed check, even if the
scan is incomplete or has unknown checks; `2` for an input or output error,
or, when no checks failed, an incomplete scan or unknown checks with
`--fail-on-unknown` set.

<!-- /coderabbit-ai-generated:v1 -->

## Checks in v0.2.3

1. Classical signature dependency (`ecrecover`, ECDSA, secp256k1 signals)
2. Permit / EIP-712 dependency
3. Classical pairing/curve precompile signals (BN254, BLS, P-256)
4. Replaceable verifier surface (ERC-1271, ERC-4337, verifier interfaces)
5. Proxy upgrade control with a multisig signal in production code
   (documentation-only multisig/timelock/verifier mentions are `unknown`, not pass)
6. Declared upgrade timelock of at least 24 hours, only when an upgrade
   surface exists (no proxy = not applicable)
7. Formal CycloneDX/SPDX inventory presence (schema-aligned structural validation)
8. Declared post-quantum / crypto-agility plan
9. Embedded instruction risk in repository text
10. Raw-looking key material in versioned files (values redacted; `.env` not read)

## Safety model

- Reads a directory, file, or ZIP locally; never executes target code.
- No network access and no credentials.
- Never reads `.env`/credential files (including through a clean-named
  symlink or hardlink), binary files, or dependency/build directories.
  Files under `secrets/`, `credentials/` or `keystore/` directories are not
  read, whatever their filename; the skip is reported and absence verdicts
  downgrade to `unknown`.
  A file symlink is followed only when it resolves inside the scanned root
  to a non-secret file outside skipped directories, and its content is
  scanned once. Skipped/truncated content is declared in the report scope
  (`files_skipped`, `directories_skipped`, `unsupported_files`,
  `secret_files_skipped`) and downgrades absence-based passes to `unknown`.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:46f51754b664e931e4ccdb90925c1d0b07f89c164a87fac95842b80a4ecb5180 -->

- Caps scans at 20,000 files / 100 MB total / 8 MB and 100,000 lines per
  file, 30,000 ZIP entries, 64 MiB of ZIP central directory metadata, and
  200,000 directory entries. ZIP archives over either ZIP limit are marked
  incomplete before entries are loaded. ZIP traversal, duplicates and
  zip-bomb ratios are rejected.

<!-- /coderabbit-ai-generated:v1 -->
- Evidence excerpts are redacted (including full mnemonic phrases) and
  stripped of ANSI/control characters.
- Comments, strings, tests and mocks do not count as production dependencies.
- Pattern evidence is triage. Deployed configuration must be verified separately.

## Outputs

Terminal report, JSON, SARIF 2.1.0 for code-scanning tools, and a CycloneDX
1.6 CBOM containing the classical dependencies found.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 benchmarks/run_quality.py
```

The quality gate measures a labeled synthetic benchmark (public-style
repositories), fuzz invariants, unit tests and statement coverage, each
gated at 90%. Synthetic results are regression evidence, not real-world
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:99dbacbe3ba4f796e30212ca025103b75ee36657b00869af8549738f68fa0141 -->

accuracy; see `benchmarks/quality-results.json` after a run. Its
`provenance` block records the origin, dataset construction (96 systematic
synthetic cases shuffled with seed 20261226 plus hand-written adversarial
cases), verdict/fuzz/test/coverage denominators, UTC run date, tested Git
revision when the source tree is clean, and limits. For changes that are not
committed, or when Git provenance is unavailable, the revision field is null
and the numbers must not be attributed to a named revision. A benchmark
number without that provenance block has no recorded provenance.

<!-- /coderabbit-ai-generated:v1 -->

See the [technical guide](docs/technical-guide.md) for installation,
integration and operation, and [methodology](docs/methodology.md) for check
semantics and limits.

Repository: https://github.com/Syvorn-AI-Infrastructure/syvorn-pq-readiness-check

Powered by SYVORN.

## License and trademark

Apache-2.0 (see `LICENSE` and `NOTICE`). The SYVORN name and logo
are trademarks of their owner and are not licensed; a fork must not present
itself as SYVORN Security or issue SYVORN seals.
