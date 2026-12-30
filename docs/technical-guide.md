# SYVORN PQ Readiness Check — Technical Guide

Powered by SYVORN. Apache-2.0; the SYVORN name and logo are not licensed
(see `LICENSE` and `NOTICE`).

## What it is

A local, static triage CLI for EVM/Web3 repositories. It answers, with
`file:line` evidence and an honest denominator (`passed / verified`, plus
explicit `unknown` and `not applicable` counts):

- where classical cryptography still authorizes critical actions
  (secp256k1/ECDSA/`ecrecover`, permit/EIP-712, BN254/BLS/P-256 signals);
- whether a migration path is visible (replaceable verifier surface such as
  ERC-1271/ERC-4337, proxy upgrade control with a multisig signal in
  production code, declared upgrade timelock of at least 24 hours);
- whether a formal, structurally valid CycloneDX/SPDX inventory (CBOM)
  exists, and whether a post-quantum / crypto-agility plan is declared;
- whether repository text contains embedded instructions aimed at an
  auditor or AI agent, and whether raw-looking key material is versioned
  (values are redacted; `.env` is never read).

## What it is not

Not an audit. Not a safety verdict, score seal, certification, or production
approval. It does not fix code, protect funds, secure a website, or migrate
a protocol by itself. `unknown` is not safe. Pattern evidence is triage:
deployed configuration must be verified separately. Migration itself is a
guided engineering process (inventory, replaceable verifier, hybrid
classical + post-quantum signatures, timelock/multisig, disposable testing,
re-check) — this tool shows where that work is needed.

## Requirements

Python 3.10+. No runtime dependencies. No network. No credentials. Target
code is never executed.

## Install and run

From a clone:

```bash
git clone https://github.com/Syvorn-AI-Infrastructure/syvorn-pq-readiness-check
cd syvorn-pq-readiness-check
PYTHONPATH=src python3 -m syvorn_pq_check examples/classic-vault
PYTHONPATH=src python3 -m syvorn_pq_check examples/migration-ready --format json
```

Or install the package from the clone:

```bash
python3 -m pip install .
syvorn-pq-check path/to/repo
```

Inputs: a directory, a single file, or a ZIP archive, always local:

```bash
syvorn-pq-check path/to/repo.zip --format sarif --output results.sarif
syvorn-pq-check path/to/repo --format cbom --output cbom.json
syvorn-pq-check path/to/repo --fail-on-unknown
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:613dbd956aac3717cfa1237c556851b1e528b23801a4a94e3040b38cc58b5d02 -->

Exit codes: `0` for a complete scan with no failed checks and no unknown
checks when `--fail-on-unknown` is set; `1` for any failed check, even if the
scan is incomplete or has unknown checks; `2` for an input or output error,
or, when no checks failed, an incomplete scan or unknown checks with
`--fail-on-unknown` set.

<!-- /coderabbit-ai-generated:v1 -->

## Outputs

- Terminal report with evidence and denominator.
- JSON for tooling.
- SARIF 2.1.0 for code-scanning tools.
- CycloneDX 1.6 CBOM listing the classical dependencies found.

## GitHub Action / CI integration

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a31c9410f627e0388dfb0694ee34b6c973e30935c7550c575d4951cc897ce579 -->

This repository is a composite action. Check out the repository before
running the scan. For example, in a job on `ubuntu-latest`:

```yaml
steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
    with:
      persist-credentials: false
  - uses: Syvorn-AI-Infrastructure/syvorn-pq-readiness-check@v0.2.3
    with:
      path: .
      fail-on-unknown: "false"
```

Inputs pass through environment variables, and the scanned path is passed
after `--`, so a crafted path cannot inject commands or options.
Pin a tag or commit SHA in production workflows.

The CLI requires descriptor-relative file access and support for
`O_DIRECTORY`, `O_NOFOLLOW`, and `O_NONBLOCK`. On platforms without them,
it reports an error and exits with status 2, even for an empty target.
Use a runner with these features, such as Ubuntu.

<!-- /coderabbit-ai-generated:v1 -->

## Embedding in your protocol or system

Run the CLI or the Action in your CI, or vendor the Apache-2.0 code. Keep
the `LICENSE` and `NOTICE` files and retain the "Powered by SYVORN" credit
in user interfaces, reports and websites that surface its output. A fork
must not present itself as SYVORN Security or issue SYVORN seals. A badge
such as "PQ checked — Powered by SYVORN" may link to this repository; it
is not an audit seal.

## Safety model

- Reads a directory, file, or ZIP locally; never executes target code.
- No network access and no credentials.
- Never reads `.env`/credential files (including through a clean-named
  symlink or hardlink), binary files, or dependency/build directories.
  A file symlink is followed only when it resolves inside the scanned root
  to a non-secret file outside skipped directories, and its content is
  scanned once. Skipped/truncated content is declared in the report scope
  and downgrades absence-based passes to `unknown`.
- Caps: 20,000 files / 100 MB total / 8 MB and 100,000 lines per file,
  30,000 ZIP entries, 200,000 directory entries; ZIP traversal, duplicates
  and zip-bomb ratios are rejected. Report output is never written through
  a symlink or over the scanned target.
- Evidence excerpts are redacted (secret assignments, raw private keys,
  full mnemonic phrases, PEM headers, common token formats, URL passwords)
  and stripped of ANSI/control characters.
- Comments, strings, tests and mocks do not count as production
  dependencies; documentation-only multisig/timelock/verifier mentions are
  `unknown`, not pass.

## The 10 checks

1. Classical signature dependency (`ecrecover`, ECDSA, secp256k1 signals)
2. Permit / EIP-712 dependency
3. Classical pairing/curve precompile signals (BN254, BLS, P-256)
4. Replaceable verifier surface (ERC-1271, ERC-4337, verifier interfaces)
5. Proxy upgrade control with a multisig signal in production code
6. Declared upgrade timelock of at least 24 hours, only when an upgrade
   surface exists (no proxy = not applicable)
7. Formal CycloneDX/SPDX inventory presence (schema-aligned structural validation)
8. Declared post-quantum / crypto-agility plan
9. Embedded instruction risk in repository text
10. Raw-looking key material in versioned files (redacted; `.env` not read)

See `docs/methodology.md` for semantics and limits of each check.

## Quality evidence (honest denominators)

- Labeled synthetic benchmark, fuzz invariants, unit tests and statement
  coverage are gated at 90% in `benchmarks/run_quality.py`. Each run writes
  a `provenance` block to `benchmarks/quality-results.json`: origin, dataset
  construction (96 systematic synthetic cases shuffled with seed 20261226
  plus hand-written adversarial cases), verdict/fuzz/test/coverage
  denominators, UTC run date, source revision (null when the tree is dirty
  or Git provenance is unavailable) and limits. Synthetic results are
  regression evidence, not real-world accuracy; a number without that block
  has no recorded provenance and must not be quoted.
- Fresh validation of the exact v0.2.2 scanner on 5 previously unused
  public repositories, labels recorded before scanning, one reviewer:
  50/50 labeled verdicts matched, of which 26 were verified pass/fail,
  18 `unknown` and 6 `not applicable`. That is not a "100% accuracy"
  claim; a second blind labeler has not yet reviewed it. Origin: internal
  validation recorded 2026-12-26; per-repository denominators for the later
  3-repository batch are in `docs/fresh-validation-2026-12-26.md`
  (20/22 pre-registered expectations, one reviewer).

## Contributing

Forks and pull requests are welcome. A new or changed check needs a test.
See `CONTRIBUTING.md`. Security reports: see `SECURITY.md` (private
vulnerability reporting, never a public issue for secret-leak risks).
