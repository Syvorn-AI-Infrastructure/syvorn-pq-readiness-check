# SYVORN PQ Readiness Check — Technical Guide

Powered by SYVORN. Apache-2.0; the SYVORN name and logo are not licensed
(see `LICENSE` and `NOTICE`).

> **Not an audit. Unknown is not safe.** This tool is local, static triage.
> It reports evidence and limits. It never issues a safety verdict, a score
> seal, or production approval, and it does not migrate a protocol by itself.

## 1. What it does

SYVORN PQ Readiness Check reads an EVM/Web3 repository (directory, single
file, or ZIP) locally and answers ten questions with `file:line` evidence
and an honest denominator (`passed / verified`, plus explicit `unknown`
and `not applicable` counts):

1. **Classical signature dependency** — `ecrecover`, ECDSA, secp256k1
   signals in production code.
2. **Permit / EIP-712 dependency** — typed-data and permit authorization
   paths bound to classical signatures.
3. **Classical pairing/curve precompile signals** — BN254, BLS, P-256.
4. **Replaceable verifier surface** — ERC-1271, ERC-4337, or a verifier
   interface that could swap the signature scheme later.
5. **Proxy upgrade control** — upgrade surface with a multisig signal in
   production code (documentation-only mentions are `unknown`, not pass).
6. **Declared upgrade timelock** of at least 24 hours, only when an upgrade
   surface exists (no proxy = not applicable).
7. **Formal inventory** — a structurally validated CycloneDX/SPDX CBOM.
8. **Declared post-quantum / crypto-agility plan** in the repository.
9. **Embedded instruction risk** — repository text that tries to make an
   auditor or AI agent approve, hide a finding, or leak a secret.
10. **Raw-looking key material** in versioned files, values redacted.

The point is early visibility: post-quantum migration fails late when a
protocol discovers that permits, account signatures, proxy upgrades, or
verifier contracts are hard-wired to classical cryptography.

## 2. What it does not do

- It does not fix code, protect funds, or secure a website.
- It does not certify post-quantum readiness and issues no seal.
- It is not a smart-contract audit and not a secret scanner.
- It does not scan deployed bytecode, admin keys, or on-chain state.
- It does not perform a migration. Migration is guided engineering
  (section 8); this tool shows where that work is needed.

## 3. Install and run

Requirements: Python 3.10+, no runtime dependencies, no network.

```bash
git clone https://github.com/Syvorn-AI-Infrastructure/syvorn-pq-readiness-check
cd syvorn-pq-readiness-check

# Scan a directory (terminal report)
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo

# JSON, SARIF (code-scanning tools), CycloneDX CBOM outputs
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo --format json
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo.zip --format sarif --output results.sarif
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo --format cbom --output cbom.json

# Treat unverified checks as failure (strict CI)
PYTHONPATH=src python3 -m syvorn_pq_check path/to/repo --fail-on-unknown

# Bundled examples
PYTHONPATH=src python3 -m syvorn_pq_check examples/classic-vault
PYTHONPATH=src python3 -m syvorn_pq_check examples/migration-ready
```

Or install the console script from a checkout:

```bash
pip install .
syvorn-pq-check path/to/repo
```

Exit codes: `0` no failed check, `1` at least one failed check, `2` input
error, or unknown checks when `--fail-on-unknown` is set.

## 4. GitHub Action (CI integration)

Run it in your own repository's workflow:

```yaml
name: PQ readiness
on: [push, pull_request]
jobs:
  pq-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Syvorn-AI-Infrastructure/syvorn-pq-readiness-check@main
        with:
          path: .
          fail-on-unknown: "false"
```

Inputs pass through environment variables, never interpolated into the
shell script, so a crafted path cannot inject commands. Pin a commit SHA
instead of `@main` if your supply-chain policy requires it.

## 5. Embedding in your protocol or system

- **CLI in CI** (above) is the supported integration: exit code plus
  JSON/SARIF/CBOM artifacts.
- **JSON output** is stable enough to feed dashboards or review queues;
  treat `unknown` as "needs human review", never as pass.
- **SARIF 2.1.0** uploads to GitHub code scanning or compatible tools.
- **CBOM output** (CycloneDX 1.6) lists the classical dependencies found,
  as a starting inventory for migration planning.
- **Forking/embedding the code** is allowed under Apache-2.0. Keep
  `LICENSE` and `NOTICE`, and credit **Powered by SYVORN** in user-facing
  interfaces, reports, and sites. A fork must not present itself as
  SYVORN Security or issue SYVORN seals.
- **Badge**: you may display "PQ checked — Powered by SYVORN" linking to
  this repository or to https://syvorn.shardweb.app/pq-readiness-check.
  It is a usage credit, not an audit seal, and must not imply SYVORN
  audited or approved your protocol.

## 6. How it works

1. **Safe loading.** Directory, file, or ZIP is read locally. Target code
   is never executed; there is no network access and no credential use.
   `.env` and credential/secret/key files are never read, including
   through a clean-named symlink or hardlink. A file symlink is followed
   only when it resolves inside the scanned root to a non-secret file
   outside skipped directories, and its content is scanned once.
2. **Bounds.** Scans cap at 20,000 files / 100 MB total / 8 MB and
   100,000 lines per file, 30,000 ZIP entries, and 200,000 directory
   entries. ZIP traversal, duplicates, encrypted entries, and zip-bomb
   compression ratios are rejected. Report output is never written
   through a symlink or over the scanned target.
3. **Production-code view.** Dependency checks scan production code with
   comments and string literals blanked, excluding tests/mocks/examples,
   so documentation about removing `ecrecover` is not itself a dependency.
   Multisig, timelock, and verifier passes require signals in production
   code; documentation-only mentions stay `unknown`.
4. **Honest denominator.** Every check ends as `pass`, `fail`, `unknown`,
   or `not applicable`. Skipped or truncated content is declared in the
   report scope (`files_skipped`, `directories_skipped`,
   `unsupported_files`, `secret_files_skipped`) and downgrades
   absence-based passes to `unknown`. An empty repository reports every
   check as `unknown`.
5. **Redacted evidence.** Excerpts redact secret assignments, raw private
   keys, full mnemonic phrases, PEM headers, common token formats, and
   URL passwords, and strip ANSI/control characters.

See [methodology](methodology.md) for check semantics and limits.

## 7. Reading a report

- **Fail** = evidence that a critical path depends on classical
  cryptography or lacks a control. It is a review item, not proof of an
  exploitable vulnerability.
- **Unknown** = the tool could not verify. Unknown is not safe; route it
  to a human.
- **Pass** = the declared signal exists in production code. Static
  presence does not prove deployed configuration, key custody, or
  operational practice — verify those separately.
- **Not applicable** = the surface does not exist (for example, no proxy,
  so no upgrade timelock check).

## 8. From report to migration (guided, not automatic)

A typical migration path the report is designed to feed:

1. **Inventory** — generate/maintain a formal CBOM of every signature,
   permit, verifier, and upgrade authority.
2. **Replaceable verifier** — route account/contract signature checks
   through ERC-1271/ERC-4337 or an interface you can swap.
3. **Hybrid signatures** — classical + post-quantum (for example
   secp256k1 + ML-DSA-65) with both legs always required, tested
   disposable first.
4. **Upgrade safety** — multisig plus a timelock of at least 24 hours,
   announced code hash, and a veto path before any production change.
5. **Rehearse off production** — fork/testnet, external review, rollback
   plan. Never debut a post-quantum upgrade directly in production.
6. **Re-check** — rerun this tool and a full audit after changes.

SYVORN Security offers paid audits and post-quantum readiness help for
protocols that want guided migration; the open-source check itself stays
free and local. See https://syvorn.shardweb.app/security.

## 9. Quality evidence, with denominators

- Unit tests, a labeled synthetic benchmark, fuzz invariants, and
  statement coverage are gated at 90% in this repository
  (`python3 benchmarks/run_quality.py`). Synthetic results are regression
  evidence, not real-world accuracy.
- Fresh validation of the exact v0.2.2 release on 5 previously unused
  public repositories, labels recorded before scanning, one reviewer:
  50 of 50 labeled verdicts matched — 26 verified pass/fail, 18 unknown,
  6 not applicable. That is not a 100% accuracy claim.
- Pattern evidence can false-positive (quoted examples, defensive
  documentation) and false-negative (indirect calls, generated code,
  split-string secrets, variable timelock delays).

## 10. Contribute

Forks and pull requests are welcome. A new or changed check needs a test
(positive, clean, and defensive/quoted-example cases), evidence by
`file:line`, and a stated limit. Keep the honest denominator and the
safety model intact. Sign off commits (DCO). See `CONTRIBUTING.md`.

Security vulnerabilities in this tool: use GitHub private vulnerability
reporting on this repository (see `SECURITY.md`); do not open a public
issue for anything that could leak secrets from a scanned repository.
