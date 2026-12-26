# Methodology and limits

## Denominator

Every report separates `pass`, `fail`, `unknown`, and `not applicable`.
The headline is `passed / verified`, where verified means pass plus fail.
Unknown checks are never counted as passes. A repository with little evidence
therefore cannot look ready merely because few patterns matched. An empty
repository reports every check as `unknown`. If files were skipped or the
scan was truncated, absence-based passes downgrade to `unknown` and the
report scope declares the scan incomplete.

## Evidence

Each non-trivial verdict carries `path:line` evidence and a short redacted
excerpt. Absence verdicts state the scanned scope. Production-dependency
checks scan production code with comments and string literals blanked, and
exclude tests/mocks, so documentation about removing `ecrecover` is not
itself a dependency. Timelock delays are parsed only on timelock/delay
lines; a declared delay under 24 hours fails. Static presence of a
multisig, timelock, verifier, or migration plan does not prove deployed
configuration, key custody, or operational practice.

## What this is not

- Not a smart-contract audit.
- Not a post-quantum certification.
- Not an on-chain scanner; deployed bytecode and admin keys are out of scope.
- Not a secret scanner; environment files are deliberately not read.
- Not a replacement for manual review, formal verification, or incident response.

## False positives and negatives

Comments, tests, quoted attack examples, and defensive documentation can
trigger pattern checks. Conversely, indirect calls, generated code, assembly,
and dependencies outside the scanned tree can hide real dependencies. Treat
results as a prioritized review queue.
