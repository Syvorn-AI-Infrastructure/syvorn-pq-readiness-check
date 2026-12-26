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
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:87afc7e089499cc43c01eadfa85fe19375c1c557ba8d7df3331bd7b894c72a72 -->

itself a dependency. Timelock checks use declared delays associated
with a timelock by code and naming conventions. A relevant delay under
24 hours fails when it is the only verified outcome; unresolved or
conflicting values produce `unknown`. Units are read from the value,
never inferred from the name of a constant. A migration plan requires
an affirmative plan or an upcoming action, not a mention of an algorithm.

The inventory check looks for basic CycloneDX/SPDX structure and
evidence of a cryptographic asset. The scanner has no runtime dependency
on a JSON Schema validator and does not certify schema conformance.
Use the official schema for the document version when full validation
is required. Static presence of a multisig, timelock, verifier, or
migration plan does not prove deployment, key custody, or operation.

<!-- /coderabbit-ai-generated:v1 -->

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
