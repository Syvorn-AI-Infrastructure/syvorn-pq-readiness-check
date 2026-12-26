# Fresh validation — 2026-12-26 (v0.2.3, scanner rules unchanged from v0.2.2)

Three previously unused public repositories, expectations pre-registered
before scanning (one reviewer; not a measured accuracy claim):

- Uniswap/v2-core: 3/7 verified passed, 4 failed, 1 unknown, 2 N/A
- Uniswap/v3-core: 5/6 verified passed, 1 failed, 2 unknown, 2 N/A
- compound-finance/compound-protocol: 4/9 verified passed, 5 failed, 1 unknown

Pre-registered expectations matched 20/22. The 2 mismatches were reviewer
labels (Compound classic-signature/permit expected pass/unknown); evidence
Comp.sol:165 ecrecover in delegateBySig shows the scanner fail verdicts
were correct. Unknown is not safe; this is triage, not an audit.
