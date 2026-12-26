# Contributing to SYVORN PQ Readiness Check

Forks and pull requests are welcome. The code is Apache-2.0; keep the
`LICENSE` and `NOTICE` files (including the "Powered by SYVORN" credit)
in forks and redistributions. The SYVORN name and logo are not licensed:
a fork must not present itself as SYVORN Security or issue SYVORN seals.

## Rules for a change to merge

1. **A new or changed check needs a test** with a positive case, a clean
   case, and a defensive/quoted-example case. Pattern evidence must carry
   `file:line` and a stated limit.
2. **Honest denominator**: absence is never proof. Incomplete scans
   downgrade absence-based passes to `unknown`; `unknown` is not safe.
   Do not add a verdict that can pass on an empty or unverified signal.
3. **Safety model stays**: no network, no target-code execution, `.env`
   and credential files are never read (including via symlink/hardlink),
   evidence excerpts stay redacted, resource caps stay bounded.
4. **No inflated claims**: synthetic benchmark numbers are regression
   evidence, not real-world accuracy. Cite the denominator and limits.
5. Run the gates before opening a PR:

   ```bash
   python3 -m unittest discover -s tests -v
   python3 benchmarks/run_quality.py
   ```

6. Sign off your commits (Developer Certificate of Origin):
   `git commit -s`. By contributing you agree your contribution is
   licensed under Apache-2.0.

Security vulnerabilities: do not open a public issue for anything that
could leak secrets from a scanned repository; see SECURITY.md.
