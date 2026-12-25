# Architecture and remediation record

## Boundaries

| Boundary | Risk | Demonstrated control |
|---|---|---|
| Developer to source control | Accidental credential commit | Optional pre-commit detector hooks |
| Git checkout to CI | Exposed historical credential | Gitleaks history and snapshot scans; narrowly scoped historical fixture exceptions |
| Committed snapshot to TruffleHog | Exposure to external verification or raw logs | Verification disabled; ephemeral raw outputs; publish only metadata counts |
| Scanner to gate | Scanner outage mistaken for success | Explicit failure exit handling, output checks and synthetic Gitleaks negative control |
| Mock identity provider to consumer | Compromised credential still accepted | Revoke-first; stateful authentication checks; distinct replacement |
| Simulation to evidence | Token leakage in reports | Non-secret IDs and strict audit schema; no raw credential fields |

## Original gaps and remediation

| Original issue | Remediation |
|---|---|
| Rotation printed success without verifying state | In-memory credential state and actual authentication assertions |
| Verifier skipped files and only looked for static patterns | Validate audit sequence plus tests proving old denied and new accepted |
| README described overlapping rotation but script revoked first | Document incident response (revoke-first) vs planned rotation |
| Broad fixture-path allowlist | Allow only three reviewed historical commits plus exact fixture path; current scan has no path-only exception |
| Fake provider-shaped examples committed in current file | Generate explicitly synthetic test fixture outside the repository |
| Floating scanner action and unused Python dependencies | Checksum-pinned releases; standard-library simulation |
| No explicit negative control or tests | Live Gitleaks fixture detection and deterministic unit tests |

## Verification notes

Historical fake examples were identified in commits `ec90f39a562d9641a5cc9aa229e53e369e343101`, `73eff7235fd6ad2d805e2eb411520453b15b120a` and `b1fff9db1bbad2738cf99ded3364727e6e8fac28` affecting only `scripts/simulate_leak.py`. The current file generates a new lab-shaped token on demand, outside the repo. No original history is deleted or rewritten.

For the commit being reviewed, inspect Actions job results, the redacted scanner reports, negative-control summary and rotation audit. Do not equate no findings with absolute absence of secrets. TruffleHog only checks committed snapshot content in this lab; credential verification is disabled. The audit verifier is not signed or tamper-proof; authentication is performed during the simulation and verified by unit tests. No live cloud rotation is claimed.
