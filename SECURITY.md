# Security policy

This is a non-production secret-detection and credential-rotation demonstration.

- Scanner findings, execution errors or malformed TruffleHog results must not pass CI.
- External verification is disabled. Never test suspected credentials against third-party APIs without authorisation.
- Raw TruffleHog outputs are temporary; only non-secret detector counts are uploaded. Gitleaks runs with redaction, but reports should still be inspected before sharing.
- The synthetic detection fixture is generated in a temporary directory, never committed. The historical fake examples are excepted only in the three reviewed commits and fixture path, with no path-only exception.
- Simulated credentials are held only in memory. The audit contains non-secret identifiers and event timestamps.

If a real secret is discovered, do not reveal it in public issues, screenshots or logs. Report it privately to the repository owner, revoke the real credential promptly through its provider, investigate exposure and coordinate any history cleanup separately. Deleting a file or rewriting Git history alone does not revoke a credential.

This workflow does not configure branch protection or prove production security.
