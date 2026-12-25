# Secret Scanning & Rotation Pipeline

A DevSecOps portfolio lab demonstrating two-layer secret detection, an optional pre-commit gate and a credential compromise response. It uses Gitleaks, TruffleHog, GitHub Actions and a Python in-memory credential store. No AWS credentials, real customer systems or paid infrastructure are involved.

[GitHub Actions evidence](https://github.com/ApacheSBC/secret-scanning-rotation/actions) · [Security policy](SECURITY.md) · [Architecture and remediation record](docs/architecture.md)

## Scenario and objective

A fictional engineering team must prevent credentials from entering source control and demonstrate that a compromised credential is unusable after incident-driven rotation. Detection and rotation are separate controls: scanning identifies possible exposure; revocation and replacement address credential validity.

```mermaid
flowchart LR
    A["Developer / Git history"] --> B["Gitleaks pre-commit + CI"]
    A --> C["TruffleHog committed snapshot"]
    B --> D{"Finding or scanner error?"}
    C --> D
    D -->|Yes| E["Block / investigate"]
    D -->|No| F["Review change"]
    E -. "Training simulation" .-> G["Revoke old credential"]
    G --> H["Verify old denied"]
    H --> I["Issue and publish replacement"]
    I --> J["Verify new accepted; old still denied"]
    J --> K["Redacted audit JSON"]
```

## Implemented controls

| Control | Implementation |
|---|---|
| Local prevention | Optional Gitleaks and private-key pre-commit hooks |
| Git history detection | Gitleaks on checked-out history; tightly scoped historical demo exception |
| Committed source detection | Gitleaks and TruffleHog on a Git archive of HEAD |
| Negative control | Generate a temporary synthetic credential; Gitleaks must reject it with the expected rule ID |
| Fail closed | Scan results and execution errors fail CI; TruffleHog uses both failure flags and parses output |
| Incident response | Simulated revoke-first workflow verifies old token denial and replacement authentication |
| Evidence | Redacted Gitleaks SARIF, TruffleHog detector counts, negative-control summary, rotation audit JSON |
| Supply chain | Checksum-pinned scanner archives, commit-pinned CI actions |

## Run locally

Requires Python 3.10+ and Git. The rotation and unit tests need no third-party packages.

```bash
git clone https://github.com/ApacheSBC/secret-scanning-rotation.git
cd secret-scanning-rotation

python -m unittest discover -s tests -v
python -m scripts.rotate_secret
python -m scripts.verify_rotation
```

For Linux x86_64, install the pinned scanners (other platforms: use the official [Gitleaks](https://github.com/gitleaks/gitleaks/releases) and [TruffleHog](https://github.com/trufflesecurity/trufflehog/releases) distributions):

```bash
bash scripts/install-scanners.sh
export PATH="$HOME/.local/bin:$PATH"

gitleaks git --log-opts=HEAD --redact=100 .
bash scripts/scan-trufflehog.sh
bash scripts/test-detection.sh
```

Optional local pre-commit checks:

```bash
python -m pip install pre-commit
pre-commit install
pre-commit run --all-files
```

The CI workflow runs the repository scans and the detector negative control separately. A deliberately synthetic token is generated outside the repo and removed afterwards. The token format does not resemble a real service credential.

## Incident-driven rotation

1. Detect a simulated compromise.
2. Revoke the old credential immediately and confirm it fails authentication.
3. Issue a replacement and update the in-memory consumer secret store.
4. Verify the consumer authenticates with the replacement, and confirm the old credential remains denied.
5. Produce timestamped audit events with non-secret identifiers only.

Revoke-first is appropriate for this **compromise simulation**, where service interruption is accepted. Planned rotation may instead use an overlapping, verified transition before revocation. No actual IAM, Secrets Manager or STS calls occur; their equivalents are represented by local state and genuine test assertions.

## Evidence and scope

Review the [Actions page](https://github.com/ApacheSBC/secret-scanning-rotation/actions) for the exact commit and its downloadable artifacts (30 days). A successful workflow means the source scans and intentional detector test behaved as expected and the mock credential lifecycle passed. The audit verifier checks structure and sequence, not cryptographic integrity or external service state.

TruffleHog credential verification is disabled: no suspected secret is tested against an external provider. Its raw output and logs remain temporary and are not uploaded. The report contains only detector names and counts. Gitleaks history scanning has a narrowly scoped exception for three reviewed historical commits containing deliberately fake examples; the current snapshot has no path-only exemption. History is preserved, not rewritten.

Historical [successful workflow](https://github.com/ApacheSBC/secret-scanning-rotation/actions/runs/25500973081) is retained for context. No real credential rotation, cloud deployment, production assurance, customer engagement or merge-enforcement setting is claimed.
