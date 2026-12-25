"""Incident-driven credential rotation in an isolated, in-memory simulation."""
import argparse
import hmac
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from scripts.simulate_leak import generate_demo_token


class CredentialStore:
    """Mock identity provider and consumer secret store. No cloud API calls."""

    def __init__(self):
        self._active = {}
        self._consumer = None

    def issue(self):
        credential_id = "demo-" + secrets.token_hex(8)
        token = generate_demo_token()
        self._active[credential_id] = token
        return credential_id, token

    def revoke(self, credential_id):
        if credential_id not in self._active:
            raise ValueError("credential is not active")
        del self._active[credential_id]

    def authenticate(self, credential_id, token):
        active = self._active.get(credential_id)
        return active is not None and hmac.compare_digest(active, token)

    def publish(self, credential_id, token):
        if not self.authenticate(credential_id, token):
            raise ValueError("cannot publish an inactive or incorrect credential")
        self._consumer = (credential_id, token)

    def consumer_authenticates(self):
        return self._consumer is not None and self.authenticate(*self._consumer)


def rotate_compromised(store, old_id, old_token):
    """Revoke-first incident response; interruption is accepted for compromised credentials."""
    events = []

    def event(action, credential_id=None):
        entry = {"timestamp": datetime.now(timezone.utc).isoformat(), "action": action}
        if credential_id is not None:
            entry["credential_id"] = credential_id  # Non-secret identifier only.
        events.append(entry)

    if not store.authenticate(old_id, old_token):
        raise ValueError("old credential must be active to exercise the incident")
    event("compromise_detected", old_id)
    store.revoke(old_id)
    event("old_revoked", old_id)
    if store.authenticate(old_id, old_token):
        raise RuntimeError("revocation verification failed")
    event("old_denied", old_id)
    new_id, new_token = store.issue()
    if new_id == old_id or hmac.compare_digest(new_token, old_token):
        raise RuntimeError("replacement credential must be distinct")
    event("replacement_issued", new_id)
    store.publish(new_id, new_token)
    event("replacement_published", new_id)
    if not store.consumer_authenticates() or store.authenticate(old_id, old_token):
        raise RuntimeError("rotation verification failed")
    event("replacement_accepted", new_id)
    event("old_still_denied", old_id)
    return {
        "mode": "local-in-memory-simulation",
        "outcome": "rotation_verified",
        "old_id": old_id,
        "new_id": new_id,
        "events": events,
    }


def run_simulation(store=None):
    if store is None:
        store = CredentialStore()
    old_id, old_token = store.issue()
    store.publish(old_id, old_token)
    return rotate_compromised(store, old_id, old_token)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("reports/rotation-audit.json"))
    args = parser.parse_args()
    try:
        audit = run_simulation()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Rotation simulation failed: {type(exc).__name__}")
        return 1
    print("Local rotation verified: old credential denied; replacement accepted.")
    print(f"Redacted audit evidence: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
