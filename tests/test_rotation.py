import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts.rotate_secret import CredentialStore, rotate_compromised, run_simulation
from scripts.simulate_leak import generate_demo_token, write_fixture
from scripts.verify_rotation import verify_audit
from scripts.summarize_trufflehog import summarize


class RotationTests(unittest.TestCase):
    def test_issue_and_authenticate(self):
        store = CredentialStore()
        credential, token = store.issue()
        self.assertTrue(store.authenticate(credential, token))
        self.assertFalse(store.authenticate(credential, "wrong"))
        self.assertFalse(store.authenticate("unknown", token))

    def test_revoke_denies_previous_credential(self):
        store = CredentialStore()
        credential, token = store.issue()
        store.revoke(credential)
        self.assertFalse(store.authenticate(credential, token))

    def test_publish_refuses_invalid_token(self):
        store = CredentialStore()
        credential, token = store.issue()
        self.assertRaises(ValueError, store.publish, credential, "wrong")
        store.revoke(credential)
        self.assertRaises(ValueError, store.publish, credential, token)

    def test_rotation_checks_old_denied_new_accepted_and_no_secret_in_report(self):
        store = CredentialStore()
        old_id, secret = store.issue()
        store.publish(old_id, secret)
        audit = rotate_compromised(store, old_id, secret)
        self.assertFalse(store.authenticate(old_id, secret))
        self.assertTrue(store.consumer_authenticates())
        self.assertNotEqual(audit["new_id"], old_id)
        self.assertNotIn(secret, json.dumps(audit))
        self.assertNotIn("LABTOKEN_", json.dumps(audit))
        self.assertTrue(verify_audit(audit))

    def test_wrong_incident_credential_never_claims_success(self):
        store = CredentialStore()
        old_id, secret = store.issue()
        self.assertRaises(ValueError, rotate_compromised, store, old_id, "wrong")
        self.assertTrue(store.authenticate(old_id, secret))

    def test_revocation_failure_detected(self):
        class BrokenRevoke(CredentialStore):
            def revoke(self, credential_id):
                pass
        self.assertRaises(RuntimeError, run_simulation, BrokenRevoke())

    def test_replacement_verification_failure_detected(self):
        class BrokenConsumer(CredentialStore):
            def consumer_authenticates(self):
                return False
        self.assertRaises(RuntimeError, run_simulation, BrokenConsumer())

    def test_valid_audit(self):
        self.assertTrue(verify_audit(run_simulation()))

    def test_missing_event_fails_audit(self):
        audit = run_simulation()
        audit["events"].pop()
        self.assertRaises(ValueError, verify_audit, audit)

    def test_incorrect_order_or_id_fails_audit(self):
        audit = run_simulation()
        swapped = copy.deepcopy(audit)
        swapped["events"][0], swapped["events"][1] = swapped["events"][1], swapped["events"][0]
        self.assertRaises(ValueError, verify_audit, swapped)
        audit["events"][-1]["credential_id"] = audit["new_id"]
        self.assertRaises(ValueError, verify_audit, audit)

    def test_extra_secret_field_fails_audit(self):
        audit = run_simulation()
        audit["events"][0]["unexpected_secret"] = generate_demo_token()
        self.assertRaises(ValueError, verify_audit, audit)

    def test_invalid_timestamp_fails_audit(self):
        audit = run_simulation()
        audit["events"][0]["timestamp"] = "not-a-date"
        self.assertRaises(ValueError, verify_audit, audit)

    def test_fixture_is_synthetic_and_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.txt"
            secret = write_fixture(path)
            self.assertRegex(secret, r"^LABTOKEN_[a-f0-9]{32}$")
            self.assertIn(secret, path.read_text())
            self.assertRaises(FileExistsError, write_fixture, path)

    def test_trufflehog_summary_removes_raw_secret_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw.jsonl"
            token = generate_demo_token()
            path.write_text(json.dumps({"DetectorName": "Synthetic", "Raw": token}) + "\n")
            summary = summarize(path, 183)
            self.assertEqual(summary["outcome"], "rejected")
            self.assertEqual(summary["findings"], 1)
            self.assertNotIn(token, json.dumps(summary))

    def test_trufflehog_summary_distinguishes_error_from_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw.jsonl"
            path.write_text("")
            self.assertEqual(summarize(path, 0)["outcome"], "passed")
            self.assertEqual(summarize(path, 1)["outcome"], "error")
            self.assertEqual(summarize(path, 183)["outcome"], "error")

    def test_trufflehog_malformed_output_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw.jsonl"
            path.write_text("invalid json")
            self.assertRaises(ValueError, summarize, path, 0)


if __name__ == "__main__":
    unittest.main()
