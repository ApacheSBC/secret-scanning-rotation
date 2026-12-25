"""Validate the redacted audit record, separately from live in-memory checks."""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

ACTIONS = [
    "compromise_detected", "old_revoked", "old_denied", "replacement_issued",
    "replacement_published", "replacement_accepted", "old_still_denied",
]


def verify_audit(data):
    if not isinstance(data, dict) or set(data) != {"mode", "outcome", "old_id", "new_id", "events"}:
        raise ValueError("unexpected audit fields")
    if data["mode"] != "local-in-memory-simulation" or data["outcome"] != "rotation_verified":
        raise ValueError("unexpected audit outcome")
    old, new = data["old_id"], data["new_id"]
    if not all(isinstance(v, str) and re.fullmatch(r"demo-[a-f0-9]{16}", v) for v in [old, new]) or old == new:
        raise ValueError("invalid credential identifiers")
    events = data["events"]
    if not isinstance(events, list) or len(events) != len(ACTIONS):
        raise ValueError("missing lifecycle events")
    previous = None
    for i, (action, item) in enumerate(zip(ACTIONS, events)):
        if not isinstance(item, dict) or set(item) != {"timestamp", "action", "credential_id"}:
            raise ValueError("invalid event fields (audit must contain no secret values)")
        expected_id = old if i in (0, 1, 2, 6) else new
        if item["action"] != action or item["credential_id"] != expected_id:
            raise ValueError("incorrect event sequence or credential identity")
        try:
            timestamp = datetime.fromisoformat(item["timestamp"])
        except (ValueError, TypeError) as exc:
            raise ValueError("invalid event timestamp") from exc
        if timestamp.utcoffset() is None or (previous is not None and timestamp < previous):
            raise ValueError("timestamps must be timezone aware and non-decreasing")
        previous = timestamp
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit", type=Path, nargs="?", default=Path("reports/rotation-audit.json"))
    args = parser.parse_args()
    try:
        verify_audit(json.loads(args.audit.read_text(encoding="utf-8")))
    except (ValueError, OSError, TypeError) as exc:
        print(f"Audit verification failed: {type(exc).__name__}")
        return 1
    print("Audit structure and event sequence verified; authentication was tested during simulation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
