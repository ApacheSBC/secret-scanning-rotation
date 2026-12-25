"""Return non-secret metadata only; never publish raw TruffleHog results."""
import argparse
import json
from pathlib import Path


def summarize(path, status):
    counts = {}
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        data = json.loads(line)
        if not isinstance(data, dict) or not isinstance(data.get("DetectorName"), str):
            raise ValueError("unexpected detector output")
        name = data["DetectorName"]
        counts[name] = counts.get(name, 0) + 1
    findings = sum(counts.values())
    if status == 0 and findings == 0:
        outcome = "passed"
    elif status == 183 and findings > 0:
        outcome = "rejected"
    else:
        outcome = "error"
    return {"scanner": "trufflehog", "verification": "disabled", "outcome": outcome,
            "findings": findings, "detector_counts": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("status", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        report = summarize(args.raw, args.status)
    except (ValueError, OSError):
        report = {"scanner": "trufflehog", "outcome": "error", "reason": "invalid or unavailable scan output"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"TruffleHog result: {report['outcome']}")
    return {"passed": 0, "rejected": 1, "error": 2}[report["outcome"]]


if __name__ == "__main__":
    raise SystemExit(main())
