#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p reports
python -m scripts.simulate_leak "$tmp/fixture.txt"
rc=0
gitleaks dir --config .gitleaks.toml --redact=100 --exit-code 23 --report-format json --report-path "$tmp/raw-report.json" "$tmp" || rc=$?
if [[ "$rc" -ne 23 ]]; then
  echo "Expected a policy rejection (23), received $rc" >&2
  exit 1
fi
python - "$tmp/raw-report.json" <<'PY'
import json
import sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
hits = sum(isinstance(x, dict) and x.get("RuleID") == "portfolio-demo-token" for x in data)
if hits < 1:
    raise SystemExit("Synthetic fixture not detected by intended rule")
# Publish only counts, never detector match, secret value or raw scanner JSON.
Path("reports/detection-negative-control.json").write_text(
    json.dumps({"outcome": "expected_rejection", "rule": "portfolio-demo-token", "matches": hits}, indent=2) + "\n"
)
print(f"Verified synthetic detection: {hits} qualifying finding(s).")
PY
