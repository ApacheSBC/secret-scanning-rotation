#!/usr/bin/env bash
# Scan only committed working-tree content, not .git history or locally generated reports.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/snapshot" reports
git archive HEAD | tar -xf - -C "$tmp/snapshot"
rc=0
trufflehog filesystem "$tmp/snapshot" --no-verification --results=verified,unknown,unverified --fail --fail-on-scan-errors --json > "$tmp/raw.jsonl" 2> "$tmp/scanner.log" || rc=$?
python -m scripts.summarize_trufflehog "$tmp/raw.jsonl" "$rc" reports/trufflehog-summary.json
