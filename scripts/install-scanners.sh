#!/usr/bin/env bash
# Linux x86_64; digests from official GitHub release metadata.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$HOME/.local/bin"
install_release() {
  local name="$1" url="$2" sha="$3"
  curl --fail --silent --show-error --location --retry 3 "$url" -o "$tmp/release.tar.gz"
  printf '%s  %s\n' "$sha" "$tmp/release.tar.gz" | sha256sum --check
  tar -xzf "$tmp/release.tar.gz" -C "$tmp" "$name"
  install -m 0755 "$tmp/$name" "$HOME/.local/bin/$name"
}
install_release gitleaks 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz' '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb'
install_release trufflehog 'https://github.com/trufflesecurity/trufflehog/releases/download/v3.101.0/trufflehog_3.101.0_linux_amd64.tar.gz' '6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67'
if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$HOME/.local/bin" >> "$GITHUB_PATH"; fi
"$HOME/.local/bin/gitleaks" --version
"$HOME/.local/bin/trufflehog" --version
