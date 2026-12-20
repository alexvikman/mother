#!/bin/bash
# Downloads and verifies a pinned gitleaks binary against hardcoded SHA-256 checksums.
set -euo pipefail

DEST="${1:-${INSTALL_DIR:-$HOME/.local/bin}}"
mkdir -p "$DEST"

GITLEAKS_VERSION="8.30.1"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS:$ARCH" in
  Linux:x86_64)
    ARCHIVE="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  Darwin:arm64)
    ARCHIVE="gitleaks_${GITLEAKS_VERSION}_darwin_arm64.tar.gz"
    SHA256="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
    ;;
  *)
    echo "Unsupported platform: $OS/$ARCH" >&2
    exit 1
    ;;
esac

verify_sha256() {
  local expected="$1"
  local file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$expected  $file" | sha256sum -c - >/dev/null
  else
    echo "$expected  $file" | shasum -a 256 -c - >/dev/null
  fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL --proto '=https' --proto-redir '=https' \
  -o "$TMP/$ARCHIVE" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${ARCHIVE}"
verify_sha256 "$SHA256" "$TMP/$ARCHIVE"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP"
install -m 0755 "$TMP/gitleaks" "$DEST/gitleaks"

echo "Installed gitleaks ${GITLEAKS_VERSION} into $DEST"
