#!/bin/bash
# Downloads and verifies pinned cargo-deny and cargo-vet binaries against hardcoded SHA-256 checksums.
set -euo pipefail

DEST="${1:-${INSTALL_DIR:-$HOME/.local/bin}}"
mkdir -p "$DEST"

CARGO_DENY_VERSION="0.20.2"
CARGO_VET_VERSION="0.10.5"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS:$ARCH" in
  Linux:x86_64)
    DENY_TARGET="x86_64-unknown-linux-musl"
    DENY_SHA256="9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f"
    VET_TARGET="x86_64-unknown-linux-gnu"
    VET_SHA256="b4f365ae6acf5f4600e3d4f39102e1ea01228e8b91690ca928324a0aadc267ae"
    ;;
  Darwin:arm64)
    DENY_TARGET="aarch64-apple-darwin"
    DENY_SHA256="fe67d82a10d8597a3549364cb733a3f9cc1bfff9031b7ae46384a9f2a72090c3"
    VET_TARGET="aarch64-apple-darwin"
    VET_SHA256="fdbd9cdff575bb3f326482d9e899c13236c90714291fce623c2afee0832d81da"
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

DENY_ARCHIVE="cargo-deny-${CARGO_DENY_VERSION}-${DENY_TARGET}.tar.gz"
curl -fsSL --proto '=https' --proto-redir '=https' \
  -o "$TMP/$DENY_ARCHIVE" \
  "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/${DENY_ARCHIVE}"
verify_sha256 "$DENY_SHA256" "$TMP/$DENY_ARCHIVE"
tar -xzf "$TMP/$DENY_ARCHIVE" -C "$TMP"
install -m 0755 "$TMP/cargo-deny-${CARGO_DENY_VERSION}-${DENY_TARGET}/cargo-deny" "$DEST/cargo-deny"

VET_ARCHIVE="cargo-vet-${VET_TARGET}.tar.xz"
curl -fsSL --proto '=https' --proto-redir '=https' \
  -o "$TMP/$VET_ARCHIVE" \
  "https://github.com/mozilla/cargo-vet/releases/download/v${CARGO_VET_VERSION}/${VET_ARCHIVE}"
verify_sha256 "$VET_SHA256" "$TMP/$VET_ARCHIVE"
tar -xJf "$TMP/$VET_ARCHIVE" -C "$TMP"
install -m 0755 "$TMP/cargo-vet-${VET_TARGET}/cargo-vet" "$DEST/cargo-vet"

echo "Installed cargo-deny ${CARGO_DENY_VERSION} and cargo-vet ${CARGO_VET_VERSION} into $DEST"
