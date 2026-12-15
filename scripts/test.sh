#!/bin/bash
# Runs the tests. Builds Rust and Swift tests in parallel, and only compiles the test target
# rather than the full app executable. With only the command line tools installed, incremental
# builds can lose the Swift Testing macro plugin, so its location is passed explicitly when found.
set -euo pipefail
cd "$(dirname "$0")/.."

RUST_LOG="$(mktemp)"
trap 'rm -f "$RUST_LOG"' EXIT
cargo test --quiet --locked --manifest-path Engine/Cargo.toml >"$RUST_LOG" 2>&1 &
CARGO_PID=$!

TOOLCHAIN="$(dirname "$(dirname "$(xcrun --find swiftc)")")"
PLUGINS="$TOOLCHAIN/lib/swift/host/plugins/testing"
SWIFT_FLAGS=()
if [ -d "$PLUGINS" ]; then
  SWIFT_FLAGS+=(-Xswiftc -plugin-path -Xswiftc "$PLUGINS")
fi
if [ -n "${CI:-}" ]; then
  SWIFT_FLAGS+=(--disable-index-store)
fi

SWIFT_STATUS=0
swift build --target MotherCoreTests "${SWIFT_FLAGS[@]}" || SWIFT_STATUS=$?

CARGO_STATUS=0
wait "$CARGO_PID" || CARGO_STATUS=$?
cat "$RUST_LOG"

if [ "$CARGO_STATUS" -ne 0 ]; then exit "$CARGO_STATUS"; fi
if [ "$SWIFT_STATUS" -ne 0 ]; then exit "$SWIFT_STATUS"; fi

swift test --skip-build "${SWIFT_FLAGS[@]}" "$@"
