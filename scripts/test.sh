#!/bin/bash
# Runs the tests. With only the command line tools installed, incremental builds can lose
# the Swift Testing macro plugin, so its location is passed explicitly when it exists.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test --quiet --locked --manifest-path Engine/Cargo.toml

PLUGINS="$(xcode-select -p)/usr/lib/swift/host/plugins/testing"
if [ -d "$PLUGINS" ]; then
  exec swift test -Xswiftc -plugin-path -Xswiftc "$PLUGINS" "$@"
fi
exec swift test "$@"
