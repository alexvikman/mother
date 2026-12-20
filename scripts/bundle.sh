#!/bin/bash
# Builds build/Mother.app (release, ad hoc signed for local use).
set -euo pipefail
cd "$(dirname "$0")/.."

RUST_LOG="$(mktemp)"
trap 'rm -f "$RUST_LOG"' EXIT
cargo build --release --locked --manifest-path Engine/Cargo.toml >"$RUST_LOG" 2>&1 &
CARGO_PID=$!

SWIFT_FLAGS=()
if [ -n "${CI:-}" ]; then
  SWIFT_FLAGS+=(--disable-index-store)
fi

SWIFT_STATUS=0
swift build -c release --product Mother "${SWIFT_FLAGS[@]}" || SWIFT_STATUS=$?

CARGO_STATUS=0
wait "$CARGO_PID" || CARGO_STATUS=$?
cat "$RUST_LOG"

if [ "$CARGO_STATUS" -ne 0 ]; then exit "$CARGO_STATUS"; fi
if [ "$SWIFT_STATUS" -ne 0 ]; then exit "$SWIFT_STATUS"; fi

BIN="$(swift build -c release --show-bin-path)/Mother"
APP="build/Mother.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Mother"
cp Engine/target/release/mother-engine "$APP/Contents/MacOS/mother-engine"
codesign --force --sign - --options runtime --identifier local.mother.engine "$APP/Contents/MacOS/mother-engine"
cp Resources/AppIcon.icns Resources/services.txt Resources/kinds.txt Resources/makers.txt "$APP/Contents/Resources/"
for NAME in server-country origin-asn; do
  if [ -f "Data/$NAME.mmdb" ]; then
    cp "Data/$NAME.mmdb" "$APP/Contents/Resources/"
  else
    echo "Without $NAME.mmdb, not all is known about addresses. Fetch it with scripts/update-addresses.sh."
  fi
done
VERSION="$(cat VERSION)"
# Never change this. Mother only updates to an app with the same id, and macOS keeps its settings under it.
ID=io.github.alexvikman.mother
# Tells builds of the same version apart.
BUILD="$(git rev-list --count HEAD 2>/dev/null || echo 1)"
NIGHTLY_PLIST=""
if [ -n "${MOTHER_NIGHTLY_COMMIT:-}" ]; then
  NIGHTLY_SHORT="$(printf '%s' "$MOTHER_NIGHTLY_COMMIT" | tr '[:upper:]' '[:lower:]' | cut -c1-7)"
  if ! printf '%s' "$NIGHTLY_SHORT" | grep -qxE '[0-9a-f]{7}'; then
    echo "MOTHER_NIGHTLY_COMMIT must be a hex commit SHA, got: $MOTHER_NIGHTLY_COMMIT" >&2
    exit 1
  fi
  NIGHTLY_PLIST="  <key>MotherNightlyCommit</key><string>$NIGHTLY_SHORT</string>"
fi
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Mother</string>
  <key>CFBundleExecutable</key><string>Mother</string>
  <key>CFBundleIdentifier</key><string>$ID</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD</string>
${NIGHTLY_PLIST:+$NIGHTLY_PLIST
}  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHumanReadableCopyright</key><string>$(sed -n 's/^Copyright (c)/Copyright ©/p' LICENSE). MIT License.</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# The hardened runtime keeps other programs from putting their code into Mother, and so from getting at the key to the history.
codesign --force --sign - --options runtime "$APP"
echo "Done: $APP, version $VERSION"
