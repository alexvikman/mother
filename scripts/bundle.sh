#!/bin/bash
# Builds build/Mother.app (release, ad hoc signed for local use).
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --manifest-path Engine/Cargo.toml
swift build -c release --product Mother
BIN="$(swift build -c release --show-bin-path)/Mother"
APP="build/Mother.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Mother"
cp Engine/target/release/mother-engine "$APP/Contents/MacOS/mother-engine"
codesign --force --sign - "$APP/Contents/MacOS/mother-engine"
if [ -f Data/server-country.mmdb ]; then
  cp Data/server-country.mmdb "$APP/Contents/Resources/"
else
  echo "No countries will be shown. Fetch them with scripts/update-countries.sh."
fi
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Mother</string>
  <key>CFBundleExecutable</key><string>Mother</string>
  <key>CFBundleIdentifier</key><string>local.mother.prototype</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# The hardened runtime keeps other programs from putting their code into Mother, and so from getting at the key to the history.
codesign --force --sign - --options runtime "$APP"
echo "Done: $APP"
