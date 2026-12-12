#!/bin/bash
# Fetches the latest databases of which country each address is in and who owns it, and checks them before they replace
# the old ones.
#
# From https://github.com/sapics/ip-location-db, public domain (PDDL 1.0), updated daily: server-country, about 7 MB, and
# origin-asn, about 11 MB.
set -euo pipefail
cd "$(dirname "$0")/.."

BASE=https://github.com/sapics/ip-location-db/releases/download
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT
mkdir -p Data

for NAME in server-country.mmdb origin-asn.mmdb; do
  curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 50000000 -o "$NEW/$NAME" "$BASE/latest/$NAME"
  WANTED=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 1000 "$BASE/checksum/$NAME.sha256" | grep -oiE '[0-9a-f]{64}' | head -1 | tr 'A-F' 'a-f')
  FOUND=$(shasum -a 256 "$NEW/$NAME" | cut -d' ' -f1)
  if [ -z "$WANTED" ] || [ "$WANTED" != "$FOUND" ]; then
    echo "The checksum of $NAME does not match, so the old one is kept." >&2
    exit 1
  fi
  mv "$NEW/$NAME" "Data/$NAME"
  echo "Updated Data/$NAME, $FOUND"
done
