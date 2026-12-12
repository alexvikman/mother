#!/bin/bash
# Fetches the latest database of which country each address is in, and checks it before it replaces the old one.
#
# server-country from https://github.com/sapics/ip-location-db, public domain (PDDL 1.0). About 7 MB, updated daily.
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=server-country.mmdb
BASE=https://github.com/sapics/ip-location-db/releases/download
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT

curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 50000000 -o "$NEW/$NAME" "$BASE/latest/$NAME"
WANTED=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 1000 "$BASE/checksum/$NAME.sha256" | grep -oiE '[0-9a-f]{64}' | head -1 | tr 'A-F' 'a-f')
FOUND=$(shasum -a 256 "$NEW/$NAME" | cut -d' ' -f1)
if [ -z "$WANTED" ] || [ "$WANTED" != "$FOUND" ]; then
  echo "The checksum does not match, so the old database is kept." >&2
  exit 1
fi

mkdir -p Data
mv "$NEW/$NAME" "Data/$NAME"
echo "Updated Data/$NAME, $FOUND"
