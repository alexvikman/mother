#!/bin/bash
# Makes the separate Ed25519 key that rolling nightly builds on `main` are signed with. Run once, by the owner.
#
# On GitHub, it makes the environment `nightly`, restricted strictly to branch `main` (never PRs or tags),
# and puts the private key there as the secret MOTHER_NIGHTLY_KEY. The private key is kept nowhere else.
# The public key goes into `nightlyKeys` in Updates.swift, separate from the stable release key.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=alexvikman/mother
SOURCE=Sources/MotherCapture/Updates.swift

if awk '/static let nightlyKeys: \[String\]/,/^[[:space:]]*\]/' "$SOURCE" | grep -q '"ssh-ed25519 [A-Za-z0-9+/=]'; then
  echo "There is a nightly key already in $SOURCE." >&2
  exit 1
fi

umask 077
FOLDER="$(mktemp -d)"
trap 'rm -rf "$FOLDER"' EXIT

echo "Making the environment nightly in $REPO, restricted to branch main…"
gh api --silent -X PUT "repos/$REPO/environments/nightly" --input - <<JSON
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
if [ "$(gh api "repos/$REPO/environments/nightly/deployment-branch-policies" --jq '[.branch_policies[] | select(.name == "main")] | length')" = 0 ]; then
  gh api --silent -X POST "repos/$REPO/environments/nightly/deployment-branch-policies" -f name='main' -f type=branch
fi

ssh-keygen -q -t ed25519 -N "" -C mother-nightly -f "$FOLDER/key"
gh secret set MOTHER_NIGHTLY_KEY --repo "$REPO" --env nightly < "$FOLDER/key"

PUBLIC="$(cat "$FOLDER/key.pub")"
awk -v key="$PUBLIC" '{ print } /static let nightlyKeys: \[String\] = \[/ { print "        \"" key "\"," }' "$SOURCE" > "$FOLDER/source"
cat "$FOLDER/source" > "$SOURCE"
grep -qF "$PUBLIC" "$SOURCE"
echo "Done. Commit $SOURCE so Mother verifies nightly builds with:"
echo "$PUBLIC"
