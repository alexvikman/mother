#!/bin/bash
# Makes the key that releases are signed with. Run once, by the owner of the repository.
#
# On GitHub, it makes the environment `release`, which only tags like v1.2.3 can use and only after you have approved it,
# and puts the private key there as the secret MOTHER_RELEASE_KEY. The private key is kept nowhere else. The public key
# goes into Updates.swift, for Mother to check releases with.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=alexvikman/mother
SOURCE=Sources/MotherCapture/Updates.swift

if awk '/static let keys: \[String\]/,/^[[:space:]]*\]/' "$SOURCE" | grep -q '"ssh-ed25519 [A-Za-z0-9+/=]'; then
  echo "There is a key already, and the copies of Mother in use trust no other. To change it, first release a version, signed" >&2
  echo "with the old key, that has both the old and the new public key in $SOURCE." >&2
  exit 1
fi

umask 077
FOLDER="$(mktemp -d)"
trap 'rm -rf "$FOLDER"' EXIT

echo "Making the environment release in $REPO, which needs your approval…"
gh api --silent -X PUT "repos/$REPO/environments/release" --input - <<JSON
{"reviewers": [{"type": "User", "id": $(gh api user --jq .id)}], "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
if [ "$(gh api "repos/$REPO/environments/release/deployment-branch-policies" --jq '[.branch_policies[] | select(.name == "v*.*.*")] | length')" = 0 ]; then
  gh api --silent -X POST "repos/$REPO/environments/release/deployment-branch-policies" -f name='v*.*.*' -f type=tag
fi

ssh-keygen -q -t ed25519 -N "" -C mother-release -f "$FOLDER/key"
gh secret set MOTHER_RELEASE_KEY --repo "$REPO" --env release < "$FOLDER/key"

PUBLIC="$(cat "$FOLDER/key.pub")"
awk -v key="$PUBLIC" '{ print } /static let keys: \[String\] = \[/ { print "        \"" key "\"," }' "$SOURCE" > "$FOLDER/source"
cat "$FOLDER/source" > "$SOURCE"
grep -qF "$PUBLIC" "$SOURCE"
echo "Done. Put the public key in KEYS in Engine/src/identity.rs too, and commit both before the first release. It is"
echo "$PUBLIC"
