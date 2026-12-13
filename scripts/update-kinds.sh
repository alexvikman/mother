#!/bin/bash
# Makes Resources/kinds.txt from the latest lists of what domains are for, so that Mother can tell telemetry from music also for
# what is not in Resources/services.txt. Look through the difference before it is committed, as anyone can suggest changes to them.
#
# From https://github.com/v2fly/domain-list-community, MIT licence, about 400 kB.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=v2fly/domain-list-community
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT

COMMIT=$(curl -fsSL --proto '=https' --max-filesize 1000 -H 'Accept: application/vnd.github.sha' "https://api.github.com/repos/$REPO/commits/master")
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "GitHub did not say which version is the latest." >&2; exit 1; }
curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 20000000 -o "$NEW/lists.tgz" "https://codeload.github.com/$REPO/tar.gz/$COMMIT"

# Read from the archive as it is, so that nothing in it ends up anywhere else.
python3 -I - "$NEW/lists.tgz" "$COMMIT" > "$NEW/kinds.txt" <<'PYTHON'
import re
import sys
import tarfile

# Of two that name the same domain, the first wins.
KINDS = [
    ("telemetry", ["category-telemetry"]),
    ("advertising", ["category-ads-all"]),
    ("ai", ["category-ai-!cn"]),
    ("remote", ["category-remote-control", "category-proxy-tunnels"]),
    ("security", ["category-vpnservices", "category-antivirus", "category-password-management"]),
    ("network", ["category-doh", "category-ntp", "category-stun", "category-speedtest", "category-ip-geo-detect"]),
    ("updates", ["apple-update"]),
    ("storage", ["category-netdisk-!cn"]),
    ("communication", ["category-communication"]),
    ("games", ["category-games-!cn", "category-game-platforms-download"]),
    ("development", ["category-dev", "category-container"]),
    ("delivery", ["category-cdn-!cn"]),
    ("cloud", ["aws", "azure", "digitalocean", "hetzner"]),
    ("finance", ["stripe", "paypal", "category-finance", "category-cryptocurrency"]),
    ("shopping", ["category-ecommerce"]),
    ("news", ["category-tech-media", "category-media"]),
    ("social", ["category-social-media-!cn", "category-forums"]),
    ("media", ["category-entertainment"]),
]

with tarfile.open(sys.argv[1]) as archive:
    files, licence = {}, ""
    for item in archive:
        parts = item.name.split("/")
        if item.isfile() and item.size < 5_000_000:
            if len(parts) == 3 and parts[1] == "data":
                files[parts[2]] = archive.extractfile(item).read().decode()
            elif len(parts) == 2 and parts[1] == "LICENSE":
                licence = archive.extractfile(item).read().decode()

known = {}


def load(name):
    """Names with their attributes. `include:x @a -@b` takes those in x that have a and not b."""
    if name in known:
        return known[name]
    known[name] = found = {}
    for line in files[name].splitlines():
        words = line.split("#")[0].split()
        if not words:
            continue
        has = {w[1:] for w in words[1:] if w.startswith("@")}
        lacks = {w[2:] for w in words[1:] if w.startswith("-@")}
        kind, _, value = words[0].rpartition(":")
        if kind == "include":
            for domain, attributes in load(value).items():
                if has <= attributes and not lacks & attributes:
                    found[domain] = found.get(domain, set()) | attributes
        elif kind in ("", "domain", "full"):
            domain = ("=" if kind == "full" else "") + value.lower()
            found[domain] = found.get(domain, set()) | has
    return found


seen, sections = set(), []
for kind, names in KINDS:
    domains = set()
    for name in names:
        domains |= load(name).keys()
    domains = {d for d in domains - seen if re.fullmatch(r"=?[a-z0-9_-]+(\.[a-z0-9_-]+)+", d)}
    seen |= domains
    # A name under one that is there already says nothing more.
    plain = {d for d in domains if d[0] != "="}

    def is_covered(domain):
        labels = domain.lstrip("=").split(".")
        return any(".".join(labels[i:]) in plain for i in range(0 if domain[0] == "=" else 1, len(labels) - 1))

    sections.append((kind, sorted(d for d in domains if not is_covered(d))))

if not licence.startswith("MIT License") or not 5_000 < sum(len(d) for _, d in sections) < 60_000:
    sys.exit("The lists did not look right, so the old ones are kept.")

print("# What domains are for. Made by scripts/update-kinds.sh, so do not change it by hand: services.txt goes before it.")
print(f"# From https://github.com/v2fly/domain-list-community, {sys.argv[2]}")
print("#")
for line in licence.strip().splitlines():
    print(f"# {line}".rstrip())
for kind, domains in sections:
    print(f"\n[{kind}]")
    print("\n".join(domains))
PYTHON

mv "$NEW/kinds.txt" Resources/kinds.txt
echo "Updated Resources/kinds.txt, $(grep -cvE '^(#|\[|$)' Resources/kinds.txt) names"
