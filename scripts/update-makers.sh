#!/bin/bash
# Makes Resources/makers.txt from the latest lists of who has made which network cards, so that Mother can tell who made a device
# on the local network. Look through the difference before it is committed.
#
# From https://standards-oui.ieee.org, where IEEE publishes which numbers each maker has been given, about 5 MB.
set -euo pipefail
cd "$(dirname "$0")/.."

NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT
for LIST in oui/oui oui28/mam oui36/oui36; do
  curl -fsSL --proto '=https' --proto-redir '=https' --max-filesize 20000000 -o "$NEW/$(basename "$LIST").csv" "https://standards-oui.ieee.org/$LIST.csv"
done

python3 -I - "$NEW/oui.csv" "$NEW/mam.csv" "$NEW/oui36.csv" > "$NEW/makers.txt" <<'PYTHON'
import csv
import html
import re
import sys

# What sort of company it is says nothing about the device.
FORM = re.compile(r"[\s,.(]+(incorporated|inc|co|company|corp|corporation|corporate|limited|ltd|ltda|llc|plc|gmbh|mbh|ag|kg|ab|as|a/s|oy|sas|sarl|srl|spa|s\.?a|s\.?p\.?a|s\.?r\.?l|b\.?v|n\.?v|pte|pty|pvt|kk|k\.k)[.)\s]*$", re.I)


def tidy(name):
    name = " ".join("".join(c if c.isprintable() else " " for c in html.unescape(name)).split())
    while (short := FORM.sub("", name)) and short != name:
        name = short
    # Long words in capitals are shouting, and short ones are often what the maker is called.
    return re.sub(r"[A-Z]{5,}", lambda m: m[0].capitalize(), name)[:40].strip(" ,.")


makers = {}
for path in sys.argv[1:]:
    with open(path, encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            number, name = row["Assignment"].upper(), tidy(row["Organization Name"])
            # Those that are shared by many makers are in the other lists.
            if re.fullmatch(r"[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}", number) and name and name not in ("Private", "IEEE Registration Authority"):
                makers[number] = name

if not 40_000 < len(makers) < 200_000 or makers.get("5CE91E") != "Apple":
    sys.exit("The lists did not look right, so the old ones are kept.")
# In order, so that Mother can find a line without reading them all.
for number in sorted(makers):
    print(f"{number}\t{makers[number]}")
PYTHON

mv "$NEW/makers.txt" Resources/makers.txt
echo "Updated Resources/makers.txt, $(wc -l < Resources/makers.txt | tr -d ' ') numbers"
