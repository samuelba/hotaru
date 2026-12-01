#!/bin/sh
# Refreshes the MAC vendor table from the IEEE MA-L registry:
#
#   scripts/update-oui.sh
#
# Writes crates/hotaru-scan/data/oui.tsv.gz: one "AABBCC<TAB>Organization" line per prefix,
# sorted by prefix and compressed without a timestamp, so the same registry gives the same file.
# Needs curl or wget, python3 and gzip.
set -eu

url="https://standards-oui.ieee.org/oui/oui.csv"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/crates/hotaru-scan/data/oui.tsv.gz"

die() {
    printf 'update-oui: %s\n' "$*" >&2
    exit 1
}
has() { command -v "$1" >/dev/null 2>&1; }

has python3 || die "needs python3"
has gzip || die "needs gzip"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM

# The registry turns away some default user agents.
agent="Mozilla/5.0 (X11; Linux x86_64) hotaru-update-oui"
if has curl; then
    curl -fsSL --proto '=https' --tlsv1.2 -A "$agent" -o "$work/oui.csv" "$url"
elif has wget; then
    wget -q --https-only -U "$agent" -O "$work/oui.csv" "$url"
else
    die "needs curl or wget"
fi

python3 -I - "$work/oui.csv" >"$work/oui.tsv" <<'EOF'
import csv
import re
import sys

entries = {}
with open(sys.argv[1], newline="", encoding="utf-8-sig") as registry:
    for row in csv.DictReader(registry):
        prefix = re.sub(r"[^0-9A-Fa-f]", "", row.get("Assignment") or "").upper()
        name = " ".join((row.get("Organization Name") or "").split())
        if len(prefix) == 6 and name:
            entries.setdefault(prefix, name)

if len(entries) < 10000:
    sys.exit(f"update-oui: only {len(entries)} entries in the registry, expected far more")

with open(sys.stdout.fileno(), "w", encoding="utf-8", newline="\n", closefd=False) as out:
    for prefix in sorted(entries):
        out.write(f"{prefix}\t{entries[prefix]}\n")
EOF

mkdir -p "${out%/*}"
gzip -9n <"$work/oui.tsv" >"$work/oui.tsv.gz"
mv -f "$work/oui.tsv.gz" "$out"
printf '%s entries in %s\n' "$(wc -l <"$work/oui.tsv" | tr -d ' ')" "${out#"$root"/}"
