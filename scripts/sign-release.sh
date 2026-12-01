#!/bin/sh
# Signs a draft release with the release key, which stays on this machine, and publishes it:
#
#   scripts/sign-release.sh v0.1.0
#
# CI builds the files and attaches them to the draft. This script downloads them, checks that
# the tag is on main and that install.sh is the tagged one, then writes SHA256SUMS over every
# file, signs it as SHA256SUMS.minisig (trusted comment "hotaru <version>"), uploads both and
# publishes the release. Hotaru's updater accepts only releases signed this way.
#
# Needs gh (logged in), git, sha256sum and minisign or rsign (rsign2). The key is read from
# $HOTARU_SIGNING_KEY, or else ~/.minisign/hotaru.key. rsign asks for the key's password;
# set HOTARU_SIGNING_PASSWORDLESS=1 for a key without one.
set -eu

repo="samuelba/hotaru"
root="$(cd "$(dirname "$0")/.." && pwd)"
public_key="$root/packaging/minisign.pub"
key="${HOTARU_SIGNING_KEY:-$HOME/.minisign/hotaru.key}"

die() {
    printf 'sign-release: %s\n' "$*" >&2
    exit 1
}
has() { command -v "$1" >/dev/null 2>&1; }

[ $# -eq 1 ] || die "usage: sign-release.sh <tag>, e.g. v0.1.0"
version="${1#v}"
tag="v$version"
[ -f "$key" ] || die "no secret key at $key"
has gh || die "needs gh"
has minisign || has rsign || die "needs minisign or rsign"

[ "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = true ] ||
    die "$tag is not a draft release"

git -C "$root" fetch --quiet origin main "refs/tags/$tag:refs/tags/$tag"
git -C "$root" merge-base --is-ancestor "$tag" FETCH_HEAD ||
    die "$tag is not on origin/main"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM

gh release download "$tag" --repo "$repo" --dir "$work"
rm -f -- "$work/SHA256SUMS" "$work/SHA256SUMS.minisig"
git -C "$root" show "$tag:scripts/install.sh" | cmp -s - "$work/install.sh" ||
    die "the release's install.sh is not the one in $tag"

(cd "$work" && sha256sum -- * >SHA256SUMS)
cat "$work/SHA256SUMS"
printf 'Sign and publish %s with these files? [y/N] ' "$tag"
read -r answer
[ "$answer" = y ] || die "nothing was signed"

comment="hotaru $version"
if has minisign; then
    minisign -S -s "$key" -m "$work/SHA256SUMS" -t "$comment"
    minisign -V -p "$public_key" -m "$work/SHA256SUMS"
else
    rsign sign ${HOTARU_SIGNING_PASSWORDLESS:+-W} -s "$key" -t "$comment" -x "$work/SHA256SUMS.minisig" "$work/SHA256SUMS"
    rsign verify -p "$public_key" -x "$work/SHA256SUMS.minisig" "$work/SHA256SUMS"
fi

gh release upload "$tag" "$work/SHA256SUMS" "$work/SHA256SUMS.minisig" --clobber --repo "$repo"
gh release edit "$tag" --draft=false --latest --repo "$repo"
printf 'Published %s.\n' "$tag"

