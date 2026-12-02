#!/usr/bin/env bash
# Builds the release files for this machine's architecture into dist/: the tarball, the .deb and
# the .rpm, with SHA256SUMS-<arch>. CI runs the same script. Needs cargo-deb and
# cargo-generate-rpm, and the repository key at packaging/repo/hotaru.asc, which the packages
# install so the package manager updates Hotaru. scripts/check-linux-packages.sh checks the
# packages; scripts/sign-release.sh signs the .rpm later.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
arch="$(uname -m)"
dist="$root/dist"
stage="$root/target/package"

die() {
    printf 'package: %s\n' "$*" >&2
    exit 1
}

[[ -f packaging/repo/hotaru.asc ]] || die "no repository key at packaging/repo/hotaru.asc"
for tool in cargo-deb cargo-generate-rpm; do
    command -v "$tool" >/dev/null || die "needs $tool (cargo install --locked $tool)"
done

rm -rf -- "$dist" "$stage"
mkdir -p "$dist" "$stage"
cargo build --release --locked -p hotaru

echo "== tarball"
bundle="hotaru-$version-$arch-linux"
mkdir -p "$stage/$bundle"
cp target/release/hotaru README.md LICENSE "$stage/$bundle/"
cp -r packaging "$stage/$bundle/packaging"
# install.sh needs only the desktop entry, the metainfo and the icons.
rm -rf -- "$stage/$bundle/packaging/minisign.pub" "$stage/$bundle/packaging/repo" \
    "$stage/$bundle/packaging/debian"
tar -C "$stage" -czf "$dist/$bundle.tar.gz" "$bundle"

echo "== deb and rpm"
cargo deb -p hotaru --no-build --output "$dist/"
cargo generate-rpm -p crates/hotaru --output "$dist/"

(cd "$dist" && sha256sum -- * >"SHA256SUMS-$arch")
ls -l "$dist"
