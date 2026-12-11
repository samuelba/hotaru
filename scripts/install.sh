#!/bin/sh
# Installs or updates Hotaru for the current user, without sudo:
#
#   curl -fsSL https://samuelba.dev/hotaru/install.sh | sh
#
# Running it again updates to the latest release. Options (after `sh -s --` when piped):
#   --force            reinstall even when this version is already installed
#   --uninstall        remove Hotaru; the configuration in ~/.config/hotaru stays
#   --from DIR         install the unpacked bundle in DIR instead of downloading a release
# Environment: HOTARU_VERSION pins a release (e.g. 0.2.0). HOTARU_FORCE=1, HOTARU_UNINSTALL=1
# and HOTARU_FROM=DIR do the same as the options. HOTARU_SHA256 is the tarball's checksum,
# which Hotaru's updater passes after checking the release's signature.
#
# When minisign or rsign is installed, the download is checked against the release's signed
# SHA256SUMS. Without either, it is checked against the unsigned SHA256SUMS-<arch>.
#
# Files: ~/.local/bin/hotaru, and the desktop entry, icons and metainfo under ~/.local/share.
set -eu

repo="https://github.com/samuelba/hotaru"
app_id="dev.samuelba.Hotaru"
# The release key's public half, the same as packaging/minisign.pub.
public_key="RWQgvsm2dfCbdDva0Hrggt4lg2RLgtAbiJ5JZ0oSxFuIvi13XMy77AQp"
bin_dir="${XDG_BIN_HOME:-$HOME/.local/bin}"
data_dir="${XDG_DATA_HOME:-$HOME/.local/share}"
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}"
binary="$bin_dir/hotaru"
marker="$data_dir/hotaru/install-method"
icon_files="scalable/apps/$app_id.svg symbolic/apps/$app_id-symbolic.svg"

force="${HOTARU_FORCE:-0}"
uninstall="${HOTARU_UNINSTALL:-0}"
from="${HOTARU_FROM:-}"
while [ $# -gt 0 ]; do
    case "$1" in
        --force) force=1 ;;
        --uninstall) uninstall=1 ;;
        --from)
            if [ $# -lt 2 ]; then
                echo "hotaru install: --from needs a folder" >&2
                exit 2
            fi
            from="$2"
            shift
            ;;
        --from=*) from="${1#--from=}" ;;
        -h | --help)
            echo "Usage: install.sh [--force] [--uninstall] [--from DIR]"
            echo "Set HOTARU_VERSION to install a specific release."
            exit 0
            ;;
        *)
            echo "hotaru install: unknown option $1" >&2
            exit 2
            ;;
    esac
    shift
done

say() { printf '%s\n' "$*"; }
die() {
    printf 'hotaru install: %s\n' "$*" >&2
    exit 1
}
has() { command -v "$1" >/dev/null 2>&1; }

fetch() { # URL FILE
    if has curl; then
        curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
    elif has wget; then
        wget -q --https-only -O "$2" "$1"
    else
        die "needs curl or wget"
    fi
}

latest_version() {
    if has curl; then
        url="$(curl -fsSLI --proto '=https' -o /dev/null -w '%{url_effective}' "$repo/releases/latest")"
    elif has wget; then
        # Without -q, because wget2 then hides the headers too.
        url="$(wget --https-only -S --spider --max-redirect=0 "$repo/releases/latest" 2>&1 |
            tr -d '\r' | sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' | tail -n 1)" || true
    else
        die "needs curl or wget"
    fi
    version="${url##*/tag/v}"
    case "$version" in
        "" | */*) die "cannot find the latest release at $repo/releases/latest" ;;
    esac
    printf '%s\n' "$version"
}

installed_version() {
    if [ -f "$marker" ]; then
        sed -n 's/^version=//p' "$marker"
    elif [ -x "$binary" ]; then
        "$binary" --version 2>/dev/null | awk '{ print $2 }'
    fi
}

sha256() {
    if has sha256sum; then
        sha256sum "$1" | awk '{ print $1 }'
    elif has shasum; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    else
        die "needs sha256sum or shasum to check the download"
    fi
}

# Checks SHA256SUMS against SHA256SUMS.minisig: signed by the release key, for this version.
verify_signature() { # DIR
    if has minisign; then
        minisign -V -q -P "$public_key" -m "$1/SHA256SUMS" -x "$1/SHA256SUMS.minisig" >/dev/null
    else
        rsign verify -q -P "$public_key" -x "$1/SHA256SUMS.minisig" "$1/SHA256SUMS" >/dev/null
    fi || die "the checksums of Hotaru $version are not signed by the release key. Nothing was installed."
    comment="$(sed -n 's/^trusted comment: //p' "$1/SHA256SUMS.minisig")"
    [ "$comment" = "hotaru $version" ] ||
        die "the checksums are signed for \"$comment\", not \"hotaru $version\". Nothing was installed."
}

# The expected checksum of the tarball, from the signed SHA256SUMS when it can be checked.
expected_sha256() { # DIR BUNDLE
    if [ -n "${HOTARU_SHA256:-}" ]; then
        printf '%s\n' "$HOTARU_SHA256"
        return 0
    fi
    sums="SHA256SUMS-$arch"
    if [ -n "$public_key" ] && { has minisign || has rsign; }; then
        fetch "$repo/releases/download/v$version/SHA256SUMS" "$1/SHA256SUMS" ||
            die "cannot download the checksums. Nothing was installed."
        fetch "$repo/releases/download/v$version/SHA256SUMS.minisig" "$1/SHA256SUMS.minisig" ||
            die "cannot download the signature. Nothing was installed."
        verify_signature "$1"
        sums="SHA256SUMS"
        say "Signature checked." >&2
    else
        if [ -z "$public_key" ]; then
            say "WARNING: this installer has no release key, so the download is only checked against" >&2
        else
            say "WARNING: install minisign or rsign to check the release's signature; the download is" >&2
        fi
        say "         the checksums published next to it, not against a signature." >&2
        fetch "$repo/releases/download/v$version/$sums" "$1/$sums" ||
            die "cannot download the checksums. Nothing was installed."
    fi
    awk -v name="$2.tar.gz" '$2 == name || $2 == "*" name { print $1 }' "$1/$sums"
}

# The Exec key of a desktop entry. Paths with characters that need escaping are refused.
desktop_exec() {
    case "$1" in
        *[\"\`\$\\%\&\|]*) die "cannot write a desktop entry for $1 (it contains \", \`, \$, \\, %, & or |)" ;;
        *[!A-Za-z0-9/._+-]*) printf '"%s"' "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}

# Other installers may have left an icon cache here, which hides icons it does not list.
refresh_icon_cache() {
    icon_dir="$data_dir/icons/hicolor"
    [ -f "$icon_dir/icon-theme.cache" ] || return 0
    for tool in gtk-update-icon-cache gtk4-update-icon-cache; do
        if has "$tool"; then
            "$tool" -q -f -t "$icon_dir" 2>/dev/null && return 0
        fi
    done
    rm -f -- "$icon_dir/icon-theme.cache"
}

refresh_desktop_entries() {
    if has update-desktop-database; then
        update-desktop-database -q "$data_dir/applications" 2>/dev/null || true
    fi
}

do_uninstall() {
    [ -e "$binary" ] || [ -e "$marker" ] || die "Hotaru is not installed in $bin_dir"
    rm -f -- "$binary" "$marker" \
        "$data_dir/applications/$app_id.desktop" \
        "$data_dir/metainfo/$app_id.metainfo.xml"
    for icon in $icon_files; do
        rm -f -- "$data_dir/icons/hicolor/$icon"
    done
    refresh_icon_cache
    refresh_desktop_entries
    rmdir -- "$data_dir/hotaru" 2>/dev/null || true
    say "Removed Hotaru. Your configuration in $config_dir/hotaru stays."
}

[ "$(uname -s)" = Linux ] || die "Hotaru runs on Linux only"

if [ "$uninstall" = 1 ]; then
    do_uninstall
    exit 0
fi

if [ -e /usr/bin/hotaru ]; then
    die "Hotaru is installed as a system package (/usr/bin/hotaru). Update it with your package manager, or remove the package before using this script."
fi

case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "there is no Hotaru build for $(uname -m), only for x86_64 and aarch64" ;;
esac

if [ -n "$from" ]; then
    [ -x "$from/hotaru" ] || die "$from has no hotaru binary. Nothing was installed."
    version="$("$from/hotaru" --version 2>/dev/null | awk '{ print $2 }')" || true
    [ -n "$version" ] || die "$from/hotaru does not run on this system. Nothing was installed."
elif [ -n "${HOTARU_VERSION:-}" ]; then
    version="${HOTARU_VERSION#v}"
    case "$version" in
        *[!0-9A-Za-z.+-]*) die "HOTARU_VERSION must look like 0.2.0" ;;
    esac
else
    version="$(latest_version)"
fi
previous="$(installed_version || true)"

if [ "$previous" = "$version" ] && [ "$force" != 1 ]; then
    say "Hotaru $version is already installed. Use --force to reinstall it."
    exit 0
fi

if [ -n "$from" ]; then
    src="$from"
    say "Installing Hotaru $version from $from"
else
    tmp="$(mktemp -d)"
    trap 'rm -rf -- "$tmp"' EXIT
    trap 'exit 130' INT TERM

    bundle="hotaru-$version-$arch-linux"
    say "Downloading Hotaru $version ($arch)"
    fetch "$repo/releases/download/v$version/$bundle.tar.gz" "$tmp/$bundle.tar.gz" ||
        die "cannot download Hotaru $version for $arch. Nothing was installed."
    expected="$(expected_sha256 "$tmp" "$bundle")"
    [ -n "$expected" ] || die "$bundle.tar.gz is missing from the checksums. Nothing was installed."
    [ "$(sha256 "$tmp/$bundle.tar.gz")" = "$expected" ] ||
        die "the download does not match its checksum. Nothing was installed."
    tar -xzf "$tmp/$bundle.tar.gz" -C "$tmp"
    src="$tmp/$bundle"
    [ -x "$src/hotaru" ] || die "the archive has no hotaru binary. Nothing was installed."
fi

# Written next to the old binary and renamed over it, so a running Hotaru keeps working.
mkdir -p "$bin_dir"
cp "$src/hotaru" "$bin_dir/.hotaru.new"
chmod 755 "$bin_dir/.hotaru.new"
mv -f "$bin_dir/.hotaru.new" "$binary"

# The desktop entry names the binary by full path, so it starts even when $bin_dir is not on
# the session's PATH.
exec_path="$(desktop_exec "$binary")"
mkdir -p "$data_dir/applications" "$data_dir/metainfo"
sed "s|^Exec=hotaru|Exec=$exec_path|" "$src/packaging/$app_id.desktop" \
    >"$data_dir/applications/$app_id.desktop"
cp "$src/packaging/$app_id.metainfo.xml" "$data_dir/metainfo/"
for icon in $icon_files; do
    mkdir -p "$data_dir/icons/hicolor/${icon%/*}"
    cp "$src/packaging/icons/hicolor/$icon" "$data_dir/icons/hicolor/$icon"
done
refresh_icon_cache
refresh_desktop_entries

mkdir -p "${marker%/*}"
printf 'method=script\nversion=%s\n' "$version" >"$marker"

if [ -n "$previous" ]; then
    say ""
    if [ "$previous" = "$version" ]; then
        say "Reinstalled Hotaru $version."
    else
        say "Updated Hotaru $previous → $version."
    fi
    exit 0
fi

say ""
say "Installed Hotaru $version to $binary."
case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) say "Add $bin_dir to your PATH to run \`hotaru\` from a shell." ;;
esac
