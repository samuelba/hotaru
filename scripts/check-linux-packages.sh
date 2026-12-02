#!/usr/bin/env bash
# Checks that the .deb and .rpm files in a directory (default dist) install Hotaru the way
# upgrades, the package managers and pinging need it:
#
#   - the repository file and key are conffiles (deb) or %config(noreplace) (rpm), so an upgrade
#     keeps a user's `Enabled: no` or `enabled=0`
#   - both are mode 0644: apt reads the key as the unprivileged _apt user
#   - /usr/bin/hotaru gets CAP_NET_RAW: the rpm carries it as a file capability, the deb's
#     post-install script sets it, as dpkg cannot
#   - the rpm provides only hotaru
#
# Needs dpkg-deb and rpm.
set -euo pipefail

dir="${1:-dist}"

die() {
    printf 'check-linux-packages: %s\n' "$*" >&2
    exit 1
}

for tool in dpkg-deb rpm; do
    command -v "$tool" >/dev/null || die "needs $tool"
done
shopt -s nullglob
debs=("$dir"/*.deb)
rpms=("$dir"/*.rpm)
[[ ${#debs[@]} -gt 0 || ${#rpms[@]} -gt 0 ]] || die "no .deb or .rpm in $dir"

for deb in "${debs[@]}"; do
    conffiles="$(dpkg-deb --info "$deb" conffiles 2>/dev/null || true)"
    for path in /etc/apt/sources.list.d/hotaru.sources /etc/apt/keyrings/hotaru.asc; do
        grep -qxF -- "$path" <<<"$conffiles" || die "$deb: $path is not a conffile"
        mode="$(dpkg-deb --fsys-tarfile "$deb" | tar -tvf - ".$path" | cut -c1-10)"
        [[ "$mode" == -rw-r--r-- ]] || die "$deb: $path has mode $mode, not -rw-r--r--"
    done
    contents="$(dpkg-deb --fsys-tarfile "$deb" | tar -tf -)"
    grep -qxF ./usr/bin/hotaru <<<"$contents" || die "$deb has no /usr/bin/hotaru"
    postinst="$(dpkg-deb --info "$deb" postinst 2>/dev/null || true)"
    grep -qF 'setcap cap_net_raw+ep /usr/bin/hotaru' <<<"$postinst" ||
        die "$deb: the post-install script does not give /usr/bin/hotaru CAP_NET_RAW"
    grep -qE '(^|, )libcap2-bin(,|$)' <<<"$(dpkg-deb --field "$deb" Depends)" ||
        die "$deb does not depend on libcap2-bin, which has setcap"
    echo "$deb: ok"
done

for rpm in "${rpms[@]}"; do
    files="$(rpm -qp --qf '[%{FILEMODES:perms} %{FILEFLAGS:fflags} %{FILENAMES}\n]' "$rpm")"
    for path in /etc/yum.repos.d/hotaru.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-hotaru; do
        line="$(grep -F -- " $path" <<<"$files" || true)"
        [[ "$line" == "-rw-r--r-- cn $path" ]] ||
            die "$rpm: $path is \"$line\", not a 0644 %config(noreplace) file"
    done
    caps="$(rpm -qp --filecaps "$rpm" | awk '$1 == "/usr/bin/hotaru" { print $2 }')"
    [[ "$caps" == cap_net_raw=ep ]] ||
        die "$rpm: /usr/bin/hotaru has capabilities \"$caps\", not cap_net_raw=ep"
    unexpected="$(rpm -qp --provides "$rpm" | sed 's/ = .*//' |
        grep -vxE 'hotaru|hotaru\([a-z0-9_-]+\)|config\(hotaru\)' || true)"
    [[ -z "$unexpected" ]] || die "$rpm provides more than hotaru: $unexpected"
    echo "$rpm: ok"
done
