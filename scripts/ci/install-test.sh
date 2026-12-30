#!/usr/bin/env bash
# Install a release file in a fresh container (or a throwaway CI runner), check it, remove it and
# check that nothing is left. As root; CI only - it changes the system it runs on.
#
# Usage: scripts/ci/install-test.sh deb|rpm|tar FILE VERSION
set -euo pipefail
KIND="${1:?usage: install-test.sh deb|rpm|tar FILE VERSION}"
FILE="$(readlink -f "${2:?file}")"
VERSION="${3:?version}"
[ "${CI:-}" = true ] || { echo "refused: this changes the system; CI only (CI=true)" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; exit 1; }
work="$(mktemp -d)"

# the files below these folders, to see that removing leaves none behind
files() { find /usr/bin /usr/libexec /usr/share /usr/lib/systemd /etc/apparmor.d /var/lib/axross-wifi /var/lib/axross-wifi-install -name '*axross*' 2>/dev/null | sort; }

check_installed() {
    for p in axross-wifi axross-wifi-manager; do
        [ "$($p --self-test)" = "$p $VERSION ok" ] || fail "$p --self-test"
        [ "$($p --version)" = "$p $VERSION" ] || fail "$p --version"
    done
    [ "$(/usr/libexec/axross-wifi-helper --self-test)" = "axross-wifi-helper $VERSION ok" ] || fail "helper --self-test"
    for f in /usr/lib/systemd/system/axross-wifi-helper.service /usr/share/dbus-1/system.d/io.github.c0decave.AxrossWifi1.conf \
        /usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy \
        /usr/share/applications/io.github.c0decave.axross-wifi-manager.desktop \
        /usr/share/icons/hicolor/128x128/apps/io.github.c0decave.axross-wifi-manager.png; do
        [ -f "$f" ] || fail "missing $f"
    done
}

[ -z "$(files)" ] || fail "axross files before installing: $(files)"
case $KIND in
deb)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "$FILE" >/dev/null
    check_installed
    apt-get purge -y -qq axross-wifi-manager >/dev/null
    ;;
rpm)
    dnf install -y -q "$FILE"
    check_installed
    dnf remove -y -q axross-wifi-manager
    ;;
tar)
    tar -C "$work" -xzf "$FILE"
    dir="$work/axross-wifi-manager-$VERSION-linux-x86_64"
    "$dir/install.sh" --dry-run
    [ -z "$(files)" ] || fail "--dry-run wrote files"
    "$dir/install.sh" --yes
    check_installed
    [ -f /usr/share/man/man1/axross-wifi.1.gz ] || fail "no man page" # (package installs in containers skip these)
    "$dir/install.sh" --yes # again: an upgrade over itself
    /usr/share/axross-wifi-manager/uninstall.sh --yes --purge
    ;;
*) fail "unknown kind $KIND" ;;
esac
[ -z "$(files)" ] || fail "left behind: $(files)"
echo "install test ok: $KIND $VERSION"
