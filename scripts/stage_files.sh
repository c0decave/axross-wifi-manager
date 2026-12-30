#!/usr/bin/env bash
# Lay out an installation below ROOT, as the .deb, the .rpm and the release
# archive ship it (one list for all three).
#
# Usage: scripts/stage_files.sh BINDIR ROOT [THIRD_PARTY]
set -euo pipefail
umask 022
BIN="${1:?usage: stage_files.sh BINDIR ROOT [THIRD_PARTY]}"
ROOT="${2:?root}"
THIRD="${3:-}"
HERE="$(cd -- "$(dirname -- "$0")/.." && pwd)"
ID=io.github.c0decave.axross-wifi-manager
DIST="$HERE/dist"
put() { install -D -m "$1" -- "$2" "$ROOT$3"; }

put 0755 "$BIN/axross-wifi-helper" /usr/libexec/axross-wifi-helper
put 0755 "$BIN/axross-wifi" /usr/bin/axross-wifi
# (the window is optional for a source build on a server; the release's packers require it)
WINDOW=1
[ -f "$BIN/axross-wifi-manager" ] || WINDOW=0
if [ "$WINDOW" = 1 ]; then
    put 0755 "$BIN/axross-wifi-manager" /usr/bin/axross-wifi-manager
    put 0644 "$DIST/desktop/$ID.desktop" "/usr/share/applications/$ID.desktop"
    put 0644 "$DIST/metainfo/$ID.metainfo.xml" "/usr/share/metainfo/$ID.metainfo.xml"
    for png in "$DIST"/icons/hicolor/*/apps/*; do
        put 0644 "$png" "/usr/share/icons/${png#"$DIST/icons/"}"
    done
fi
put 0644 "$DIST/dbus/io.github.c0decave.AxrossWifi1.conf" /usr/share/dbus-1/system.d/io.github.c0decave.AxrossWifi1.conf
put 0644 "$DIST/dbus/io.github.c0decave.AxrossWifi1.service" /usr/share/dbus-1/system-services/io.github.c0decave.AxrossWifi1.service
put 0644 "$DIST/polkit/io.github.c0decave.axross-wifi.policy" /usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy
put 0644 "$DIST/systemd/axross-wifi-helper.service" /usr/lib/systemd/system/axross-wifi-helper.service
put 0644 "$DIST/systemd/axross-wifi-autostart.service" /usr/lib/systemd/system/axross-wifi-autostart.service
for page in "$DIST"/man/*.[18]; do
    name="${page##*/}"
    [ "$WINDOW" = 1 ] || [ "$name" != axross-wifi-manager.1 ] || continue
    dir="$ROOT/usr/share/man/man${name##*.}"
    mkdir -p -- "$dir"
    gzip -9nc < "$page" > "$dir/$name.gz"
done
put 0755 "$DIST/apparmor.sh" /usr/share/axross-wifi-manager/apparmor.sh
put 0644 "$DIST/apparmor/usr.sbin.dnsmasq.axross-wifi" /usr/share/axross-wifi-manager/apparmor.rules
put 0755 "$DIST/notice.sh" /usr/share/axross-wifi-manager/notice.sh
put 0755 "$DIST/uninstall.sh" /usr/share/axross-wifi-manager/uninstall.sh
put 0644 "$DIST/i18n.sh" /usr/share/axross-wifi-manager/i18n.sh
put 0644 "$HERE/LICENSE" /usr/share/doc/axross-wifi-manager/LICENSE
put 0644 "$HERE/README.md" /usr/share/doc/axross-wifi-manager/README.md
put 0644 "${THIRD:-$HERE/THIRD_PARTY_LICENSES.md}" /usr/share/doc/axross-wifi-manager/THIRD_PARTY_LICENSES.md
