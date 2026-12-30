#!/bin/sh
# Remove what install.sh wrote (its manifest), after stopping the helper, which
# hands the cards back and removes its interfaces, routes and firewall tables.
#
#   sudo /usr/share/axross-wifi-manager/uninstall.sh [--dry-run] [--yes] [--purge]
#
# --purge also removes /var/lib/axross-wifi (the autostart profile and its
# passwords). Your own profiles (~/.config/axross-wifi) are never touched.
# A file changed since it was installed is kept and named.
# AXW_DESTDIR: a prefix for the tests (no root needed, no systemctl).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=i18n.sh
. "$HERE/i18n.sh"
D=${AXW_DESTDIR:-}
STATE=$D/var/lib/axross-wifi-install
MANIFEST=$STATE/manifest
hash_of() { sha256sum "$1" | cut -d' ' -f1; }
die() { msg "$@" >&2; exit 1; }

main() {
  dry=0; yes=0; purge=0; ignore=0
  for a in "$@"; do
    case $a in
      --dry-run) dry=1 ;;
      --yes) yes=1 ;;
      --purge) purge=1 ;;
      --ignore-cleanup-errors) ignore=1 ;;
      -h|--help) msg usage_uninstall; exit 0 ;;
      *) msg usage_uninstall >&2; exit 2 ;;
    esac
  done
  [ -n "$D" ] || [ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || die need_root
  [ -f "$MANIFEST" ] || die no_manifest
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cut -c67- "$MANIFEST" | LC_ALL=C sort -u > "$tmp/list"

  msg will_remove
  sed 's/^/  /' "$tmp/list"
  [ "$dry" = 0 ] || { msg nothing_changed; exit 0; }
  if [ "$yes" = 0 ]; then
    [ -t 0 ] || die no_tty
    msg ask | tr -d '\n'; printf ' '
    read -r answer || answer=
    case $answer in j|J|y|Y|t|T|s|S) ;; *) die nothing_changed ;; esac
  fi

  # a helper that starts later (an installation again) brings nothing back
  rm -f "$D/run/axross-wifi/boot-up"
  if [ -z "$D" ] && [ -d /run/systemd/system ]; then
    systemctl disable axross-wifi-autostart.service 2>/dev/null || true
    systemctl stop axross-wifi-autostart.service 2>/dev/null || true
    systemctl stop axross-wifi-helper.service 2>/dev/null || true
    if systemctl is-active --quiet axross-wifi-helper.service; then die stop_failed; fi
    # what a crashed run left behind (only with our own, unchanged helper)
    h=/usr/libexec/axross-wifi-helper
    if [ -x "$h" ] && [ -d /run/axross-wifi ] && grep -qxF "$(hash_of "$h")  $h" "$MANIFEST"; then
      "$h" --cleanup || [ "$ignore" = 1 ] || die cleanup_failed
    fi
  fi
  aa=$D/usr/share/axross-wifi-manager/apparmor.sh
  [ ! -x "$aa" ] || AXW_DESTDIR=$D "$aa" remove

  while IFS= read -r p; do
    t=$D$p
    [ -e "$t" ] || [ -L "$t" ] || continue
    if [ -f "$t" ] && [ ! -L "$t" ] && grep -qxF "$(hash_of "$t")  $p" "$MANIFEST"; then
      rm -f "$t"
    else
      msg kept_changed "$p"
    fi
  done < "$tmp/list"
  rm -f "$MANIFEST"
  rmdir "$STATE" "$D/usr/share/axross-wifi-manager" "$D/usr/share/doc/axross-wifi-manager" 2>/dev/null || true
  if [ -z "$D" ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl reload dbus.service 2>/dev/null || true
  fi
  if [ -d "$D/var/lib/axross-wifi" ]; then
    if [ "$purge" = 1 ]; then rm -rf "$D/var/lib/axross-wifi"; else msg kept_state /var/lib/axross-wifi; fi
  fi
  [ ! -f "$D/var/lib/axross-wifi/autostart.toml" ] || msg autostart_off
  msg user_files
  msg removed
}
main "$@"
exit 0
