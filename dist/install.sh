#!/bin/sh
# Install axross-wifi-manager from an unpacked release (or a checkout): the
# programs, the helper and its D-Bus, polkit and systemd files. Linux only.
#
#   sudo ./install.sh [--dry-run] [--yes]             (release archive)
#   sudo dist/install.sh [--dry-run] [--yes] [BINDIR] (checkout; default target/release)
#
# It lists every file first and asks. It never overwrites a file that a
# distribution package owns or that it did not write itself. What it writes is
# recorded in /var/lib/axross-wifi-install/manifest; uninstall.sh removes
# exactly that. Nothing is started and no network is touched.
# AXW_DESTDIR: a prefix for the tests (no root needed, no reloads).
set -eu
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=i18n.sh
. "$HERE/i18n.sh"
D=${AXW_DESTDIR:-}
STATE=$D/var/lib/axross-wifi-install
MANIFEST=$STATE/manifest

die() { msg "$@" >&2; msg nothing_changed >&2; exit 1; }
hash_of() { sha256sum "$1" | cut -d' ' -f1; }
# a path is in the manifest with this hash
recorded() { [ -f "$MANIFEST" ] && grep -qxF "$(hash_of "$2")  $1" "$MANIFEST"; }
package_owned() {
  if command -v dpkg >/dev/null 2>&1 && dpkg -S "$1" >/dev/null 2>&1; then return 0; fi
  if command -v rpm >/dev/null 2>&1 && rpm -qf "$1" >/dev/null 2>&1; then return 0; fi
  if command -v pacman >/dev/null 2>&1 && pacman -Qo "$1" >/dev/null 2>&1; then return 0; fi
  return 1
}

main() {
  dry=0; yes=0; bin=
  for a in "$@"; do
    case $a in
      --dry-run) dry=1 ;;
      --yes) yes=1 ;;
      -h|--help) msg usage_install; exit 0 ;;
      -*) msg usage_install >&2; exit 2 ;;
      *) bin=$a ;;
    esac
  done
  [ "$(uname -s)" = Linux ] || die linux
  [ -n "$D" ] || [ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || die need_root

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  if [ -d "$HERE/root" ]; then
    # the release archive installs what it holds, and runs nothing from outside itself
    [ -z "$bin" ] || { msg usage_install >&2; die nothing_changed; }
    stage=$HERE/root
  else
    [ -f "$HERE/../Cargo.toml" ] || die no_files "$HERE/root"
    bin=${bin:-target/release}
    [ -x "$bin/axross-wifi-helper" ] || die no_files "$bin"
    stage=$tmp/root
    "$HERE/../scripts/stage_files.sh" "$bin" "$stage" >/dev/null
  fi
  [ -f "$stage/usr/libexec/axross-wifi-helper" ] || die no_files "$stage"
  (cd "$stage" && find . -type f | sed 's|^\.||' | LC_ALL=C sort) > "$tmp/list"

  # every target is checked before the first one is written
  while IFS= read -r p; do
    t=$D$p
    [ -e "$t" ] || [ -L "$t" ] || continue
    if [ -L "$t" ] || [ ! -f "$t" ]; then die refuse_foreign "$p"; fi
    if package_owned "$p"; then die refuse_owned "$p"; fi
    recorded "$p" "$t" || [ "$(hash_of "$t")" = "$(hash_of "$stage$p")" ] || die refuse_foreign "$p"
  done < "$tmp/list"

  msg will_install
  sed 's/^/  /' "$tmp/list"
  msg also_install
  [ "$dry" = 0 ] || { msg nothing_changed; exit 0; }
  if [ "$yes" = 0 ]; then
    [ -t 0 ] || die no_tty
    msg ask | tr -d '\n'; printf ' '
    read -r answer || answer=
    case $answer in j|J|y|Y|t|T|s|S) ;; *) die nothing_changed ;; esac
  fi

  mkdir -p "$STATE"
  while IFS= read -r p; do
    t=$D$p
    mode=0644
    [ -x "$stage$p" ] && mode=0755
    # recorded before it is written, so that a half install can be removed
    printf '%s  %s\n' "$(hash_of "$stage$p")" "$p" >> "$MANIFEST"
    { mkdir -p "$(dirname "$t")" && cp "$stage$p" "$t.axw-new" && chmod "$mode" "$t.axw-new" && mv -f "$t.axw-new" "$t"; } ||
      { rm -f "$t.axw-new"; msg failed "$p" >&2; exit 1; }
  done < "$tmp/list"

  # files of an earlier version that are no longer shipped
  cut -c67- "$MANIFEST" | LC_ALL=C sort -u > "$tmp/old"
  : > "$tmp/new-manifest"
  while IFS= read -r p; do
    t=$D$p
    if grep -qxF "$p" "$tmp/list"; then
      printf '%s  %s\n' "$(hash_of "$t")" "$p" >> "$tmp/new-manifest"
    elif [ -f "$t" ] && [ ! -L "$t" ]; then
      if recorded "$p" "$t"; then rm -f "$t"; else msg kept_changed "$p"; fi
    fi
  done < "$tmp/old"
  cp "$tmp/new-manifest" "$MANIFEST"

  AXW_DESTDIR=$D "$D/usr/share/axross-wifi-manager/apparmor.sh" add
  if [ -z "$D" ] && [ -d /run/systemd/system ]; then
    if systemctl is-active --quiet axross-wifi-helper.service; then msg running; fi
    systemctl daemon-reload || true
    systemctl reload dbus.service 2>/dev/null || true
  fi
  missing=
  for p in hostapd wpa_supplicant dnsmasq dhcpcd nft udevadm; do
    PATH=$PATH:/usr/sbin:/sbin command -v "$p" >/dev/null 2>&1 || missing="$missing $p"
  done
  [ -z "$missing" ] || msg missing "$missing"
  AXW_DESTDIR=$D "$D/usr/share/axross-wifi-manager/notice.sh"
  msg installed /usr/share/axross-wifi-manager/uninstall.sh
}
main "$@"
exit 0
