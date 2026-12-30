#!/bin/sh
# apparmor.sh add|remove: where the distribution confines dnsmasq (Ubuntu's
# usr.sbin.dnsmasq), its profile must let our instances use their files below
# /run/axross-wifi. Our rules go into a file of our own, included from the
# profile's local override; the profile is reloaded only when it is loaded (one
# an admin disabled stays disabled). `remove` takes both out again.
# AXW_DESTDIR: a prefix for the tests (nothing is reloaded then).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
D=${AXW_DESTDIR:-}
# shellcheck source=i18n.sh
. "$HERE/i18n.sh"
AA=$D/etc/apparmor.d
RULES=$HERE/apparmor.rules
[ -f "$RULES" ] || RULES=$HERE/apparmor/usr.sbin.dnsmasq.axross-wifi
OURS=$AA/local/usr.sbin.dnsmasq.d/axross-wifi
AA_LOCAL=$AA/local/usr.sbin.dnsmasq
AA_LINE="include if exists <local/usr.sbin.dnsmasq.d/axross-wifi>"

reload() {
  [ -z "$D" ] || return 0
  grep -qE '^(/usr/s?bin/)?dnsmasq \(' /sys/kernel/security/apparmor/profiles 2>/dev/null || return 0
  command -v apparmor_parser >/dev/null 2>&1 || { msg aa_reload /etc/apparmor.d/usr.sbin.dnsmasq; return 0; }
  apparmor_parser -r "$AA/usr.sbin.dnsmasq"
}

drop_line() {
  [ -f "$AA_LOCAL" ] || return 0
  grep -vxF "$AA_LINE" "$AA_LOCAL" > "$AA_LOCAL.axw-tmp" || true
  cat "$AA_LOCAL.axw-tmp" > "$AA_LOCAL"
  rm -f "$AA_LOCAL.axw-tmp"
}

case ${1:-} in
  add)
    [ -f "$AA/usr.sbin.dnsmasq" ] || exit 0
    if ! grep -q 'local/usr.sbin.dnsmasq>' "$AA/usr.sbin.dnsmasq"; then
      msg aa_no_override "$AA/usr.sbin.dnsmasq"
      exit 0
    fi
    install -D -m 0644 "$RULES" "$OURS"
    [ -f "$AA_LOCAL" ] || : > "$AA_LOCAL"
    added=0
    if ! grep -qxF "$AA_LINE" "$AA_LOCAL"; then
      printf '%s\n' "$AA_LINE" >> "$AA_LOCAL"
      added=1
    fi
    if ! reload; then
      if [ "$added" = 1 ]; then
        drop_line
        msg aa_failed "$AA_LOCAL"
      else
        msg aa_reload /etc/apparmor.d/usr.sbin.dnsmasq
      fi
    fi ;;
  remove)
    [ -f "$OURS" ] || exit 0
    drop_line
    rm -f "$OURS"
    rmdir "$AA/local/usr.sbin.dnsmasq.d" 2>/dev/null || true
    reload || msg aa_reload /etc/apparmor.d/usr.sbin.dnsmasq ;;
  *) echo "usage: apparmor.sh add|remove" >&2; exit 2 ;;
esac
