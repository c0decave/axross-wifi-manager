#!/bin/sh
# AppArmor and dnsmasq (CI; review 3, CI-H2). Says whether dnsmasq is
# confined; where the distribution's dnsmasq profile is loaded (Ubuntu's
# usr.sbin.dnsmasq), adds to its local override what dist/install.sh adds
# for users (our paths below /run/axross-wifi) and, in CI only, the
# fixtures' folders (their dnsmasq keeps pid and lease files there), then
# reloads the profile.
#   scripts/ci/apparmor-dnsmasq.sh
set -eu
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
AA=/etc/apparmor.d
PROFILE="$AA/usr.sbin.dnsmasq"
LOCAL="$AA/local/usr.sbin.dnsmasq"
BASE="${RUNNER_TEMP:-/tmp}"

echo "== AppArmor and dnsmasq"
if command -v aa-status > /dev/null; then
  if sudo aa-status 2>/dev/null | grep -i dnsmasq; then
    echo "AppArmor confines dnsmasq"
  else
    echo "AppArmor does not list dnsmasq"
  fi
else
  echo "no aa-status: AppArmor is not in use here"
fi
if [ ! -f "$PROFILE" ]; then
  echo "no $PROFILE: nothing to add"
  exit 0
fi
# the profile's name: "dnsmasq" or its path, by version
if ! sudo grep -qE '^(/usr/s?bin/)?dnsmasq \(' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
  echo "$PROFILE is not loaded: nothing to reload"
  exit 0
fi
if ! grep -q 'local/usr.sbin.dnsmasq>' "$PROFILE"; then
  echo "$PROFILE has no local override: our rules cannot be added; every DHCP scenario will fail"
  exit 1
fi

sudo install -D -m 0644 "$HERE/dist/apparmor/usr.sbin.dnsmasq.axross-wifi" "$AA/local/usr.sbin.dnsmasq.d/axross-wifi"
printf '# CI only: the fixtures dnsmasq of scripts/ci/ keeps pid and lease files here\n"%s/axw-ci/" r,\n"%s/axw-ci/**" rwk,\n"%s/axw-dbus/" r,\n"%s/axw-dbus/**" rwk,\n' \
  "$BASE" "$BASE" "$BASE" "$BASE" | sudo tee "$AA/local/usr.sbin.dnsmasq.d/axross-wifi-ci" > /dev/null
sudo touch "$LOCAL"
for f in axross-wifi axross-wifi-ci; do
  line="include if exists <local/usr.sbin.dnsmasq.d/$f>"
  sudo grep -qxF "$line" "$LOCAL" || printf '%s\n' "$line" | sudo tee -a "$LOCAL" > /dev/null
done
echo "---- $LOCAL"
sudo cat "$LOCAL"
sudo cat "$AA/local/usr.sbin.dnsmasq.d/axross-wifi" "$AA/local/usr.sbin.dnsmasq.d/axross-wifi-ci"
sudo apparmor_parser -r "$PROFILE"
echo "dnsmasq's profile reloaded with our paths"
sudo aa-status 2>/dev/null | grep -i dnsmasq || true
