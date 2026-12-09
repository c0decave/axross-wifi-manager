#!/bin/sh
# AppArmor and dnsmasq (CI): say whether dnsmasq is confined, and if its
# profile is loaded, allow our paths (the product snippet) and, in CI only,
# the fixtures' folder below $RUNNER_TEMP.
#   scripts/ci/apparmor-dnsmasq.sh
set -eu
PROFILE=/etc/apparmor.d/usr.sbin.dnsmasq
if command -v aa-status > /dev/null; then
  sudo aa-status 2>&1 | head -n 5 || true
  if sudo aa-status 2>/dev/null | grep -q dnsmasq; then
    echo "AppArmor confines dnsmasq"
  else
    echo "AppArmor does not confine dnsmasq"
  fi
else
  echo "no aa-status: AppArmor is not in use"
fi
if [ ! -f "$PROFILE" ]; then
  echo "no $PROFILE: nothing to add"
  exit 0
fi
sudo mkdir -p /etc/apparmor.d/local
LOCAL=/etc/apparmor.d/local/usr.sbin.dnsmasq
sudo touch "$LOCAL"
sudo sh -c "cat '$(dirname "$0")/../../dist/apparmor/usr.sbin.dnsmasq.axross-wifi' >> '$LOCAL'"
if [ -n "${RUNNER_TEMP:-}" ]; then
  printf '# CI only: the fixtures dnsmasq\n%s/ r,\n%s/** rw,\n' "$RUNNER_TEMP" "$RUNNER_TEMP" | sudo tee -a "$LOCAL" > /dev/null
fi
grep -q 'include <local/usr.sbin.dnsmasq>\|include if exists <local/usr.sbin.dnsmasq>' "$PROFILE" \
  || echo "warning: $PROFILE does not include local/usr.sbin.dnsmasq: our rules are not used"
sudo apparmor_parser -r "$PROFILE"
echo "dnsmasq's profile reloaded with our paths"
