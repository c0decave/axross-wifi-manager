#!/usr/bin/env bash
# On a throwaway runner with a real systemd, the .deb installed: the helper starts in its sandbox,
# a killed helper keeps its journal folder for the next start, removing the package stops it.
# No profile is applied: no radio, route or firewall rule is touched.
#
# Usage: sudo CI=true scripts/ci/systemd-test.sh FILE.deb
set -euo pipefail
FILE="$(readlink -f "${1:?usage: systemd-test.sh FILE.deb}")"
[ "${CI:-}" = true ] || { echo "refused: CI only (CI=true)" >&2; exit 2; }
fail() { echo "FAIL: $*" >&2; journalctl -u axross-wifi-helper --no-pager | tail -n 40; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq "$FILE" >/dev/null
systemd-analyze verify /usr/lib/systemd/system/axross-wifi-helper.service /usr/lib/systemd/system/axross-wifi-autostart.service
systemctl start axross-wifi-helper.service || fail "the helper does not start"
systemctl is-active --quiet axross-wifi-helper.service || fail "not active"
echo keep > /run/axross-wifi/ci-marker
systemctl kill --signal=KILL axross-wifi-helper.service
for _ in $(seq 1 30); do
    sleep 1
    [ "$(systemctl show -p NRestarts --value axross-wifi-helper.service)" -ge 1 ] &&
        systemctl is-active --quiet axross-wifi-helper.service && break
done
systemctl is-active --quiet axross-wifi-helper.service || fail "not restarted after a kill"
[ -f /run/axross-wifi/ci-marker ] || fail "the journal folder was removed when the helper was killed"
# the marker of a running boot profile: a restart keeps it (and the new helper tries the restore),
# a stop removes it
touch /run/axross-wifi/boot-up
systemctl restart axross-wifi-helper.service
sleep 2
journalctl -u axross-wifi-helper --no-pager | grep -q 'boot profile was not restored' || fail "a restart did not try the restore"
touch /run/axross-wifi/boot-up
systemctl stop axross-wifi-helper.service
[ ! -e /run/axross-wifi/boot-up ] || fail "a stop kept the marker"
systemctl start axross-wifi-helper.service || fail "the helper does not start again"
apt-get purge -y -qq axross-wifi-manager >/dev/null
! systemctl is-active --quiet axross-wifi-helper.service || fail "still running after the removal"
[ ! -e /usr/libexec/axross-wifi-helper ] || fail "helper still there"
echo "systemd test ok"
