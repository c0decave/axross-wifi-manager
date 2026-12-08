#!/bin/bash
# The whole path as a user would take it (CI only): the helper installed
# with its D-Bus, polkit and systemd files, started on demand by D-Bus,
# polkit asked (a CI rule allows the runner user), the CLI as the user;
# then the takeover of a card from NetworkManager and its handback.
#
#   scripts/ci/hwsim-dbus.sh TARGET_DIR
set -euo pipefail
T="${1:?target dir}"
AXW="$(realpath "$T/axross-wifi")"
ME="$(id -un)"

fail() { echo "FAILED: $*"; sudo journalctl -u axross-wifi-helper --no-pager | tail -n 120 || true; exit 1; }

echo "== install"
sudo dist/install.sh "$T"
sudo mkdir -p /etc/polkit-1/rules.d
sudo tee /etc/polkit-1/rules.d/49-axross-wifi-ci.rules > /dev/null <<RULE
// CI only: the runner may use axross-wifi-manager's helper without a password
polkit.addRule(function(action, subject) {
  if (action.id.indexOf("io.github.c0decave.axross-wifi.") == 0 && subject.user == "$ME") {
    return polkit.Result.YES;
  }
});
RULE
sudo systemctl restart polkit || true

echo "== a profile, as the user"
export XDG_CONFIG_HOME="$RUNNER_TEMP/axw-user"
rm -rf "$XDG_CONFIG_HOME"
"$AXW" profile new dbus
"$AXW" radio add dbus r1 --phy phy0 --channel 6
"$AXW" zone add dbus lan
"$AXW" net add dbus open --role ap --radio r1 --ssid axw-dbus --zone lan
"$AXW" profile check dbus

echo "== up through D-Bus (activation, polkit), confirmed at once"
"$AXW" up dbus --yes || fail "up"
"$AXW" status | tee "$RUNNER_TEMP/status.txt"
grep -q 'profile dbus' "$RUNNER_TEMP/status.txt" || fail "status"
"$AXW" status --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d["pending_confirmation"] is None else 1)' || fail "still pending after --yes"
"$AXW" log | grep -q 'applying profile dbus' || fail "log"
"$AXW" fw show --json | python3 -I -c 'import json,sys; json.load(sys.stdin)'
"$AXW" scan phy3 --json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d["survey"]["channels"]), "channels")'
"$AXW" down || fail "down"
ip -br link | grep -q '^axw' && fail "interfaces left"
sudo nft list tables | grep -q axross_wifi && fail "table left"

echo "== takeover from NetworkManager and handback"
# NetworkManager only for the hwsim radios: the runner's own network stays
# with systemd-networkd
sudo mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=*,except:interface-name:wlan*\n' | sudo tee /etc/NetworkManager/conf.d/99-axw-ci.conf > /dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq network-manager > /dev/null
sudo systemctl restart NetworkManager
WL="$(ls /sys/class/ieee80211/phy0/device/net 2>/dev/null | head -n 1 || true)"
[ -z "$WL" ] && WL="$(iw dev | awk -v p=phy#0 '$0 ~ p {f=1} f && /Interface/ {print $2; exit}')"
for _ in $(seq 1 30); do
  st="$(nmcli -g GENERAL.STATE device show "$WL" 2>/dev/null || true)"
  case "$st" in *unmanaged*|"") sleep 1 ;; *) break ;; esac
done
echo "NetworkManager on $WL: $st"
case "$st" in *unmanaged*|"") fail "NetworkManager does not manage $WL" ;; esac
"$AXW" up dbus --yes || fail "up with NetworkManager"
st="$(nmcli -g GENERAL.STATE device show "$WL")"
echo "while up: $st"
case "$st" in *unmanaged*) ;; *) fail "not released from NetworkManager" ;; esac
"$AXW" down || fail "down"
sleep 2
st="$(nmcli -g GENERAL.STATE device show "$WL")"
echo "after down: $st"
case "$st" in *unmanaged*) fail "not handed back to NetworkManager" ;; esac
echo "all D-Bus scenarios passed"
