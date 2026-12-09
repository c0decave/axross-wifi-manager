#!/bin/bash
# The whole path as a user takes it (CI only): the helper installed with its
# D-Bus, polkit and systemd files, started on demand by D-Bus, polkit asked
# (first refused, then a CI rule allows the runner user), the CLI as the
# user; a Wi-Fi uplink through dhcpcd inside the shipped systemd sandbox; a
# change reverted on request; a card taken from NetworkManager and handed
# back; secrets in a keyring (Secret Service).
#
#   scripts/ci/hwsim-dbus.sh TARGET_DIR
set -euo pipefail
shopt -s inherit_errexit
T="${1:?target dir}"
AXW="$(realpath "$T/axross-wifi")"
ME="$(id -un)"
W="${RUNNER_TEMP:-/tmp}/axw-dbus"
rm -rf "$W"
mkdir -p "$W"

fail() {
  echo "FAILED: $*"
  sudo journalctl -u axross-wifi-helper --no-pager | tail -n 150 || true
  exit 1
}

echo "== install"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq polkitd > /dev/null
sudo dist/install.sh "$T"
sudo systemctl restart polkit

echo "== a profile, as the user (secrets in the file)"
export XDG_CONFIG_HOME="$W/user"
export AXW_SECRETS=file
"$AXW" profile new dbus
"$AXW" radio add dbus r1 --phy phy0 --channel 6
"$AXW" zone add dbus lan
"$AXW" net add dbus open --role ap --radio r1 --ssid axw-dbus --zone lan
"$AXW" profile check dbus

echo "== polkit refuses a user without an active session"
if "$AXW" up dbus --yes > "$W/denied.txt" 2>&1; then fail "applied without polkit's yes"; fi
cat "$W/denied.txt"
grep -qi 'not authorized\|AccessDenied' "$W/denied.txt" || fail "not refused by polkit"
ip -br link | grep -q '^axw' && fail "something was made although refused"

echo "== the CI rule: the runner may"
sudo mkdir -p /etc/polkit-1/rules.d
sudo tee /etc/polkit-1/rules.d/49-axross-wifi-ci.rules > /dev/null <<RULE
// CI only: the runner may use axross-wifi-manager's helper without a password
polkit.addRule(function(action, subject) {
  if (action.id.indexOf("io.github.c0decave.axross-wifi.") == 0 && subject.user == "$ME") {
    return polkit.Result.YES;
  }
});
RULE
sudo systemctl restart polkit
sleep 1

echo "== up through D-Bus (activation, polkit), confirmed at once"
"$AXW" up dbus --yes || fail "up"
"$AXW" status | tee "$W/status.txt"
grep -q 'profile dbus' "$W/status.txt" || fail "status"
st="$("$AXW" status --json)"
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d["pending_confirmation"] is None and d["confirmed"] == "dbus" else 1)' "$st" || fail "not confirmed after --yes"
"$AXW" log > "$W/log.txt"
grep -q 'applying profile dbus' "$W/log.txt" || fail "log"
fw="$("$AXW" fw show --json)"
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["nftables"]' "$fw" || fail "fw show"
scan="$("$AXW" scan phy3 --json 2>&1 || true)"
echo "$scan" | head -n 5
# phy3 is not ours and has no interface up: the helper refuses to make one
grep -q 'not ours\|nothing is created' <<<"$scan" || fail "scan of a card that is not ours was not refused"
# a card that is ours (in the running profile, no AP of ours on it): a
# real survey
"$AXW" radio add dbus r2 --phy phy4
"$AXW" zone add dbus probe-wan --uplink
"$AXW" net add dbus probe --role station --radio r2 --ssid axw-nowhere --zone probe-wan --client none
"$AXW" up dbus --yes || fail "up with a second radio"
sleep 11  # (one scan per user every 10 s)
scan="$("$AXW" scan phy4 --json 2>&1 || true)"
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["survey"]["channels"]' "$scan" || { echo "$scan"; fail "no survey of our own radio"; }
"$AXW" net rm dbus probe
"$AXW" zone rm dbus probe-wan
"$AXW" radio rm dbus r2
"$AXW" down || fail "down"
ip -br link | grep -q '^axw' && fail "interfaces left"
sudo nft list tables | grep -q axross_wifi && fail "table left"

echo "== revert on request: back to nothing"
"$AXW" up dbus < /dev/null || fail "up (no answer: reverted)"
sleep 2
ip -br link | grep -q '^axw' && fail "the reverted change is still there"
sudo nft list tables | grep -q axross_wifi && fail "the reverted table is still there"

echo "== a Wi-Fi uplink through the real unit (dhcpcd in the sandbox), TunnelVision routes ignored"
sudo ip netns add up
sudo iw phy phy1 set netns name up
UPIF="$(sudo ip netns exec up iw dev | awk '/Interface/ {print $2; exit}')"
printf 'interface=%s\ndriver=nl80211\nssid=axw-upstream\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=upstream-pass-1\n' "$UPIF" > "$W/up.conf"
sudo ip netns exec up hostapd -B "$W/up.conf" > /dev/null
sudo ip netns exec up ip addr add 192.168.77.1/24 dev "$UPIF"
sudo ip netns exec up dnsmasq --interface="$UPIF" --bind-interfaces --dhcp-range=192.168.77.50,192.168.77.60,12h --port=0 \
  --dhcp-option=121,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1 --pid-file="$W/up-dnsmasq.pid" --dhcp-leasefile="$W/up.leases"
"$AXW" profile new sta
"$AXW" radio add sta r1 --phy phy0
"$AXW" zone add sta wan --uplink
"$AXW" net add sta uplink --role station --radio r1 --ssid axw-upstream --zone wan --security wpa2 --secret up-pw
printf 'upstream-pass-1\n' | "$AXW" secret set up-pw
"$AXW" up sta --yes || fail "station up"
for _ in $(seq 1 60); do
  ip -4 -br addr show axw0s0 2>/dev/null | grep -q 192.168.77. && break
  sleep 0.5
done
ip -4 -br addr show axw0s0 | grep -q 192.168.77. || fail "no DHCP lease for the station inside the unit"
routes="$(ip route show table main)"
grep -qE '^(0\.0\.0\.0/1|128\.0\.0\.0/1)' <<<"$routes" && fail "TunnelVision routes installed"
"$AXW" down || fail "down"
sudo ip netns pids up | xargs -r sudo kill || true
sudo ip netns del up
sleep 2

echo "== takeover from NetworkManager and handback"
# NetworkManager only for the hwsim radios: the runner's own network stays
# with systemd-networkd
sudo mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=*,except:interface-name:wlan*\n' | sudo tee /etc/NetworkManager/conf.d/99-axw-ci.conf > /dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq network-manager > /dev/null
sudo systemctl restart NetworkManager
WL="$(ls /sys/class/ieee80211/phy0/device/net 2>/dev/null | head -n 1 || true)"
[ -z "$WL" ] && WL="$(iw dev | awk '/phy#0/ {f=1} f && /Interface/ {print $2; exit}')"
st=""
for _ in $(seq 1 30); do
  st="$(nmcli -g GENERAL.STATE device show "$WL" 2>&1 || true)"
  case "$st" in *unmanaged*|"") sleep 1 ;; *) break ;; esac
done
echo "NetworkManager on $WL: $st"
case "$st" in *rror*) sudo journalctl -u NetworkManager --no-pager | tail -n 40 ;; esac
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

echo "== secrets in a keyring (Secret Service)"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gnome-keyring dbus-x11 > /dev/null
dbus-run-session -- bash -euo pipefail -c '
  printf "ci-keyring-password" | gnome-keyring-daemon --unlock --components=secrets > /dev/null
  export AXW_SECRETS=keyring
  export XDG_CONFIG_HOME="'"$W"'/keyring-user"
  printf "keyring passphrase 1\n" | "'"$AXW"'" secret set kx
  "'"$AXW"'" secret list > "$XDG_CONFIG_HOME.list"
  grep -qx kx "$XDG_CONFIG_HOME.list"
  [ ! -e "$XDG_CONFIG_HOME/axross-wifi/secrets.toml" ] || { echo "written to the file, not the keyring"; exit 1; }
  "'"$AXW"'" secret rm kx
  "'"$AXW"'" secret list > "$XDG_CONFIG_HOME.list"
  if grep -qx kx "$XDG_CONFIG_HOME.list"; then echo "kx is still there"; exit 1; fi
' || fail "keyring"
echo "all D-Bus scenarios passed"
