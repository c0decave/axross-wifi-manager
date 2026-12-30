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

# NetworkManager's part failed: its log too
nm_fail() {
  echo "---- NetworkManager"
  sudo journalctl -u NetworkManager --no-pager | tail -n 60 || true
  nmcli device status 2>&1 || true
  fail "$@"
}

# our interfaces, our table (captured first: `cmd | grep -q` under
# pipefail can fail by SIGPIPE, and a failing cmd would read as "none")
axw_links() {
  local l
  l="$(ip -br link)" || fail "ip link"
  grep '^axw' <<<"$l" || true
}
axw_table() {
  local t
  t="$(sudo nft list tables)" || fail "nft list tables"
  grep axross_wifi <<<"$t" || true
}

echo "== install"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq polkitd > /dev/null
sudo dist/install.sh --yes "$T"
sudo systemctl restart polkit
# (review 3, CI-H2: a confined dnsmasq must have our paths)
if command -v aa-status > /dev/null; then
  sudo aa-status 2>&1 | grep -i dnsmasq || echo "AppArmor: dnsmasq is not confined"
  sudo cat /etc/apparmor.d/local/usr.sbin.dnsmasq 2>/dev/null || true
else
  echo "AppArmor: no aa-status"
fi

echo "== a profile, as the user (secrets in the file)"
export XDG_CONFIG_HOME="$W/user"
export AXW_SECRETS=file
# (the checks below look for the English texts; without it the CLI speaks German here)
export AXROSS_LANG=en
"$AXW" profile new dbus
"$AXW" radio add dbus r1 --phy phy0 --channel 6
"$AXW" zone add dbus lan
"$AXW" net add dbus open --role ap --radio r1 --ssid axw-dbus --zone lan
"$AXW" profile check dbus

echo "== polkit refuses a user without an active session"
if "$AXW" up dbus --yes > "$W/denied.txt" 2>&1; then fail "applied without polkit's yes"; fi
cat "$W/denied.txt"
grep -qi 'not authorized\|AccessDenied' "$W/denied.txt" || fail "not refused by polkit"
[ -z "$(axw_links)" ] || fail "something was made although refused"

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
# phy3 is not ours and has no interface up: the helper refuses to make one
SCANIF="$(iw dev | awk '/phy#3$/ {f=1; next} /phy#/ {f=0} f && /Interface/ {print $2; exit}')"
[ -n "$SCANIF" ] || fail "no interface of phy3"
sudo ip link set "$SCANIF" down
scan="$("$AXW" scan phy3 --json 2>&1 || true)"
echo "$scan" | head -n 5
grep -q 'not ours\|nothing is created' <<<"$scan" || fail "the scan of a card that is not ours, with no interface up, was not refused"
# the same card with its station interface up (as a manager would have
# it): a real survey, through that interface, that sees our AP on 2437 MHz
sudo ip link set "$SCANIF" up
sleep 11  # (one scan per user every 10 s)
scan="$("$AXW" scan phy3 --json 2>&1 || true)"
sudo ip link set "$SCANIF" down
python3 -I -c '
import json, sys
d = json.loads(sys.argv[1])
ch = d["survey"]["channels"]
assert ch, "no channels"
c6 = [c for c in ch if c["freq_mhz"] == 2437]
assert c6 and c6[0]["networks"] >= 1, "our AP on 2437 MHz was not seen"
print(len(ch), "channels surveyed;", c6[0]["networks"], "network(s) on 2437 MHz")
' "$scan" || { echo "$scan" | head -n 40; fail "no real survey"; }
"$AXW" down || fail "down"
[ -z "$(axw_links)" ] || fail "interfaces left"
[ -z "$(axw_table)" ] || fail "table left"

echo "== revert on request: back to nothing"
"$AXW" up dbus < /dev/null || fail "up (no answer: reverted)"
sleep 2
[ -z "$(axw_links)" ] || fail "the reverted change is still there"
[ -z "$(axw_table)" ] || fail "the reverted table is still there"

echo "== a Wi-Fi uplink through the real unit (dhcpcd in the sandbox), TunnelVision routes ignored"
# (leases of the scenarios' runs: review 3, F9)
sudo sh -c 'rm -f /var/lib/dhcpcd/axw*.lease*'
sudo ip netns add up
sudo iw phy phy1 set netns name up
UPIF="$(sudo ip netns exec up iw dev | awk '/Interface/ {print $2; exit}')"
printf 'interface=%s\ndriver=nl80211\nssid=axw-upstream\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=upstream-pass-1\n' "$UPIF" > "$W/up.conf"
sudo ip netns exec up hostapd -B "$W/up.conf" > /dev/null
sudo ip netns exec up ip addr add 192.168.77.1/24 dev "$UPIF"
sudo ip netns exec up dnsmasq --interface="$UPIF" --bind-interfaces --dhcp-range=192.168.77.50,192.168.77.60,12h --port=0 \
  --dhcp-option-force=121,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1 \
  --dhcp-option-force=249,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1 \
  --pid-file="$W/up-dnsmasq.pid" --dhcp-leasefile="$W/up.leases"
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
if grep -qE '^(0\.0\.0\.0/1|128\.0\.0\.0/1)' <<<"$routes"; then fail "TunnelVision routes installed"; fi
"$AXW" down || fail "down"
sudo ip netns pids up | xargs -r sudo kill || true
sudo ip netns del up
sleep 2

echo "== takeover from NetworkManager and handback"
# NetworkManager only for the hwsim radios: the runner's own network stays
# with systemd-networkd
sudo mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=*,except:interface-name:wlan*\n' | sudo tee /etc/NetworkManager/conf.d/99-axw-ci.conf > /dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq network-manager > /dev/null || nm_fail "installing NetworkManager"
sudo systemctl restart NetworkManager || nm_fail "starting NetworkManager"
WL="$(ls /sys/class/ieee80211/phy0/device/net 2>/dev/null | head -n 1 || true)"
[ -z "$WL" ] && WL="$(iw dev | awk '/phy#0/ {f=1} f && /Interface/ {print $2; exit}')"
st=""
for _ in $(seq 1 30); do
  st="$(nmcli -g GENERAL.STATE device show "$WL" 2>&1 || true)"
  case "$st" in *unmanaged*|"") sleep 1 ;; *) break ;; esac
done
echo "NetworkManager on $WL: $st"
case "$st" in *unmanaged*|""|*rror*) nm_fail "NetworkManager does not manage $WL" ;; esac
"$AXW" up dbus --yes || nm_fail "up with NetworkManager"
st="$(nmcli -g GENERAL.STATE device show "$WL" 2>&1)" || nm_fail "nmcli while up: $st"
echo "while up: $st"
case "$st" in *unmanaged*) ;; *) nm_fail "not released from NetworkManager" ;; esac
"$AXW" down || nm_fail "down"
sleep 2
st="$(nmcli -g GENERAL.STATE device show "$WL" 2>&1)" || nm_fail "nmcli after down: $st"
echo "after down: $st"
case "$st" in *unmanaged*) nm_fail "not handed back to NetworkManager" ;; esac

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
