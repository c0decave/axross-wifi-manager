#!/bin/bash
# Real-radio scenarios on mac80211_hwsim (CI only: needs root through sudo,
# the hwsim module, hostapd, wpa_supplicant, dnsmasq, dhcpcd, nft, iw).
#
#   scripts/ci/hwsim-scenarios.sh TARGET_DIR [SCENARIO...]
#
# The helper runs through its test entry (--run-profile, no D-Bus); clients
# run in network namespaces with radios of their own. hwsim delivers frames
# between all its radios, whatever namespace they are in. Every scenario
# checks that the helper leaves nothing behind.
set -euo pipefail

T="${1:?target dir}"
shift
H="$(realpath "$T/axross-wifi-helper")"
W="${RUNNER_TEMP:-/tmp}/axw-ci"
rm -rf "$W"
mkdir -p "$W"
FAILED=0
CURRENT=""

log() { echo "== $*"; }

dump() {
  echo "---- helper log ($CURRENT)"
  sudo cat "$W/$CURRENT.log" 2>/dev/null | tail -n 120 || true
  echo "---- interfaces"
  ip -br link || true
  sudo nft list ruleset 2>/dev/null | head -n 80 || true
}

# start_helper NAME PROFILE SECRETS [--confirm]
start_helper() {
  CURRENT="$1"
  rm -f "$W/stop-$1" "$W/$1.out"
  sudo "$H" --run-profile "$2" "$3" --until "$W/stop-$1" ${4:-} > "$W/$1.out" 2> "$W/$1.log" &
  echo $! > "$W/$1.pid"
  for _ in $(seq 1 240); do
    if [ -s "$W/$1.out" ]; then break; fi
    sleep 0.5
  done
  if ! grep -q '"applied":true' "$W/$1.out" 2>/dev/null; then
    echo "the helper did not apply $1:"; cat "$W/$1.out" || true
    dump
    return 1
  fi
}

# stop_helper NAME: stop and check that nothing of ours is left
stop_helper() {
  touch "$W/stop-$1"
  local pid; pid="$(cat "$W/$1.pid")"
  for _ in $(seq 1 120); do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.5
  done
  if kill -0 "$pid" 2>/dev/null; then echo "the helper did not stop"; dump; return 1; fi
  if ip -br link | grep -q '^axw'; then echo "interfaces left:"; ip -br link | grep '^axw'; return 1; fi
  if sudo nft list tables | grep -q axross_wifi; then echo "the table is left"; return 1; fi
  if ip rule | grep -q 'lookup 310'; then echo "rules left"; ip rule; return 1; fi
  if ls /run/udev/rules.d/00-axross-wifi.rules 2>/dev/null; then echo "udev rule left"; return 1; fi
}

# client NS PHY CONF: move PHY into NS, connect with wpa_supplicant, get a
# DHCP lease; prints the client's interface
client() {
  local ns="$1" phy="$2" conf="$3"
  sudo ip netns add "$ns"
  sudo iw phy "$phy" set netns name "$ns"
  local ifc
  ifc="$(sudo ip netns exec "$ns" iw dev | awk '/Interface/ {print $2; exit}')"
  sudo ip netns exec "$ns" ip link set "$ifc" up
  sudo ip netns exec "$ns" ip link set lo up
  sudo mkdir -p "/run/axw-ci/$ns"
  sudo ip netns exec "$ns" wpa_supplicant -B -D nl80211 -i "$ifc" -c "$conf" -P "/run/axw-ci/$ns/wpa.pid" -f "$W/$ns-wpa.log"
  for _ in $(seq 1 60); do
    if sudo ip netns exec "$ns" wpa_cli -p "/run/axw-ci/$ns" -i "$ifc" status 2>/dev/null | grep -q 'wpa_state=COMPLETED'; then
      break
    fi
    sleep 0.5
  done
  if ! sudo ip netns exec "$ns" wpa_cli -p "/run/axw-ci/$ns" -i "$ifc" status | grep -q 'wpa_state=COMPLETED'; then
    echo "client $ns did not connect" >&2; tail -n 40 "$W/$ns-wpa.log" >&2 || true; dump >&2; return 1
  fi
  echo "$ifc"
}

dhcp() {
  local ns="$1" ifc="$2"
  sudo ip netns exec "$ns" dhcpcd -1 -4 -t 30 -C resolv.conf -C hostname -C wpa_supplicant "$ifc" >/dev/null
  sudo ip netns exec "$ns" ip -4 -br addr show "$ifc" | awk '{print $3}' | cut -d/ -f1
}

end_client() {
  local ns="$1"
  sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
  sleep 0.5
  sudo ip netns del "$ns" 2>/dev/null || true
  sudo rm -rf "/run/axw-ci/$ns"
  # the radios come back to the main namespace with the namespace's end
  sleep 1
}

wpa_conf() {
  local f="$W/$1.conf" ns="$2"
  shift 2
  {
    echo "ctrl_interface=/run/axw-ci/$ns"
    echo "network={"
    for l in "$@"; do echo "  $l"; done
    echo "}"
  } > "$f"
  echo "$f"
}

profile_head() {
  cat <<EOF
format = 1
name = "$1"
ula_prefix = "fd42:ac:1::/48"

[settings]
confirm_seconds = ${2:-30}

[[radio]]
id = "r1"
match = { phy = "phy0" }
channel = ${3:-1}
EOF
}

run() {
  local name="$1" rc
  shift
  log "scenario $name"
  # (a subshell with errexit of its own: a function called as an `if`
  # condition would run with errexit off)
  set +e
  ( set -e; "$@" )
  rc=$?
  set -e
  if [ "$rc" = 0 ]; then
    log "scenario $name: ok"
  else
    log "scenario $name: FAILED"
    FAILED=1
    # tidy up for the next one
    touch "$W/stop-$CURRENT" 2>/dev/null || true
    sleep 3
    for ns in $(ip netns list | awk '{print $1}'); do end_client "$ns"; done
    sudo "$H" --cleanup || true
  fi
}

# ---------------------------------------------------------------- scenarios

open_ap() {
  { profile_head open; cat <<'EOF'

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-open"
zone = "lan"

[[zone]]
id = "lan"
EOF
  } > "$W/open.toml"
  : > "$W/open.secrets.toml"
  start_helper open "$W/open.toml" "$W/open.secrets.toml"
  sudo nft list table inet axross_wifi > /dev/null
  local c ifc ip
  c="$(wpa_conf open-c cli1 'ssid="axw-open"' 'key_mgmt=NONE')"
  ifc="$(client cli1 phy1 "$c")"
  ip="$(dhcp cli1 "$ifc")"
  echo "client address: $ip"
  case "$ip" in 10.42.*) ;; *) echo "no lease from dnsmasq"; return 1 ;; esac
  sudo ip netns exec cli1 ping -c 2 -W 3 "${ip%.*}.1"
  end_client cli1
  stop_helper open
}

multi_ssid_isolation() {
  { profile_head multi; cat <<'EOF'

[[network]]
id = "a"
role = "ap"
radio = "r1"
ssid = "axw-a"
security = { mode = "wpa2", secret = "a-psk" }
zone = "za"

[[network]]
id = "b"
role = "ap"
radio = "r1"
ssid = "axw-b"
zone = "zb"

[[zone]]
id = "za"

[[zone]]
id = "zb"
EOF
  } > "$W/multi.toml"
  printf 'a-psk = "passphrase-a-123"\n' > "$W/multi.secrets.toml"
  start_helper multi "$W/multi.toml" "$W/multi.secrets.toml"
  local ca cb ia ib aa ab
  ca="$(wpa_conf multi-a cliA 'ssid="axw-a"' 'key_mgmt=WPA-PSK' 'psk="passphrase-a-123"')"
  cb="$(wpa_conf multi-b cliB 'ssid="axw-b"' 'key_mgmt=NONE')"
  ia="$(client cliA phy1 "$ca")"
  ib="$(client cliB phy2 "$cb")"
  aa="$(dhcp cliA "$ia")"
  ab="$(dhcp cliB "$ib")"
  echo "A $aa, B $ab"
  [ "${aa%.*}" != "${ab%.*}" ] || { echo "both in one subnet"; return 1; }
  sudo ip netns exec cliA ping -c 1 -W 3 "${aa%.*}.1"
  sudo ip netns exec cliB ping -c 1 -W 3 "${ab%.*}.1"
  if sudo ip netns exec cliA ping -c 2 -W 2 "$ab"; then echo "zones without a policy must not reach each other"; return 1; fi
  end_client cliA
  end_client cliB
  stop_helper multi
}

sae_and_transition() {
  { profile_head sae; cat <<'EOF'

[[network]]
id = "sae"
role = "ap"
radio = "r1"
ssid = "axw-sae"
security = { mode = "wpa3", secret = "sae-pw" }
zone = "lan"

[[network]]
id = "mixed"
role = "ap"
radio = "r1"
ssid = "axw-mixed"
security = { mode = "wpa2-wpa3", secret = "mixed-pw" }
zone = "lan"

[[zone]]
id = "lan"
EOF
  } > "$W/sae.toml"
  printf 'sae-pw = "sae password 1"\nmixed-pw = "mixed password 2"\n' > "$W/sae.secrets.toml"
  start_helper sae "$W/sae.toml" "$W/sae.secrets.toml"
  local c1 c2 c3 i1 i2 i3
  c1="$(wpa_conf sae-1 s1 'ssid="axw-sae"' 'key_mgmt=SAE' 'sae_password="sae password 1"' 'ieee80211w=2')"
  c2="$(wpa_conf sae-2 s2 'ssid="axw-mixed"' 'key_mgmt=WPA-PSK' 'psk="mixed password 2"')"
  c3="$(wpa_conf sae-3 s3 'ssid="axw-mixed"' 'key_mgmt=SAE' 'sae_password="mixed password 2"' 'ieee80211w=2')"
  i1="$(client s1 phy1 "$c1")"
  i2="$(client s2 phy2 "$c2")"
  i3="$(client s3 phy3 "$c3")"
  sudo ip netns exec s1 wpa_cli -p /run/axw-ci/s1 -i "$i1" status | grep -q 'key_mgmt=SAE'
  sudo ip netns exec s2 wpa_cli -p /run/axw-ci/s2 -i "$i2" status | grep -q 'key_mgmt=WPA2-PSK'
  sudo ip netns exec s3 wpa_cli -p /run/axw-ci/s3 -i "$i3" status | grep -q 'key_mgmt=SAE'
  dhcp s1 "$i1" >/dev/null
  end_client s1; end_client s2; end_client s3
  stop_helper sae
}

owe() {
  { profile_head owe; cat <<'EOF'

[[network]]
id = "owe"
role = "ap"
radio = "r1"
ssid = "axw-owe"
security = { mode = "owe" }
zone = "lan"

[[network]]
id = "cafe"
role = "ap"
radio = "r1"
ssid = "axw-cafe"
security = { mode = "owe-transition" }
zone = "lan"

[[zone]]
id = "lan"
EOF
  } > "$W/owe.toml"
  : > "$W/owe.secrets.toml"
  start_helper owe "$W/owe.toml" "$W/owe.secrets.toml"
  local c1 c2 i1 i2
  c1="$(wpa_conf owe-1 o1 'ssid="axw-owe"' 'key_mgmt=OWE' 'ieee80211w=2')"
  c2="$(wpa_conf owe-2 o2 'ssid="axw-cafe"' 'key_mgmt=OWE' 'ieee80211w=2')"
  i1="$(client o1 phy1 "$c1")"
  i2="$(client o2 phy2 "$c2")"
  sudo ip netns exec o1 wpa_cli -p /run/axw-ci/o1 -i "$i1" status | grep -q 'key_mgmt=OWE'
  sudo ip netns exec o2 wpa_cli -p /run/axw-ci/o2 -i "$i2" status | grep -q 'key_mgmt=OWE'
  dhcp o1 "$i1" >/dev/null
  end_client o1; end_client o2
  stop_helper owe
}

enterprise() {
  local d="$W/pki"
  mkdir -p "$d"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/ca.key" -out "$d/ca.pem" -days 2 -subj "/CN=axw test CA" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$d/srv.key" -out "$d/srv.csr" -subj "/CN=axw.test" 2>/dev/null
  openssl x509 -req -in "$d/srv.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial -out "$d/srv.pem" -days 2 2>/dev/null
  { profile_head ent; cat <<'EOF'

[[network]]
id = "corp"
role = "ap"
radio = "r1"
ssid = "axw-corp"
zone = "lan"
[network.security]
mode = "wpa2-enterprise"
[network.security.eap_server]
ca_cert = "ca"
server_cert = "srv-cert"
private_key = "srv-key"
users = [ { identity = "alice", method = "peap", secret = "alice-pw" } ]

[[zone]]
id = "lan"
EOF
  } > "$W/ent.toml"
  python3 -I - "$d" > "$W/ent.secrets.toml" <<'PY'
import sys, json
d = sys.argv[1]
def q(p): return json.dumps(open(p).read())
print("ca = " + q(d + "/ca.pem"))
print("srv-cert = " + q(d + "/srv.pem"))
print("srv-key = " + q(d + "/srv.key"))
print('alice-pw = "alice \\"pass\\" #1"')
PY
  start_helper ent "$W/ent.toml" "$W/ent.secrets.toml"
  local c i
  # (the password as hex: wpa_supplicant knows no escapes in quotes)
  local pwhex
  pwhex="$(printf '%s' 'alice "pass" #1' | od -An -tx1 | tr -d ' \n')"
  c="$(wpa_conf ent-1 e1 'ssid="axw-corp"' 'key_mgmt=WPA-EAP' 'eap=PEAP' 'identity="alice"' "password=$pwhex" 'phase2="auth=MSCHAPV2"' "ca_cert=\"$d/ca.pem\"")"
  i="$(client e1 phy1 "$c")"
  sudo ip netns exec e1 wpa_cli -p /run/axw-ci/e1 -i "$i" status | grep -q 'EAP state=SUCCESS\|key_mgmt=WPA2/IEEE 802.1X/EAP'
  end_client e1
  stop_helper ent
}

mesh() {
  { profile_head mesh 30 6; cat <<'EOF'

[[network]]
id = "mesh"
role = "mesh"
radio = "r1"
ssid = "axw-mesh"
zone = "lan"
dhcp = "none"
ipv4 = "10.42.99.0/24"
ipv6 = "off"

[[zone]]
id = "lan"
host_access = "all"
EOF
  } > "$W/mesh.toml"
  : > "$W/mesh.secrets.toml"
  start_helper mesh "$W/mesh.toml" "$W/mesh.secrets.toml"
  sudo ip netns add m1
  sudo iw phy phy1 set netns name m1
  sudo ip netns exec m1 iw phy phy1 interface add mesh1 type mp
  sudo ip netns exec m1 ip link set mesh1 up
  sudo ip netns exec m1 iw dev mesh1 mesh join axw-mesh freq 2437
  sudo ip netns exec m1 ip addr add 10.42.99.2/24 dev mesh1
  for _ in $(seq 1 30); do
    if sudo ip netns exec m1 ping -c 1 -W 1 10.42.99.1 >/dev/null 2>&1; then break; fi
    sleep 1
  done
  sudo ip netns exec m1 ping -c 2 -W 2 10.42.99.1
  end_client m1
  stop_helper mesh
}

ibss() {
  { profile_head ibss 30 11; cat <<'EOF'

[[network]]
id = "adhoc"
role = "ibss"
radio = "r1"
ssid = "axw-ibss"
zone = "lan"
dhcp = "none"
ipv4 = "10.42.98.0/24"
ipv6 = "off"

[[zone]]
id = "lan"
host_access = "all"
EOF
  } > "$W/ibss.toml"
  : > "$W/ibss.secrets.toml"
  start_helper ibss "$W/ibss.toml" "$W/ibss.secrets.toml"
  sudo ip netns add i1
  sudo iw phy phy1 set netns name i1
  local ifc
  ifc="$(sudo ip netns exec i1 iw dev | awk '/Interface/ {print $2; exit}')"
  sudo ip netns exec i1 iw dev "$ifc" set type ibss
  sudo ip netns exec i1 ip link set "$ifc" up
  sudo ip netns exec i1 iw dev "$ifc" ibss join axw-ibss 2462
  sudo ip netns exec i1 ip addr add 10.42.98.2/24 dev "$ifc"
  for _ in $(seq 1 30); do
    if sudo ip netns exec i1 ping -c 1 -W 1 10.42.98.1 >/dev/null 2>&1; then break; fi
    sleep 1
  done
  sudo ip netns exec i1 ping -c 2 -W 2 10.42.98.1
  end_client i1
  stop_helper ibss
}

nat_and_internet_only() {
  # an "internet": a namespace behind a veth, with 203.0.113.1 behind it
  sudo ip netns add inet
  sudo ip link add axwci-up type veth peer name axwci-in
  sudo ip link set axwci-in netns inet
  sudo ip addr add 198.51.100.1/24 dev axwci-up
  sudo ip link set axwci-up up
  sudo ip netns exec inet ip addr add 198.51.100.2/24 dev axwci-in
  sudo ip netns exec inet ip link set axwci-in up
  sudo ip netns exec inet ip link set lo up
  sudo ip netns exec inet ip addr add 203.0.113.1/32 dev lo
  sudo ip route add 203.0.113.0/24 via 198.51.100.2
  sudo nft list tables > "$W/tables-before"
  { profile_head nat; cat <<'EOF'

[[network]]
id = "guest"
role = "ap"
radio = "r1"
ssid = "axw-guest"
zone = "guest"

[[zone]]
id = "guest"

[[zone]]
id = "wan"
kind = "uplink"
interfaces = ["axwci-up"]

[[policy]]
from = "guest"
to = "wan"
action = "internet"
EOF
  } > "$W/nat.toml"
  : > "$W/nat.secrets.toml"
  start_helper nat "$W/nat.toml" "$W/nat.secrets.toml"
  sudo nft list tables | grep -v axross_wifi > "$W/tables-during"
  diff -u "$W/tables-before" "$W/tables-during"
  local c i ip
  c="$(wpa_conf nat-1 g1 'ssid="axw-guest"' 'key_mgmt=NONE')"
  i="$(client g1 phy1 "$c")"
  ip="$(dhcp g1 "$i")"
  # a listener that writes down who connected
  sudo ip netns exec inet python3 -I -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.1", 8080)); s.listen(1); s.settimeout(30)
c, a = s.accept(); open("'"$W"'/peer", "w").write(a[0])
' &
  sleep 1
  sudo ip netns exec g1 python3 -I -c 'import socket; socket.create_connection(("203.0.113.1", 8080), 10).close()'
  wait
  echo "the internet saw: $(cat "$W/peer")"
  [ "$(cat "$W/peer")" = "198.51.100.1" ] || { echo "not masqueraded"; return 1; }
  # internet only: the uplink's own subnet is private for guests
  if sudo ip netns exec g1 python3 -I -c 'import socket; socket.create_connection(("198.51.100.2", 22), 3)' 2>/dev/null; then
    echo "a guest reached the uplink's LAN"; return 1
  fi
  sudo nft list table inet axross_wifi | grep -q masquerade
  end_client g1
  stop_helper nat
  sudo nft list tables > "$W/tables-after"
  diff -u "$W/tables-before" "$W/tables-after"
  sudo ip route del 203.0.113.0/24 via 198.51.100.2 || true
  sudo ip link del axwci-up || true
  sudo ip netns del inet || true
}

revert_without_confirm() {
  { profile_head revert 10; cat <<'EOF'

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-revert"
zone = "lan"

[[zone]]
id = "lan"
EOF
  } > "$W/revert.toml"
  : > "$W/revert.secrets.toml"
  start_helper revert "$W/revert.toml" "$W/revert.secrets.toml" --confirm
  grep -q '"confirm":"c' "$W/revert.out"
  sudo nft list tables | grep -q axross_wifi
  sleep 13
  if sudo nft list tables | grep -q axross_wifi; then echo "not reverted after 10 s"; return 1; fi
  grep -q 'not confirmed in time' "$W/revert.log"
  stop_helper revert
}

station_uplink() {
  # an upstream AP of our own (plain hostapd + dnsmasq) in a namespace
  sudo ip netns add up
  sudo iw phy phy1 set netns name up
  local ifc
  ifc="$(sudo ip netns exec up iw dev | awk '/Interface/ {print $2; exit}')"
  cat > "$W/up-hostapd.conf" <<EOF
interface=$ifc
driver=nl80211
ssid=axw-upstream
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=upstream-pass-1
EOF
  sudo ip netns exec up hostapd -B -P "$W/up-hostapd.pid" "$W/up-hostapd.conf" > "$W/up-hostapd.log"
  sudo ip netns exec up ip addr add 192.168.77.1/24 dev "$ifc"
  sudo ip netns exec up dnsmasq --interface="$ifc" --bind-interfaces --dhcp-range=192.168.77.50,192.168.77.60,12h --port=0 --pid-file="$W/up-dnsmasq.pid" --dhcp-leasefile="$W/up.leases"
  { profile_head station; cat <<'EOF'

[[network]]
id = "uplink"
role = "station"
radio = "r1"
ssid = "axw-upstream"
security = { mode = "wpa2", secret = "up-pw" }
zone = "wan"

[[zone]]
id = "wan"
kind = "uplink"
EOF
  } > "$W/station.toml"
  printf 'up-pw = "upstream-pass-1"\n' > "$W/station.secrets.toml"
  start_helper station "$W/station.toml" "$W/station.secrets.toml"
  for _ in $(seq 1 60); do
    if ip -4 -br addr show axw0s0 2>/dev/null | grep -q 192.168.77.; then break; fi
    sleep 0.5
  done
  ip -4 -br addr show axw0s0 | grep 192.168.77.
  ping -c 2 -W 3 -I axw0s0 192.168.77.1
  # dhcpcd took a high metric: the host's own default route stays first
  ip route show default | head -n 1 | grep -v axw0s0
  stop_helper station
  end_client up
}

for s in "${@:-open_ap multi_ssid_isolation sae_and_transition owe enterprise mesh ibss nat_and_internet_only revert_without_confirm station_uplink}"; do
  for x in $s; do run "$x" "$x"; done
done

if [ "$FAILED" != 0 ]; then
  echo "some scenarios failed"
  exit 1
fi
echo "all scenarios passed"
