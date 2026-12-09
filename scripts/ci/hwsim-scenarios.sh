#!/bin/bash
# Real-radio scenarios on mac80211_hwsim (CI only: needs root through sudo,
# the hwsim module, hostapd, wpa_supplicant, dnsmasq, dhcpcd, nft, iw).
#
#   scripts/ci/hwsim-scenarios.sh TARGET_DIR [SCENARIO...]
#
# The helper runs through its test entry (--run-profile, no D-Bus); clients
# run in network namespaces with radios of their own. hwsim delivers frames
# between all its radios, whatever namespace they are in. Every scenario
# checks that the helper leaves nothing behind: interfaces, tables, routes,
# rules, runtime files, programs, sysctls.
set -euo pipefail
shopt -s inherit_errexit

T="${1:?target dir}"
shift
H="$(realpath "$T/axross-wifi-helper")"
W="${RUNNER_TEMP:-/tmp}/axw-ci"
RADIOS="$(ls /sys/class/ieee80211 | wc -l)"
rm -rf "$W"
mkdir -p "$W"
FAILED=0

log() { echo "== $*"; }
# whether a process lives (its pid is sudo's, which runs as root: kill -0
# from the runner's user would fail with EPERM, so look in /proc)
alive() { [ -n "${1:-}" ] && [ -e "/proc/$1" ]; }
current() { cat "$W/current" 2>/dev/null || true; }

dump() {
  local c
  c="$(current)"
  echo "---- helper log ($c)"
  sudo cat "$W/$c.log" 2>/dev/null | tail -n 120 || true
  echo "---- interfaces"
  ip -br link || true
  sudo nft list ruleset 2>/dev/null | head -n 80 || true
}

# the forwarding and RA sysctls of the main namespace (compared after)
sysctl_snapshot() {
  sudo sysctl -a 2>/dev/null \
    | grep -E '^net\.ipv4\.conf\.[^.]+\.forwarding |^net\.ipv6\.conf\.all\.forwarding |^net\.ipv6\.conf\.[^.]+\.accept_ra ' \
    | grep -v '\.axw' | sort || true
}

# start_helper NAME PROFILE SECRETS [--confirm]
start_helper() {
  echo "$1" > "$W/current"
  sysctl_snapshot > "$W/$1.sysctl-before"
  rm -f "$W/stop-$1" "$W/$1.out"
  sudo "$H" --run-profile "$2" "$3" --until "$W/stop-$1" ${4:-} > "$W/$1.out" 2> "$W/$1.log" &
  echo $! > "$W/$1.pid"
  for _ in $(seq 1 240); do
    if [ -s "$W/$1.out" ]; then break; fi
    # (the helper ends without a line when it cannot even plan)
    if ! alive "$(cat "$W/$1.pid")"; then break; fi
    sleep 0.5
  done
  local out
  out="$(cat "$W/$1.out" 2>/dev/null || true)"
  if ! grep -q '"applied":true' <<<"$out"; then
    echo "the helper did not apply $1: $out"
    dump
    return 1
  fi
}

# leftovers of ours in the main namespace (prints them; status 1 if any)
leftovers() {
  local bad=0 x
  x="$(ip -br link | grep '^axw' || true)"; [ -z "$x" ] || { echo "interfaces left: $x"; bad=1; }
  x="$(sudo nft list tables | grep axross_wifi || true)"; [ -z "$x" ] || { echo "tables left: $x"; bad=1; }
  x="$( (ip rule; ip -6 rule) | grep -E '^310[0-9][0-9]:' || true)"; [ -z "$x" ] || { echo "rules left: $x"; bad=1; }
  x="$( (ip route show table all; ip -6 route show table all) | grep -E 'table 310[0-9][0-9]' || true)"; [ -z "$x" ] || { echo "routes left: $x"; bad=1; }
  x="$(ls /run/udev/rules.d/00-axross-wifi* /run/systemd/network/00-axross-wifi-* 2>/dev/null || true)"; [ -z "$x" ] || { echo "runtime files left: $x"; bad=1; }
  x="$(sudo ls -A /run/axross-wifi 2>/dev/null || true)"; [ -z "$x" ] || { echo "/run/axross-wifi not empty: $x"; bad=1; }
  x="$(pgrep -af /run/axross-wifi/ || true)"; [ -z "$x" ] || { echo "programs left: $x"; bad=1; }
  # (dhcpcd rewrites its title: "dhcpcd: axw0s0 [ip4]")
  x="$(pgrep -af 'dhcpcd.*axw' || true)"; [ -z "$x" ] || { echo "dhcpcd left: $x"; bad=1; }
  return $bad
}

# stop_helper NAME: stop and check that nothing of ours is left
stop_helper() {
  touch "$W/stop-$1"
  local pid
  pid="$(cat "$W/$1.pid")"
  for _ in $(seq 1 120); do
    if ! alive "$pid"; then break; fi
    sleep 0.5
  done
  if alive "$pid"; then echo "the helper did not stop"; dump; return 1; fi
  rm -f "$W/$1.pid"
  leftovers || { dump; return 1; }
  sysctl_snapshot > "$W/$1.sysctl-after"
  # only the keys in both (radios move between namespaces, their
  # interfaces come and go): a changed value is what counts
  local changed
  changed="$(join -j 1 <(sort "$W/$1.sysctl-before") <(sort "$W/$1.sysctl-after") 2>/dev/null | awk '$3 != $5' || true)"
  if [ -z "$changed" ]; then
    changed="$(python3 -I -c '
import sys
def load(f):
    d = {}
    for l in open(f):
        k, _, v = l.partition(" = ")
        d[k.strip()] = v.strip()
    return d
a, b = load(sys.argv[1]), load(sys.argv[2])
print("\n".join(f"{k}: {a[k]} -> {b[k]}" for k in sorted(set(a) & set(b)) if a[k] != b[k]))
' "$W/$1.sysctl-before" "$W/$1.sysctl-after")"
  fi
  [ -z "$changed" ] || { echo "sysctls not restored:"; echo "$changed"; return 1; }
}

# client NS PHY CONF: move PHY into NS, connect with wpa_supplicant; prints
# the client's interface
client() {
  local ns="$1" phy="$2" conf="$3" ifc st=""
  sudo ip netns add "$ns"
  sudo iw phy "$phy" set netns name "$ns"
  ifc="$(sudo ip netns exec "$ns" iw dev | awk '/Interface/ {print $2; exit}')"
  sudo ip netns exec "$ns" ip link set "$ifc" up
  sudo ip netns exec "$ns" ip link set lo up
  sudo mkdir -p "/run/axw-ci/$ns"
  sudo ip netns exec "$ns" wpa_supplicant -B -D nl80211 -i "$ifc" -c "$conf" -P "/run/axw-ci/$ns/wpa.pid" -f "$W/$ns-wpa.log"
  for _ in $(seq 1 60); do
    st="$(sudo ip netns exec "$ns" wpa_cli -p "/run/axw-ci/$ns" -i "$ifc" status 2>/dev/null || true)"
    if grep -q 'wpa_state=COMPLETED' <<<"$st"; then
      echo "$ifc"
      return 0
    fi
    sleep 0.5
  done
  echo "client $ns did not connect" >&2
  tail -n 40 "$W/$ns-wpa.log" >&2 || true
  dump >&2
  return 1
}

# dhcp NS IFC: a lease from the network; prints the address
dhcp() {
  local ns="$1" ifc="$2" a
  sudo ip netns exec "$ns" dhcpcd -1 -4 -t 30 -C resolv.conf -C hostname -C wpa_supplicant "$ifc" >/dev/null 2>&1 || true
  a="$(sudo ip netns exec "$ns" ip -4 -br addr show "$ifc" | awk '{print $3}' | cut -d/ -f1)"
  [ -n "$a" ] || { echo "no DHCP lease in $ns" >&2; return 1; }
  echo "$a"
}

wpa_status() {
  sudo ip netns exec "$1" wpa_cli -p "/run/axw-ci/$1" -i "$2" status
}

end_client() {
  local ns="$1"
  sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
  sleep 0.5
  sudo ip netns del "$ns" 2>/dev/null || true
  sudo rm -rf "/run/axw-ci/$ns"
}

# every radio back in the main namespace, every interface a plain station
radios_home() {
  for _ in $(seq 1 40); do
    [ "$(ls /sys/class/ieee80211 | wc -l)" -ge "$RADIOS" ] && break
    sleep 0.25
  done
  for d in $(iw dev | awk '/Interface/ {print $2}'); do
    case "$d" in
      wlan*) sudo ip link set "$d" down 2>/dev/null || true; sudo iw dev "$d" set type managed 2>/dev/null || true ;;
      axw*) ;;
      *) sudo iw dev "$d" del 2>/dev/null || true ;;
    esac
  done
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
  cat <<PROFILE
format = 1
name = "$1"
ula_prefix = "fd42:ac:1::/48"

[settings]
confirm_seconds = ${2:-30}

[[radio]]
id = "r1"
match = { phy = "phy0" }
channel = ${3:-1}
PROFILE
}

# a TCP listener in a namespace that writes down who connected (or
# nothing). Not to be called inside $(...): the background listener would
# hold the substitution open. Sets LP (its pid) and returns once it listens.
LP=""
listen() {
  local ns="$1" addr="$2" port="$3" file="$4"
  rm -f "$file" "$file.ready"
  sudo ip netns exec "$ns" python3 -I -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(1); s.settimeout(20)
open(sys.argv[3] + ".ready", "w").close()
try:
    c, a = s.accept(); open(sys.argv[3], "w").write(a[0])
except socket.timeout:
    pass
' "$addr" "$port" "$file" > /dev/null 2>&1 &
  LP=$!
  for _ in $(seq 1 40); do
    [ -e "$file.ready" ] && return 0
    alive "$LP" || break
    sleep 0.25
  done
  echo "the listener on $addr:$port did not start" >&2
  return 1
}

# connect NS ADDR PORT [SECONDS]: prints ok, refused or timeout
probe() {
  sudo ip netns exec "$1" python3 -I -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), float(sys.argv[3])).close(); print("ok")
except ConnectionRefusedError:
    print("refused")
except (socket.timeout, TimeoutError):
    print("timeout")
except OSError as e:
    print("error", e)
' "$2" "$3" "${4:-10}"
}

connect() {
  [ "$(probe "$@")" = ok ]
}

# our interfaces take no router advertisements, no redirects (review 2, N1)
ra_off() {
  local i bad=0 n=0
  for i in $(ip -br link | awk '/^axw/ {print $1}' | cut -d@ -f1); do
    n=$((n + 1))
    [ -e "/proc/sys/net/ipv6/conf/$i/accept_ra" ] || continue
    [ "$(cat "/proc/sys/net/ipv6/conf/$i/accept_ra")" = 0 ] || { echo "$i takes router advertisements"; bad=1; }
    [ "$(cat "/proc/sys/net/ipv6/conf/$i/accept_redirects")" = 0 ] || { echo "$i takes redirects"; bad=1; }
  done
  [ "$n" -gt 0 ] || { echo "no interface of ours to check"; return 1; }
  return $bad
}

# send NS IFACE: a router advertisement for 2001:db8:bad::/64 (lifetime
# 1800 s) to all nodes from NS's interface
send_ra() {
  sudo ip netns exec "$1" python3 -I -c '
import socket, struct, sys
idx = socket.if_nametoindex(sys.argv[1])
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
pio = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 86400, 14400, 0) + socket.inet_pton(socket.AF_INET6, "2001:db8:bad::")
for _ in range(3):
    s.sendto(ra + pio, ("ff02::1", 0, 0, idx))
' "$2"
}

# how many RAs an interface received (/proc/net/dev_snmp6)
ra_count() {
  awk '$1 == "Icmp6InType134" {print $2}' "/proc/net/dev_snmp6/$1" 2>/dev/null || echo 0
}

# send_ra_checked NS IFACE OURS: the RA must arrive on OURS, and leave
# nothing behind
send_ra_checked() {
  local before after
  before="$(ra_count "$3")"
  send_ra "$1" "$2"
  sleep 3
  after="$(ra_count "$3")"
  [ "$after" -gt "$before" ] || { echo "the test RA never reached $3: the check would prove nothing"; return 1; }
  no_rogue_ra
}

# nothing from a rogue RA on the host: no default route, no address
no_rogue_ra() {
  local r
  r="$(ip -6 route show table all proto ra 2>/dev/null | grep axw || true)"
  [ -z "$r" ] || { echo "routes from a rogue RA:"; echo "$r"; return 1; }
  r="$(ip -6 route show default; ip -6 addr show | grep -i '2001:db8:bad' || true)"
  if grep -q 'axw\|2001:db8:bad' <<<"$r"; then echo "a rogue router advertisement was taken:"; echo "$r"; return 1; fi
}

# dhcpcd's and networkd's leases of our interfaces from earlier scenarios
stale_leases() {
  sudo sh -c 'rm -f /var/lib/dhcpcd/axw*.lease* /var/lib/dhcpcd/axw*-*.lease*' 2>/dev/null || true
  for i in $(ls /sys/class/net | grep '^axw' || true); do
    sudo rm -f "/run/systemd/netif/leases/$(cat "/sys/class/net/$i/ifindex")" 2>/dev/null || true
  done
}

# skip REASON: the scenario cannot run here (reported as SKIPPED)
skip() {
  echo "SKIPPED: $1"
  echo "$CURRENT_SCENARIO" >> "$W/skipped"
}

run() {
  local name="$1" rc
  CURRENT_SCENARIO="$name"
  export CURRENT_SCENARIO
  shift
  log "scenario $name"
  # (a subshell with errexit of its own: a function called as an `if`
  # condition would run with errexit off)
  stale_leases
  set +e
  # a scenario that hangs is ended after 10 minutes and counts as failed
  ( set -e; "$@" ) &
  local sp=$! t=0
  while kill -0 "$sp" 2>/dev/null; do
    sleep 1
    t=$((t + 1))
    if [ "$t" -ge 600 ]; then echo "scenario $name timed out"; kill -TERM "$sp" 2>/dev/null || true; break; fi
  done
  wait "$sp"
  rc=$?
  set -e
  if [ "$rc" = 0 ] && grep -qx "$name" "$W/skipped" 2>/dev/null; then
    log "scenario $name: SKIPPED"
  elif [ "$rc" = 0 ]; then
    log "scenario $name: ok"
  else
    log "scenario $name: FAILED"
    FAILED=1
    # tidy up for the next one: every helper of ours told to stop and
    # waited for, every namespace gone, radios home
    for f in "$W"/*.pid; do
      [ -e "$f" ] || continue
      touch "$W/stop-$(basename "$f" .pid)"
    done
    for f in "$W"/*.pid; do
      [ -e "$f" ] || continue
      for _ in $(seq 1 60); do alive "$(cat "$f")" || break; sleep 0.5; done
      rm -f "$f"
    done
    for ns in $(ip netns list | awk '{print $1}'); do end_client "$ns"; done
    sudo "$H" --cleanup || true
  fi
  radios_home
}

# ---------------------------------------------------------------- scenarios

open_ap() {
  { profile_head open; cat <<'PROFILE'

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-open"
zone = "lan"

[[zone]]
id = "lan"
PROFILE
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
  # a client that plays router (review 2, N1): the host takes nothing
  ra_off
  send_ra_checked cli1 "$ifc" axw0a0
  end_client cli1
  stop_helper open
}

multi_profile() {
  { profile_head "$1"; cat <<'PROFILE'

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
PROFILE
    if [ "${2:-}" = allow ]; then printf '\n[[policy]]\nfrom = "za"\nto = "zb"\naction = "allow"\n'; fi
  } > "$W/$1.toml"
  printf 'a-psk = "passphrase-a-123"\n' > "$W/$1.secrets.toml"
}

multi_ssid_isolation() {
  multi_profile multi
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
  stop_helper multi
  # the positive control: with a policy A -> B, the same ping goes through
  multi_profile multi2 allow
  start_helper multi2 "$W/multi2.toml" "$W/multi2.secrets.toml"
  for _ in $(seq 1 30); do
    wpa_status cliA "$ia" | grep -q 'wpa_state=COMPLETED' && wpa_status cliB "$ib" | grep -q 'wpa_state=COMPLETED' && break
    sleep 1
  done
  sudo ip netns exec cliA ping -c 3 -W 3 "$ab" || { echo "the allowed path does not work: the isolation check proves nothing"; return 1; }
  end_client cliA
  end_client cliB
  stop_helper multi2
}

sae_and_transition() {
  { profile_head sae; cat <<'PROFILE'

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
PROFILE
  } > "$W/sae.toml"
  printf 'sae-pw = "sae password 1"\nmixed-pw = "mixed password 2"\n' > "$W/sae.secrets.toml"
  start_helper sae "$W/sae.toml" "$W/sae.secrets.toml"
  local c1 c2 c3 i1 i2 i3 s
  c1="$(wpa_conf sae-1 s1 'ssid="axw-sae"' 'key_mgmt=SAE' 'sae_password="sae password 1"' 'ieee80211w=2')"
  c2="$(wpa_conf sae-2 s2 'ssid="axw-mixed"' 'key_mgmt=WPA-PSK' 'psk="mixed password 2"')"
  c3="$(wpa_conf sae-3 s3 'ssid="axw-mixed"' 'key_mgmt=SAE' 'sae_password="mixed password 2"' 'ieee80211w=2')"
  i1="$(client s1 phy1 "$c1")"
  i2="$(client s2 phy2 "$c2")"
  i3="$(client s3 phy3 "$c3")"
  s="$(wpa_status s1 "$i1")"; grep -q 'key_mgmt=SAE' <<<"$s"
  s="$(wpa_status s2 "$i2")"; grep -q 'key_mgmt=WPA2-PSK' <<<"$s"
  s="$(wpa_status s3 "$i3")"; grep -q 'key_mgmt=SAE' <<<"$s"
  dhcp s1 "$i1" >/dev/null
  end_client s1; end_client s2; end_client s3
  stop_helper sae
}

owe() {
  { profile_head owe; cat <<'PROFILE'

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
PROFILE
  } > "$W/owe.toml"
  : > "$W/owe.secrets.toml"
  start_helper owe "$W/owe.toml" "$W/owe.secrets.toml"
  local c1 c2 i1 i2 s
  c1="$(wpa_conf owe-1 o1 'ssid="axw-owe"' 'key_mgmt=OWE' 'ieee80211w=2')"
  c2="$(wpa_conf owe-2 o2 'ssid="axw-cafe"' 'key_mgmt=OWE' 'ieee80211w=2')"
  i1="$(client o1 phy1 "$c1")"
  i2="$(client o2 phy2 "$c2")"
  s="$(wpa_status o1 "$i1")"; grep -q 'key_mgmt=OWE' <<<"$s"
  s="$(wpa_status o2 "$i2")"; grep -q 'key_mgmt=OWE' <<<"$s"
  dhcp o1 "$i1" >/dev/null
  end_client o1; end_client o2
  stop_helper owe
}

enterprise() {
  local d="$W/pki"
  mkdir -p "$d"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/ca.key" -out "$d/ca.pem" -days 2 -subj "/CN=axw test CA" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$d/srv.key" -out "$d/srv.csr" -subj "/CN=radius.axw.test" 2>/dev/null
  openssl x509 -req -in "$d/srv.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial -out "$d/srv.pem" -days 2 2>/dev/null
  { profile_head ent; cat <<'PROFILE'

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
PROFILE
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
  local c i s pwhex
  # (the password as hex: wpa_supplicant knows no escapes in quotes)
  pwhex="$(printf '%s' 'alice "pass" #1' | od -An -tx1 | tr -d ' \n')"
  c="$(wpa_conf ent-1 e1 'ssid="axw-corp"' 'key_mgmt=WPA-EAP' 'eap=PEAP' 'identity="alice"' "password=$pwhex" 'phase2="auth=MSCHAPV2"' "ca_cert=\"$d/ca.pem\"" 'domain_suffix_match="axw.test"')"
  i="$(client e1 phy1 "$c")"
  s="$(wpa_status e1 "$i")"
  grep -q 'EAP state=SUCCESS\|key_mgmt=WPA2/IEEE 802.1X/EAP' <<<"$s"
  end_client e1
  stop_helper ent
}

mesh() {
  { profile_head mesh 30 6; cat <<'PROFILE'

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
PROFILE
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
  sudo ip netns exec m1 iw dev mesh1 del
  end_client m1
  stop_helper mesh
}

ibss() {
  { profile_head ibss 30 11; cat <<'PROFILE'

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
PROFILE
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
  sudo ip netns exec i1 ip link set "$ifc" down
  sudo ip netns exec i1 iw dev "$ifc" set type managed
  end_client i1
  stop_helper ibss
}

nat_and_internet_only() {
  # an "internet": a namespace behind a veth; 203.0.113.1 (public) and
  # 10.99.0.1 (private) behind it, 198.51.100.0/24 the uplink's own LAN
  sudo ip netns add inet
  sudo ip link add ciwan0 type veth peer name ciwan1
  sudo ip link set ciwan1 netns inet
  sudo ip addr add 198.51.100.1/24 dev ciwan0
  sudo ip link set ciwan0 up
  sudo ip netns exec inet ip addr add 198.51.100.2/24 dev ciwan1
  sudo ip netns exec inet ip link set ciwan1 up
  sudo ip netns exec inet ip link set lo up
  sudo ip netns exec inet ip addr add 203.0.113.1/32 dev lo
  sudo ip netns exec inet ip addr add 10.99.0.1/32 dev lo
  sudo ip route add 203.0.113.0/24 via 198.51.100.2
  sudo ip route add 10.99.0.0/24 via 198.51.100.2
  sudo nft list tables > "$W/tables-before"
  { profile_head nat; cat <<'PROFILE'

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
interfaces = ["ciwan0"]

[[policy]]
from = "guest"
to = "wan"
action = "internet"
PROFILE
  } > "$W/nat.toml"
  : > "$W/nat.secrets.toml"
  start_helper nat "$W/nat.toml" "$W/nat.secrets.toml"
  sudo nft list tables | grep -v axross_wifi > "$W/tables-during"
  diff -u "$W/tables-before" "$W/tables-during"
  local c i ip lp
  c="$(wpa_conf nat-1 g1 'ssid="axw-guest"' 'key_mgmt=NONE')"
  i="$(client g1 phy1 "$c")"
  ip="$(dhcp g1 "$i")"
  # the internet: reached, masqueraded
  listen inet 203.0.113.1 8080 "$W/peer"
  lp=$LP
  connect g1 203.0.113.1 8080 10
  wait "$lp" || true
  echo "the internet saw: $(cat "$W/peer")"
  [ "$(cat "$W/peer")" = "198.51.100.1" ] || { echo "not masqueraded"; return 1; }
  # the uplink's own LAN and private space: never reached (the listener
  # must see nothing, the connection must time out)
  local res
  for target in 198.51.100.2:8081 10.99.0.1:8082; do
    listen inet "${target%:*}" "${target#*:}" "$W/peer-private"
    lp=$LP
    # dropped by our firewall: a timeout (refused would mean it got there)
    res="$(probe g1 "${target%:*}" "${target#*:}" 4)"
    [ "$res" = timeout ] || { echo "a guest got to $target: $res"; return 1; }
    sudo kill "$lp" 2>/dev/null || true
    wait "$lp" 2>/dev/null || true
    [ ! -s "$W/peer-private" ] || { echo "$target saw a connection"; return 1; }
  done
  local rs
  rs="$(sudo nft list table inet axross_wifi)"
  grep -q masquerade <<<"$rs"
  end_client g1
  stop_helper nat
  sudo nft list tables > "$W/tables-after"
  diff -u "$W/tables-before" "$W/tables-after"
  sudo ip route del 203.0.113.0/24 via 198.51.100.2 || true
  sudo ip route del 10.99.0.0/24 via 198.51.100.2 || true
  sudo ip link del ciwan0 || true
  sudo ip netns del inet || true
}

revert_without_confirm() {
  { profile_head revert 10; cat <<'PROFILE'

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-revert"
zone = "lan"

[[zone]]
id = "lan"
PROFILE
  } > "$W/revert.toml"
  : > "$W/revert.secrets.toml"
  start_helper revert "$W/revert.toml" "$W/revert.secrets.toml" --confirm
  grep -q '"confirm":"c' "$W/revert.out"
  sudo nft list tables | grep -q axross_wifi
  ip -br link | grep -q '^axw0a0'
  pgrep -f /run/axross-wifi/hostapd-r1 >/dev/null
  ra_off
  # not confirmed within 10 s: the whole change goes, not only the firewall
  local gone=0
  for _ in $(seq 1 60); do
    if leftovers > /dev/null; then gone=1; break; fi
    sleep 0.5
  done
  [ "$gone" = 1 ] || { leftovers; echo "the unconfirmed change was not reverted completely"; return 1; }
  grep -q 'not confirmed in time' "$W/revert.log"
  stop_helper revert
}

station_uplink() {
  # an upstream AP of our own (plain hostapd + dnsmasq) in a namespace; its
  # DHCP pushes TunnelVision routes (options 121 and 249) that must be
  # ignored
  sudo ip netns add up
  sudo iw phy phy1 set netns name up
  local ifc r
  ifc="$(sudo ip netns exec up iw dev | awk '/Interface/ {print $2; exit}')"
  cat > "$W/up-hostapd.conf" <<CONF
interface=$ifc
driver=nl80211
ssid=axw-upstream
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=upstream-pass-1
CONF
  sudo ip netns exec up hostapd -B -P "$W/up-hostapd.pid" "$W/up-hostapd.conf" > "$W/up-hostapd.log"
  sudo ip netns exec up ip addr add 192.168.77.1/24 dev "$ifc"
  sudo ip netns exec up dnsmasq --interface="$ifc" --bind-interfaces --dhcp-range=192.168.77.50,192.168.77.60,12h --port=0 \
    --dhcp-option-force=121,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1 \
    --dhcp-option-force=249,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1 \
    --pid-file="$W/up-dnsmasq.pid" --dhcp-leasefile="$W/up.leases"
  { profile_head station; cat <<'PROFILE'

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
PROFILE
  } > "$W/station.toml"
  printf 'up-pw = "upstream-pass-1"\n' > "$W/station.secrets.toml"
  start_helper station "$W/station.toml" "$W/station.secrets.toml"
  for _ in $(seq 1 60); do
    if ip -4 -br addr show axw0s0 2>/dev/null | grep -q 192.168.77.; then break; fi
    sleep 0.5
  done
  ip -4 -br addr show axw0s0 | grep 192.168.77.
  ping -c 2 -W 3 -I axw0s0 192.168.77.1
  # TunnelVision: nothing from the upstream DHCP in the main table
  r="$(ip route show table main)"
  if grep -qE '^(0\.0\.0\.0/1|128\.0\.0\.0/1)' <<<"$r"; then echo "the upstream's routes were installed:"; echo "$r"; return 1; fi
  if grep -E '^default' <<<"$r" | grep -q axw0s0; then echo "the uplink took the default route"; return 1; fi
  # the positive control: a plain dhcpcd (its distribution's config) on
  # another radio does get the pushed routes, so they were on the wire
  local pc pci
  pc="$(wpa_conf station-pc pc 'ssid="axw-upstream"' 'key_mgmt=WPA-PSK' 'psk="upstream-pass-1"')"
  pci="$(client pc phy2 "$pc")"
  dhcp pc "$pci" > /dev/null
  sudo ip netns exec pc ip route | grep -qE '^0\.0\.0\.0/1' \
    || { echo "a plain dhcpcd got no option-121 route: the TunnelVision check proves nothing"; sudo ip netns exec pc ip route; return 1; }
  end_client pc
  # nor its router advertisements (review 2, N1)
  ra_off
  send_ra_checked up "$ifc" axw0s0
  stop_helper station
  end_client up
}

# an upstream AP in namespace "up" on phy1 (WPA2 "upstream-pass-1"):
# upstream_ap IFACE-ADDRESS DNSMASQ-ARGS...; prints its interface
upstream_ap() {
  local addr="$1" ifc
  shift
  sudo ip netns add up
  sudo iw phy phy1 set netns name up
  ifc="$(sudo ip netns exec up iw dev | awk '/Interface/ {print $2; exit}')"
  printf 'interface=%s\ndriver=nl80211\nssid=axw-upstream\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=upstream-pass-1\n' "$ifc" > "$W/up-hostapd.conf"
  sudo ip netns exec up hostapd -B -P "$W/up-hostapd.pid" "$W/up-hostapd.conf" > "$W/up-hostapd.log"
  sudo ip netns exec up ip addr add "$addr" dev "$ifc"
  sudo ip netns exec up dnsmasq --interface="$ifc" --bind-interfaces --port=0 \
    --pid-file="$W/up-dnsmasq.pid" --dhcp-leasefile="$W/up.leases" "$@"
  echo "$ifc"
}

station_profile() {
  { profile_head "$1"; cat <<PROFILE

[[network]]
id = "uplink"
role = "station"
radio = "r1"
ssid = "axw-upstream"
security = { mode = "wpa2", secret = "up-pw" }
zone = "wan"
client = "${2:-dhcpcd}"

[[zone]]
id = "wan"
kind = "uplink"
PROFILE
  } > "$W/$1.toml"
  printf 'up-pw = "upstream-pass-1"\n' > "$W/$1.secrets.toml"
}

# a hostile lease (review 2, N3b: LocalNet): a mask wider than /16 takes
# the uplink down (the unit test covers 128.0.0.0; here 255.254.0.0, which
# cannot steer the runner's own traffic)
hostile_netmask() {
  upstream_ap 192.168.77.1/15 --dhcp-range=192.168.77.50,192.168.77.60,255.254.0.0,12h > /dev/null
  station_profile hostile
  start_helper hostile "$W/hostile.toml" "$W/hostile.secrets.toml"
  local down=0
  for _ in $(seq 1 60); do
    if sudo grep -q 'uplink axw0s0 taken down' "$W/hostile.log"; then down=1; break; fi
    sleep 0.5
  done
  [ "$down" = 1 ] || { echo "the hostile lease was not refused"; dump; return 1; }
  sleep 1
  if ip -4 addr show dev axw0s0 | grep -q 192.168.7; then echo "the hostile address stayed"; return 1; fi
  if ip route show table main | grep -q 'axw0s0'; then echo "a route via the hostile uplink stayed"; ip route; return 1; fi
  stop_helper hostile
  end_client up
}

# a Wi-Fi uplink through systemd-networkd (review 2, N3a): an address, no
# routes from options 121/249, no default route in main
station_networkd() {
  if ! systemctl is-active -q systemd-networkd; then
    skip "systemd-networkd does not run here"
    return 0
  fi
  local ifc
  ifc="$(upstream_ap 192.168.77.1/24 --dhcp-range=192.168.77.50,192.168.77.60,12h \
    --dhcp-option-force=121,0.0.0.0/1,192.168.77.1,128.0.0.0/1,192.168.77.1)"
  station_profile snd networkd
  start_helper snd "$W/snd.toml" "$W/snd.secrets.toml"
  for _ in $(seq 1 60); do
    ip -4 -br addr show axw0s0 2>/dev/null | grep -q 192.168.77. && break
    sleep 0.5
  done
  ip -4 -br addr show axw0s0 | grep 192.168.77.
  local r
  r="$(ip route show table main)"
  if grep -qE '^(0\.0\.0\.0/1|128\.0\.0\.0/1)' <<<"$r"; then echo "networkd installed the upstream's routes:"; echo "$r"; return 1; fi
  if grep -E '^default' <<<"$r" | grep -q axw0s0; then echo "networkd made the uplink the default route"; return 1; fi
  ra_off
  send_ra_checked up "$ifc" axw0s0
  stop_helper snd
  end_client up
}

# ufw's input policy drops our clients' DHCP and DNS (review 2, N8): the
# plan says so, with the command
ufw_input() {
  if ! command -v ufw > /dev/null; then
    skip "no ufw here"
    return 0
  fi
  sudo ufw --force enable > /dev/null
  { profile_head ufw; cat <<'PROFILE'

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-ufw"
zone = "lan"

[[zone]]
id = "lan"
PROFILE
  } > "$W/ufw.toml"
  : > "$W/ufw.secrets.toml"
  local rc=0
  start_helper ufw "$W/ufw.toml" "$W/ufw.secrets.toml" || rc=1
  sudo grep -q 'ufw allow in on axw0a0' "$W/ufw.log" || { echo "no warning about ufw's input policy"; rc=1; }
  stop_helper ufw || rc=1
  sudo ufw --force disable > /dev/null
  sudo iptables -P FORWARD ACCEPT || true
  return $rc
}

ipv6_between_zones() {
  { profile_head v6; cat <<'PROFILE'

[[network]]
id = "a"
role = "ap"
radio = "r1"
ssid = "axw-v6a"
zone = "za"

[[network]]
id = "b"
role = "ap"
radio = "r1"
ssid = "axw-v6b"
zone = "zb"

[[zone]]
id = "za"

[[zone]]
id = "zb"

[[policy]]
from = "za"
to = "zb"
action = "allow"

[[policy]]
from = "zb"
to = "za"
action = "allow"
PROFILE
  } > "$W/v6.toml"
  : > "$W/v6.secrets.toml"
  local before
  before="$(sysctl -n net.ipv6.conf.all.forwarding)"
  start_helper v6 "$W/v6.toml" "$W/v6.secrets.toml"
  [ "$(sysctl -n net.ipv6.conf.all.forwarding)" = 1 ] || { echo "IPv6 forwarding is not on"; return 1; }
  local ca cb ia ib b6=""
  ca="$(wpa_conf v6-a v6a 'ssid="axw-v6a"' 'key_mgmt=NONE')"
  cb="$(wpa_conf v6-b v6b 'ssid="axw-v6b"' 'key_mgmt=NONE')"
  ia="$(client v6a phy1 "$ca")"
  ib="$(client v6b phy2 "$cb")"
  for _ in $(seq 1 40); do
    b6="$(sudo ip netns exec v6b ip -6 -br addr show dev "$ib" scope global | awk '{print $3}' | cut -d/ -f1)"
    [ -n "$b6" ] && break
    sleep 0.5
  done
  [ -n "$b6" ] || { echo "no SLAAC address on B"; return 1; }
  for _ in $(seq 1 20); do
    sudo ip netns exec v6a ip -6 -br addr show dev "$ia" scope global | grep -q fd42 && break
    sleep 0.5
  done
  sudo ip netns exec v6a ping -6 -c 3 -W 3 "$b6"
  end_client v6a
  end_client v6b
  stop_helper v6
  [ "$(sysctl -n net.ipv6.conf.all.forwarding)" = "$before" ] || { echo "IPv6 forwarding not restored"; return 1; }
}

bridge_into_lan() {
  # a "LAN": a namespace behind an unaddressed wired port, with its own
  # DHCP; the AP is bridged into it, so its clients get the LAN's addresses
  sudo ip netns add lan
  sudo ip link add cilan0 type veth peer name cilan1
  sudo ip link set cilan1 netns lan
  sudo ip link set cilan0 up
  sudo ip netns exec lan ip addr add 192.168.88.1/24 dev cilan1
  sudo ip netns exec lan ip link set cilan1 up
  sudo ip netns exec lan dnsmasq --interface=cilan1 --bind-interfaces --dhcp-range=192.168.88.50,192.168.88.60,12h --port=0 \
    --pid-file="$W/lan-dnsmasq.pid" --dhcp-leasefile="$W/lan.leases"
  { profile_head bridge; cat <<'PROFILE'

[[network]]
id = "office"
role = "ap"
radio = "r1"
ssid = "axw-office"
zone = "lan"
bridge = "cilan0"
isolate_clients = true

[[zone]]
id = "lan"
kind = "uplink"
PROFILE
  } > "$W/bridge.toml"
  : > "$W/bridge.secrets.toml"
  start_helper bridge "$W/bridge.toml" "$W/bridge.secrets.toml"
  ip -br link show axwbr0
  ip link show cilan0 | grep -q 'master axwbr0'
  local c i ip
  c="$(wpa_conf br-1 b1 'ssid="axw-office"' 'key_mgmt=NONE')"
  i="$(client b1 phy1 "$c")"
  ip="$(dhcp b1 "$i")"
  case "$ip" in 192.168.88.*) ;; *) echo "not the LAN's address: $ip"; return 1 ;; esac
  sudo ip netns exec b1 ping -c 2 -W 3 192.168.88.1
  end_client b1
  stop_helper bridge
  if ip link show cilan0 | grep -q master; then echo "the port is still in a bridge"; return 1; fi
  sudo ip link del cilan0 || true
  end_client lan
}

open_profile() {
  { profile_head "$1"; cat <<PROFILE

[[network]]
id = "open"
role = "ap"
radio = "r1"
ssid = "axw-$1"
zone = "lan"

[[zone]]
id = "lan"
PROFILE
  } > "$W/$1.toml"
  : > "$W/$1.secrets.toml"
}

# a system dhcpcd manager (review 3, F1) refuses the plan: here one that
# may only touch an interface that does not exist, so the runner is safe
dhcpcd_manager() {
  printf 'allowinterfaces cinone0\nnohook resolv.conf\n' > "$W/mgr.conf"
  sudo dhcpcd -M -B -f "$W/mgr.conf" > "$W/mgr-dhcpcd.log" 2>&1 &
  local mp=$! rc=0
  for _ in $(seq 1 20); do pgrep -f 'dhcpcd' > /dev/null && break; sleep 0.25; done
  open_profile mgr
  if start_helper mgr "$W/mgr.toml" "$W/mgr.secrets.toml" 2>/dev/null; then
    echo "applied beside a dhcpcd manager"; rc=1
    stop_helper mgr || true
  fi
  sudo grep -q "dhcpcd runs as the system's manager" "$W/mgr.log" || { echo "no refusal naming the dhcpcd manager"; sudo cat "$W/mgr.log"; rc=1; }
  rm -f "$W/mgr.pid"
  sudo kill "$mp" 2>/dev/null || true
  sudo pkill -f "dhcpcd -M -B -f $W/mgr.conf" 2>/dev/null || true
  leftovers || rc=1
  return $rc
}

# a hostapd that dies is restarted, and the BSS interfaces it makes anew
# take no RAs either (review 3, F2)
hostapd_restart() {
  multi_profile hrs
  start_helper hrs "$W/hrs.toml" "$W/hrs.secrets.toml"
  ra_off
  sudo pkill -KILL -f /run/axross-wifi/hostapd-r1 || { echo "no hostapd to kill"; return 1; }
  local back=0
  for _ in $(seq 1 60); do
    if sudo grep -q 'restarted hostapd-r1' "$W/hrs.log"; then back=1; break; fi
    sleep 0.5
  done
  [ "$back" = 1 ] || { echo "hostapd was not restarted"; return 1; }
  sleep 3
  ra_off
  stop_helper hrs
}

# SIGKILL of the helper, then --cleanup: nothing of ours stays
sigkill_cleanup() {
  open_profile kill
  start_helper kill "$W/kill.toml" "$W/kill.secrets.toml"
  sudo kill -KILL "$(cat "$W/kill.pid")" 2>/dev/null || true
  sudo pkill -KILL -f 'axross-wifi-helper --run-profile' 2>/dev/null || true
  sleep 1
  rm -f "$W/kill.pid"
  sudo "$H" --cleanup
  leftovers
}

# a wrong passphrase does not get in; a WPA2-only client does not get into
# a WPA3-only network
wrong_key() {
  { profile_head wk; cat <<'PROFILE'

[[network]]
id = "w3"
role = "ap"
radio = "r1"
ssid = "axw-w3"
security = { mode = "wpa3", secret = "w3-pw" }
zone = "lan"

[[zone]]
id = "lan"
PROFILE
  } > "$W/wk.toml"
  printf 'w3-pw = "the right sae password"\n' > "$W/wk.secrets.toml"
  start_helper wk "$W/wk.toml" "$W/wk.secrets.toml"
  local c rc=0
  c="$(wpa_conf wk-bad wkb 'ssid="axw-w3"' 'key_mgmt=SAE' 'ieee80211w=2' 'sae_password="a wrong sae password"')"
  if client wkb phy1 "$c" > /dev/null 2>&1; then echo "a wrong SAE password got in"; rc=1; fi
  end_client wkb
  radios_home
  c="$(wpa_conf wk-wpa2 wk2 'ssid="axw-w3"' 'key_mgmt=WPA-PSK' 'psk="the right sae password"')"
  if client wk2 phy1 "$c" > /dev/null 2>&1; then echo "a WPA2-only client got into a WPA3-only network"; rc=1; fi
  end_client wk2
  radios_home
  c="$(wpa_conf wk-good wkg 'ssid="axw-w3"' 'key_mgmt=SAE' 'ieee80211w=2' 'sae_password="the right sae password"')"
  client wkg phy1 "$c" > /dev/null || { echo "the right password did not get in: the checks prove nothing"; rc=1; }
  end_client wkg
  stop_helper wk || rc=1
  return $rc
}

for s in "${@:-open_ap multi_ssid_isolation sae_and_transition owe enterprise mesh ibss nat_and_internet_only revert_without_confirm station_uplink hostile_netmask station_networkd ipv6_between_zones bridge_into_lan hostapd_restart sigkill_cleanup wrong_key dhcpcd_manager ufw_input}"; do
  for x in $s; do run "$x" "$x"; done
done

if [ -s "$W/skipped" ]; then
  echo "skipped scenarios (they did not run): $(tr '\n' ' ' < "$W/skipped")"
fi
if [ "$FAILED" != 0 ]; then
  echo "some scenarios failed"
  exit 1
fi
echo "all scenarios passed"
