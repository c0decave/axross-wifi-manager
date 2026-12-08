# axross-wifi-manager: the full README

axross-wifi-manager brings up **several Wi-Fi networks at once** on Linux:

- access points, several SSIDs on one card where the hardware allows it;
- stations, i.e. Wi-Fi uplinks;
- 802.11s mesh and IBSS (ad-hoc);
- a channel survey for planning.

It checks what each USB stick or PCIe card supports. It plans addresses, DHCP and DNS, suggests and sets routes, and sets nftables rules for "what goes where". There is a GUI (egui, with a canvas to build the setup) and a CLI that can do everything the GUI does.

**Status:** everything described here is built. It is tested by unit tests and against simulated radios (mac80211_hwsim scenarios in CI). **It has not been run on real sticks yet.** Reviews come before the first release.

Contents:

- [How it works](#how-it-works)
- [Install](#install)
- [Radios](#radios-axross-wifi-caps)
- [Profiles](#profiles)
- [Networks and security](#networks-and-security)
- [Zones and policies](#zones-and-policies-what-goes-where)
- [Running a profile](#running-a-profile)
- [Routes and suggestions](#routes-and-suggestions)
- [Channel survey](#channel-survey)
- [Autostart](#autostart)
- [The GUI](#the-gui)
- [Other network managers](#other-network-managers)
- [Privacy and security](#privacy-and-security)
- [Troubleshooting](#troubleshooting)
- [Building and testing](#building-and-testing)

## How it works

There are three parts:

- `axross-wifi` (the CLI) and `axross-wifi-manager` (the GUI) run as you. They read the radios and edit profiles, which are TOML files in `~/.config/axross-wifi/`.
- `axross-wifi-helper` runs as root under systemd. It is started on demand over D-Bus, asks polkit before every change, and does only what its allowlist permits:
  - create and delete `axw*` interfaces;
  - start hostapd, wpa_supplicant, dnsmasq and dhcpcd;
  - set addresses, routes (protocol 213) and forwarding;
  - write the nftables table `inet axross_wifi`;
  - take cards from NetworkManager or systemd-networkd and give them back.
- Your profile goes to the helper as text. The helper checks it again and builds the same plan you saw.

The details are in [DESIGN.md](DESIGN.md).

## Install

You need these from your distribution: `hostapd`, `wpa_supplicant`, `dnsmasq` (or `dnsmasq-base`), `dhcpcd` (`dhcpcd-base` on Debian/Ubuntu), `nftables`, systemd, polkit and D-Bus.

From source (Rust 1.95 or newer):

```sh
cargo build --release
sudo dist/install.sh target/release
```

`dist/install.sh` installs:

- `/usr/libexec/axross-wifi-helper`;
- `/usr/bin/axross-wifi` and `/usr/bin/axross-wifi-manager`;
- the D-Bus policy and activation file;
- the polkit actions;
- the two systemd units.

The helper starts when the first command needs it and ends after five idle minutes when nothing runs.

## Radios: `axross-wifi caps`

For each radio (wiphy) this shows what the kernel reports through nl80211. Reading needs no privileges.

- **The device:** driver, bus, USB or PCI ids, and the strings a USB stick reports about itself.
- **Interface types:** AP, managed (station), mesh point, IBSS, monitor …. Software types (monitor, AP/VLAN) need no slot.
- **Interface combinations:** how many APs, stations and meshes can run at once, on how many different channels, and whether radar detection works beside them. This is the limit for several SSIDs on one card.
- **Bands and channels:** 2.4/5/6/60 GHz; disabled, no-IR (no AP allowed here) and radar channels; maximum power; HT/VHT/HE/EHT.
- **Cipher suites, feature flags, extended features, the regulatory domain.**
- **A verdict for each role and security mode:** yes, "likely" with the reason, or no with the reason.

The command takes these options:

```sh
axross-wifi caps                 # text
axross-wifi caps -v              # every channel, rule, feature and command
axross-wifi caps --json
axross-wifi caps --phy phy1
axross-wifi caps --record F      # also save what the kernel said (for bug reports)
axross-wifi caps --replay F      # read a recording instead of the kernel
axross-wifi caps --replay fixtures/hwsim-3radios.json   # an example
```

A recording holds your radios' MAC addresses and the SSIDs of running interfaces. Look at it before you share it.

## Profiles

A profile describes radios, networks, zones and policies:

- it lives in `~/.config/axross-wifi/profiles/NAME.toml`, mode 0600;
- it holds **no secrets**, only their names;
- the secrets are in `~/.config/axross-wifi/secrets.toml` (0600).

The commands:

```sh
axross-wifi profile new lab
axross-wifi radio add lab r1 --mac 00:11:22:33:44:55 --band 5 --channel 36 --width 80 --country DE
axross-wifi radio add lab r2 --usb 0e8d:7961              # or --phy phy2, --pci 0000:02:00.0
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid "Guest" --zone guest \
    --security wpa2-wpa3 --secret guest-psk --isolate
axross-wifi secret set guest-psk                         # asked without echo; or from stdin
axross-wifi policy add lab guest wan internet
axross-wifi profile check lab                            # validate against the radios
axross-wifi profile plan lab --configs                   # everything that would be done (secrets redacted)
```

Match a radio by its **MAC address** (`--mac`). A phy's name (`phy2`) changes when a stick is plugged in again. `channel = "auto"` takes the least busy channel from a survey when the profile is applied; without a survey it takes channel 1 or 36. Use `--dfs` to allow radar channels: the AP then waits at least a minute for the radar check.

A profile file looks like this:

```toml
format = 1
name = "lab"
ula_prefix = "fd5e:9c1a:77b2::/48"   # set on the first save (IPv6 unique local)

[[radio]]
id = "r1"
match = { mac = "00:11:22:33:44:55" }
band = "5"
channel = 36
width = 80
country = "DE"

[[network]]
id = "guest"
role = "ap"
radio = "r1"
ssid = "Guest"
security = { mode = "wpa2-wpa3", secret = "guest-psk" }
isolate_clients = true
zone = "guest"

[[zone]]
id = "guest"

[[zone]]
id = "wan"
kind = "uplink"
interfaces = ["eth0"]

[[policy]]
from = "guest"
to = "wan"
action = "internet"
```

Every key is in [DESIGN.md](DESIGN.md) § 7.2. Unknown keys are refused, so a typo does not go unnoticed.

## Networks and security

| `--role` | What | Made with |
|---|---|---|
| `ap` | an access point; several per radio as the combinations allow | hostapd, one per radio (multi-BSS) |
| `station` | joins another network (an uplink) | wpa_supplicant, plus dhcpcd (or networkd, static) |
| `mesh` | 802.11s | nl80211 join (open) or wpa_supplicant (SAE) |
| `ibss` | ad-hoc | nl80211 join (open) or wpa_supplicant (WPA2, RSN IBSS) |

| `--security` | |
|---|---|
| `open` | unencrypted (a warning says so) |
| `owe` | Enhanced Open: encrypted without a password |
| `owe-transition` | an open SSID plus a hidden OWE SSID; old devices use the open one, new ones switch to OWE |
| `wpa2` | WPA2-Personal; PMF optional when the card can do it |
| `wpa3` | WPA3-Personal (SAE, PMF required) |
| `wpa2-wpa3` | transition: WPA2 and SAE on one SSID, PMF required for SAE |
| `wpa2-enterprise`, `wpa3-enterprise` | 802.1X; hostapd's own EAP server (PEAP and TTLS with MSCHAPv2, TLS) or your RADIUS server |
| `wep` | **broken**, only with `accept_broken_wep = true`, and only when your hostapd is built with `CONFIG_WEP` |

Passphrases:

- WPA2: 8-63 printable ASCII characters.
- SAE: 8-128 characters, without `|` (hostapd reads `|` as the start of an option).

These limits are checked before anything runs. SSIDs can hold any bytes: they are written to hostapd and wpa_supplicant as hex.

**Enterprise with the internal server:**

```toml
[network.security]
mode = "wpa2-enterprise"
[network.security.eap_server]
ca_cert = "ca"                 # secret names; their values are PEM texts
server_cert = "server-cert"
private_key = "server-key"
users = [ { identity = "alice", method = "peap", secret = "alice-pw" } ]
```

```sh
axross-wifi secret set server-cert --file server.pem
axross-wifi secret set server-key --file server.key
axross-wifi secret set alice-pw
```

For a RADIUS server, write `radius = { address = "10.0.0.2", secret = "radius-secret" }` instead of the users and certificates.

## Zones and policies: what goes where

Every network is in a zone. An **uplink** zone holds the ways out: system interfaces (`eth0`) and the profile's stations.

- **Networks in one zone** reach each other.
- **Between zones nothing passes** unless a policy allows it:

| `action` | |
|---|---|
| `allow` | forwarded both ways for connections started on the `from` side |
| `nat` | to an uplink, with masquerade |
| `internet` | NAT to an uplink, but never to private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, link-local, ULA) nor the uplink's own LAN: the guest pattern |
| `deny` | explicit |

- **Host access:** per zone `host_access = "none"` (DHCP, DNS and ICMP only, the default), `"ssh"` or `"all"`.
- **Client isolation inside one SSID:** `isolate_clients = true`.

The firewall is one nftables table, `inet axross_wifi`:

- it is replaced atomically and removed atomically;
- its chains accept by default and drop only traffic that enters or leaves one of our interfaces without a policy, so Docker, VMs and your own rules are untouched;
- `axross-wifi fw show NAME` prints it.

If **another firewall** drops forwarded traffic (firewalld, ufw, Docker's FORWARD policy), our accept cannot override it. The plan says so and names the chain.

## Running a profile

```sh
axross-wifi up lab          # asks polkit (your password), then brings it up
axross-wifi status
axross-wifi log --follow
axross-wifi net down lab guest    # one network off; the rest keeps running
axross-wifi down            # everything off, cards handed back
```

**Keep or revert.** When the firewall or routing changes, `up` asks:

> Keep the firewall and routing changes? They are reverted in 30 s otherwise [y/N]

Without an answer the helper puts the old firewall and routes back, so a remote session cannot lock you out. You can also answer later with `axross-wifi confirm ID`. Answer at once with `--yes`. Scripts may skip the timer with `--no-confirm`.

The helper only changes what differs from what runs. One network can go up or down without the others noticing, unless they share a radio: that radio's hostapd restarts.

If the helper crashes or is killed, it cleans up on its next start from its journal (`/run/axross-wifi/state.json`):

- the programs are stopped;
- our interfaces, routes, rules and table are removed;
- the forwarding sysctls are restored;
- the cards are handed back.

## Routes and suggestions

```sh
axross-wifi routes suggest lab
axross-wifi routes suggest lab --apply nat-guest-wan
```

Each suggestion explains itself and says which profile change it makes. The suggestions are:

- **NAT to an uplink** for a zone that has no way out. When the profile has no uplink, the host's default route is offered.
- **Policy routing** when a network leaves through an uplink that is not the host's default route. It uses rules `from SUBNET lookup main suppress_prefixlength 0` and `from SUBNET lookup TABLE` (tables 31000-31099, protocol 213). For a Wi-Fi uplink, the gateway is taken from its DHCP lease and followed.
- **A second card** when a station and an AP share a one-channel radio.
- **A free subnet** when a fixed one clashes with the host.
- **IPv6**: the networks get unique local addresses. To the internet they use IPv4, or NAT66 if you switch it on (`nat66 = true`).
- **Another firewall in the way.**

IPv4 subnets come from `10.42.0.0/16` (configurable). Each network gets a /24 that does not overlap anything the host uses. The router is `.1` and DHCP hands out `.100`-`.199`. A Wi-Fi uplink's DHCP client never takes over the host's default route unless you set `default_route = true`.

## Channel survey

```sh
axross-wifi scan phy1
axross-wifi scan phy1 --show-networks
```

The survey lists per channel the number of networks seen, the strongest signal, the busy time and the noise floor, and recommends the least busy usable channel per band. `--show-networks` also lists the SSIDs seen, on screen only.

**No monitor interface is made and no frames are captured.** Channel planning does not need it.

## Autostart

```sh
axross-wifi autostart enable lab     # the profile and its secrets go to /var/lib/axross-wifi (root, 0600)
axross-wifi autostart disable
```

Without autostart, nothing survives a reboot.

## The GUI

```sh
axross-wifi-manager                # this machine's radios
axross-wifi-manager --demo         # three simulated radios and an example profile; no files touched
axross-wifi-manager --replay F     # radios from a recording
```

The look is the Hallmark "Console" theme of the axross apps: graphite (dark) or paper (light). Amber marks your networks and actions; blue marks what the hardware and kernel report.

- **Top bar:** profile, New, Save, Delete (asks again), **Apply**, Stop, and the helper's state.
- **Canvas:** radios, networks, zones and uplinks. To build, drag a wire from a port:
  - a network's left port to a radio;
  - its right port to a zone;
  - a zone's port to another zone or an uplink, which makes a policy.

  Click a policy to change or remove it. Delete removes the selected node. Drag the background or scroll to pan, and Ctrl+scroll to zoom. Nodes with problems are outlined red, with the reasons on hover.
- **Networks:** the list, and an editor for the selected network. You can store its passphrase here.
- **Firewall:** the zone matrix (from × to), host access, NAT66, and the generated ruleset.
- **Radios:** the profile's radio settings, "use this card", the survey and the capability cards.
- **Log:** the units and the helper's log.

Below every tab, the findings update live with each change.

When the firewall or routing changed, a dialog asks **"Keep these changes?"** and counts down.

## Other network managers

| Manager | What happens to a selected card |
|---|---|
| NetworkManager | released for the runtime (`SetManaged`), managed again on stop |
| systemd-networkd | a runtime `Unmanaged=yes` file, removed on stop |
| iwd | **refused**: iwd cannot release a card while it runs. Add `-P phyN` to iwd's command line (an `iwd.service` drop-in) and restart iwd |
| a wpa_supplicant or dhcpcd of its own | refused, with the process named |

**The interfaces we create** (`axw*`) are kept away from NetworkManager and networkd by a runtime udev rule.

**A system dhcpcd** in manager mode would also act on them. The plan warns; add `denyinterfaces axw*` to `/etc/dhcpcd.conf`.

**The card carrying your internet stays yours:** it is refused unless the profile says `allow_uplink_takeover = true`.

## Privacy and security

- **No telemetry, and no network access of its own.**
- **Least privilege:**
  - the GUI and the CLI run as you;
  - the helper runs as root, polkit asks first, it follows an allowlist and validates every parameter;
  - its systemd unit has a bounded capability set and a read-only system.
- **Secrets never appear in a command line, an environment, a log line or a plan you print.**
  - In the generated files WPA2 keys are the derived PSK. SAE passwords appear only as hostapd needs them, in 0600 files on tmpfs, deleted on stop.
  - Log lines are redacted, and client MAC addresses are cut to their vendor part.
- **No injection:** SSIDs, EAP identities and passwords are written as hex; every other value is checked first.
- Details: [DESIGN.md](DESIGN.md) § 0 and § 8.

## Troubleshooting

- **"iwd manages wlan1":** see [Other network managers](#other-network-managers).
- **"channel 36 does not allow an AP here (no-IR …)":** set the radio's `country`. The world domain allows no AP on 5 GHz.
- **"… cannot run these interfaces together":** the card's interface combination does not allow it. `axross-wifi caps` shows the limits.
- **Clients connect but get nowhere:** check `axross-wifi profile check NAME` for a foreign firewall warning, and `axross-wifi routes suggest NAME`.
- **The helper is not reachable:** is it installed (`dist/install.sh`)? `journalctl -u axross-wifi-helper` shows its log.

## Building and testing

```sh
cargo build --release
cargo test --workspace          # no hardware, no root: fixtures, fakes, headless GUI
cargo clippy --workspace --all-targets -- -D warnings
```

CI also runs these:

- the supply-chain gate (`security/`);
- the mac80211_hwsim scenarios (`scripts/ci/hwsim-scenarios.sh`): real hostapd, wpa_supplicant, dnsmasq, dhcpcd and nft, with clients in network namespaces;
- the D-Bus and polkit path as a user (`scripts/ci/hwsim-dbus.sh`).

To regenerate the nl80211 constants from a kernel header, run `python3 -I scripts/gen_nl80211_consts.py PATH/nl80211.h`.

Architecture: [DESIGN.md](DESIGN.md). Open questions: [QUESTIONS.md](QUESTIONS.md).
