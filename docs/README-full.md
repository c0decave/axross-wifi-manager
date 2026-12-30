**English** | [Deutsch](README-full_de.md) | [Polski](README-full_pl.md) | [Español](README-full_es.md)

# axross-wifi-manager: the full README

axross-wifi-manager brings up **several Wi-Fi networks at once** on Linux:

- access points, several SSIDs on one card where the hardware allows it;
- stations, i.e. Wi-Fi uplinks;
- 802.11s mesh and IBSS (ad-hoc);
- a channel survey for planning.

It checks what each USB stick or PCIe card supports. It plans addresses, DHCP and DNS, suggests and sets routes, and sets nftables rules for "what goes where". There is a GUI (egui, with a canvas to build the setup) and a CLI that can do everything the GUI does.

**Status:** 0.1.0, a preview: everything described here is built and unit-tested; CI runs the scenarios against simulated radios (mac80211_hwsim), but **it has never run on real cards.**

![The canvas](screenshots/canvas.png)

Contents:

- [How it works](#how-it-works)
- [Install](#install)
- [Radios](#radios-axross-wifi-caps)
- [Profiles](#profiles)
- [Networks and security](#networks-and-security)
- [Bridging into your LAN](#bridging-into-your-lan)
- [Zones and policies](#zones-and-policies-what-goes-where)
- [Running a profile](#running-a-profile)
- [Routes and suggestions](#routes-and-suggestions)
- [Channel survey](#channel-survey)
- [Autostart](#autostart)
- [The GUI](#the-gui)
- [Other network managers](#other-network-managers)
- [Privacy and security](#privacy-and-security)
- [Languages](#languages)
- [Troubleshooting](#troubleshooting)
- [Building and testing](#building-and-testing)

## How it works

There are three parts:

- `axross-wifi` (the CLI) and `axross-wifi-manager` (the GUI) run as you. They read the radios and edit profiles, which are TOML files in `~/.config/axross-wifi/`.
- `axross-wifi-helper` runs as root under systemd. It is started on demand over D-Bus, asks polkit before every change, and does only what its allowlist permits:
  - create and delete `axw*` interfaces;
  - start hostapd, wpa_supplicant, dnsmasq and dhcpcd;
  - set addresses, routes (protocol 213) and forwarding;
  - make bridges `axwbr*` when you bridge a network into a wired port;
  - write the nftables tables `inet axross_wifi` (and `bridge axross_wifi` for isolated bridged networks);
  - take cards from NetworkManager, systemd-networkd or (with your permission) iwd and give them back.
- Your profile goes to the helper as text. The helper checks it again and builds the same plan you saw.

The details are in [DESIGN.md](DESIGN.md).

## Install

You need these from your distribution: `hostapd`, `wpa_supplicant` (`wpasupplicant` on Debian/Ubuntu), `dnsmasq` (`dnsmasq-base` on Debian/Ubuntu), `dhcpcd` (`dhcpcd-base` on Debian/Ubuntu), `nftables`, `iw`, systemd, polkit and D-Bus. Nothing of these is bundled: the helper uses your distribution's programs (dnsmasq keeps its own privilege drop to its user). When one is missing, `profile check` and `up` say which package to install.

**AppArmor.** Where the distribution confines dnsmasq with an enforced AppArmor profile (`/etc/apparmor.d/usr.sbin.dnsmasq`), that profile must allow our instances' folder: `dist/install.sh` installs `dist/apparmor/usr.sbin.dnsmasq.axross-wifi` (`/run/axross-wifi/** rw`) as `/etc/apparmor.d/local/usr.sbin.dnsmasq.d/axross-wifi`, includes it from the profile's local override and reloads the profile, only when it is loaded (one you disabled stays disabled). Packages do the same. Without it dnsmasq fails at start and the apply goes back.

Linux only (x86_64, systemd, glibc 2.34 or later). Download from the [releases](https://github.com/c0decave/axross-wifi-manager/releases):

```sh
# Debian 12+, Ubuntu 24.04+
sudo apt install ./axross-wifi-manager_0.1.0_amd64.deb
# Fedora (AlmaLinux / RHEL 9 with EPEL)
sudo dnf install ./axross-wifi-manager-0.1.0-1.x86_64.rpm
# any other distribution with systemd
tar xzf axross-wifi-manager-0.1.0-linux-x86_64.tar.gz
sudo ./axross-wifi-manager-0.1.0-linux-x86_64/install.sh
sudo /usr/share/axross-wifi-manager/uninstall.sh    # removes it again (--purge: also the autostart profile)
```

The archive scripts list every file and ask first; they never overwrite a file they did not write. Packages install the programs they need; with the archive install hostapd, wpa_supplicant, dnsmasq, dhcpcd, nftables and iw yourself. The program never looks for updates and never replaces itself: update with your package manager or a new download.

### Known limits of 0.1.0

- Tried only with simulated radios. Real cards and drivers (USB sticks above all) may behave differently.
- No arm64 build.
- Moving from the archive to a package (or removing and installing again) switches autostart off: run `axross-wifi autostart enable NAME` again.
- After a crash or restart of the helper the autostart profile is brought up again only if it was what ran, at most 3 times in 10 minutes (not after `down`, `systemctl stop`, or another profile).
- Ubuntu 22.04: the .deb does not install there (no dhcpcd-base package); 24.04 and later.
- Every local user can read the helper's status and log (network names and rules, no passwords).
- Clients of your networks ask your computer's name resolver, so they can learn names it knows (VPN, /etc/hosts).
- `apt remove` and `dnf remove` keep the autostart profile with its passwords: `sudo rm -rf /var/lib/axross-wifi` (or `apt purge`).
- If you lose the network: `sudo axross-wifi down` (over SSH `axross-wifi` needs `sudo`), or `sudo systemctl stop axross-wifi-helper`; a reboot undoes everything except autostart (`sudo systemctl disable axross-wifi-autostart`).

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
- **Interface combinations:** how many APs, stations and meshes can run at once, on how many different channels, and whether radar detection works beside them. This is the limit for several SSIDs on one card. On a multi-radio card (Linux 6.12 and later, e.g. some Wi-Fi 7 cards) each physical radio's own limits are shown and checked too.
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

A recording holds your radios' MAC addresses and the SSIDs of running interfaces (it is written 0600). Look at it before you share it.

## Profiles

A profile describes radios, networks, zones and policies:

- it lives in `~/.config/axross-wifi/profiles/NAME.toml`, mode 0600;
- it holds **no secrets**, only their names;
- the secrets are in your **desktop's keyring** (GNOME Keyring, KWallet, KeePassXC: anything that offers the Secret Service), as items "axross-wifi: NAME". Without a keyring (a server, a plain console) they go to `~/.config/axross-wifi/secrets.toml` (0600). `AXW_SECRETS=file` or `AXW_SECRETS=keyring` chooses explicitly.

The commands:

```sh
axross-wifi profile new lab
axross-wifi radio add lab r1 --mac 00:11:22:33:44:55 --band 5 --channel 36 --width 80 --country DE
axross-wifi radio add lab r2 --usb 0e8d:7961              # or --phy phy2, --pci 0000:02:00.0
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid "Guest" --zone guest \
    --security wpa2-wpa3 --secret guest-psk --isolate
axross-wifi secret set guest-psk                         # asked without echo; or from stdin (read whole)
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
- EAP passwords: 8-128 characters; private-key passwords 4-128.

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

**Enterprise as a station** (an uplink into an 802.1X network): give the CA and the server's name, so that only that server is accepted. Without `server_domain` any certificate of that CA passes, and an evil twin with a certificate from a public CA could collect your password; the plan warns.

```toml
[network.security.eap]
method = "peap"
identity = "alice"
secret = "alice-pw"
ca_cert = "corp-ca"
server_domain = "radius.example.org"     # or: axross-wifi net set NAME ID --server-domain radius.example.org
```

## Bridging into your LAN

Instead of a subnet of its own, a network can join your **wired LAN**: its clients then get addresses from the LAN's router, like any wired device.

```sh
axross-wifi zone add lab lan --uplink --if br0
axross-wifi net add lab home --role ap --radio r1 --ssid Home --zone lan --security wpa3 --secret home-sae --bridge br0
```

- `--bridge br0`: into a bridge that exists already.
- `--bridge eth1`: into a wired port **without addresses**; the helper makes a bridge `axwbr0` around it and takes it apart on stop. A port that has addresses (or carries your SSH session) is refused: make a bridge with it yourself and name the bridge.
- A bridged network goes into an **uplink zone** (it is part of that LAN). There is no DHCP of ours and no zone policy: its traffic is switched, not routed. **Its clients are full members of that LAN**: they cannot announce themselves as its router or DHCP server (those packets are dropped), but they can reach everything on it.
- `--isolate` keeps its clients apart from each other and from our other ports in the same bridge (an nftables `bridge` table).
- The host itself is **not** on the LAN of a bridge the helper made (`axwbr*`): nothing that comes in on it reaches the host. A bridge of your own (`br0`) stays your business.
- A **station** can be bridged too (a client bridge, 4-address mode), but only into an access point that accepts 4-address frames (WDS); most home routers do not.
- If the `br_netfilter` module is loaded, other firewalls' rules also see bridged traffic; the plan warns.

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
- DHCP and DNS are answered only on each network's own router address;
- **forwarding** is switched on only where needed: IPv4 per interface; where it was off on one of your interfaces before, a guard rule lets that interface forward only to and from our networks, so it does not become a router between your other networks. IPv6 forwarding has only a global switch; when it was off, a guard rule does the same for IPv6, and your interfaces keep their router advertisements (`accept_ra = 2`). Everything goes back on stop;
- `axross-wifi fw show NAME` prints the ruleset for a profile, `axross-wifi fw show` the one that runs.

- the host takes no router advertisement or redirect from our networks: the firewall table that drops them is in place before our first interface exists, and every interface of ours has `accept_ra = 0` and `accept_redirects = 0` from the moment the kernel makes it (also hostapd's further SSID interfaces after a restart). A guest, or a café's network on a Wi-Fi uplink, cannot become this machine's router;
- "internet only" also keeps out of a Wi-Fi uplink's own LAN, as soon as its lease is in.

If **another firewall** drops forwarded traffic (firewalld, ufw, Docker's FORWARD policy), or drops what our clients send the host (firewalld's and ufw's input policy: no DHCP, no DNS), our accept cannot override it. The plan says so, names the chain and gives the exact command (`firewall-cmd …`, `ufw allow …`).

## Running a profile

```sh
axross-wifi up lab          # asks polkit (your password), then brings it up
axross-wifi status
axross-wifi log --follow
axross-wifi net down lab guest    # one network off; the rest keeps running
axross-wifi down            # everything off, cards handed back
```

**Over SSH, on a plain console, or without a polkit agent** nobody can ask you for the password, so `up`, `down` and every other change is refused: run them with `sudo`. Root has profiles and secrets of its own (`/root/.config/axross-wifi/`); `sudo -E` with your folder is refused. `sudo axross-wifi down` needs no profile.

**Keep or revert.** When anything changes, `up` asks:

> Keep these changes? Everything goes back to the last confirmed state in 30 s otherwise [y/N]

"No" reverts at once; no answer reverts when the time is up. **Revert means the whole change**: networks, programs, cards taken from the system, sysctls, routes and the firewall go back exactly to the last state you kept, or, if you never kept one, everything is taken down and every card handed back. A second `up` while one is pending keeps the same way back. You can also answer later with `axross-wifi confirm ID` or `axross-wifi revert ID`; the GUI has **Keep** and **Revert now**. Answer at once with `--yes`. Scripts may skip the timer with `--no-confirm`. The time is the profile's `confirm_seconds` (default 30).

**Your own connection.** A card that carries a connection from another machine right now (your SSH or mosh session, also one through a VPN that rides on that card) is never taken unless the radio says `force_session_takeover = true` (`radio add … --force-session`), and even then only with the keep-or-revert question: if taking it cuts your session and you cannot answer, the card is handed back when the time is up and you can log in again. The same holds for the card of the host's internet connection, also when the default route goes through a VPN on that card (`allow_uplink_takeover`, `--allow-uplink`). `up --yes` refuses such a profile: the question must come through the session itself, and the change cannot be kept within its first 5 seconds. Anything typed before the question is thrown away, and the answer is the word `keep`, not a single key. A second `up` while such a change is pending still needs the question. The autostart at boot takes what the profile allows (nobody is there to answer).

The helper only changes what differs from what runs. One network can go up or down without the others noticing, unless they share a radio: that radio's hostapd restarts.

If the helper crashes or is killed, it cleans up on its next start from its journal (`/run/axross-wifi/state.json`):

- the programs are stopped (only if pid, program and start time still match: never another program that got the same pid);
- our interfaces, bridges, routes, rules and tables are removed;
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

IPv4 subnets come from `10.42.0.0/16` (configurable, private address space only). Each network gets a /24 that does not overlap anything the host uses. The router is `.1` and DHCP hands out `.100`-`.199`. A Wi-Fi uplink's DHCP client never takes over the host's default route unless you set `default_route = true`, and it **ignores routes pushed by the upstream network** (DHCP options 121/249, the TunnelVision attack, CVE-2024-3661) and IPv6 router advertisements there (dhcpcd and networkd alike; the interface itself takes no RAs). A **hostile lease** — a mask wider than /16 (wider than /24 for public addresses), a router outside its subnet, a subnet over your other networks, your VPN's server or your DNS servers — takes the uplink down within about two seconds (`axross-wifi status` says why), also while another apply runs. For those seconds its route exists: dhcpcd installs the subnet route before anyone can look at the lease. Within that rule a hotspot can still reach addresses on its own link only.

When a zone has no IPv6 way out, its router advertisements say "no default router", so clients keep using IPv4 for the internet.

## Channel survey

```sh
axross-wifi scan phy1
axross-wifi scan phy1 --show-networks
```

The survey lists per channel the number of networks seen, the strongest signal, the busy time and the noise floor, and recommends the least busy usable channel per band. `--show-networks` also lists the SSIDs seen, on screen only: the result goes only to you, once, and is never in the helper's status or log.

A scan needs an interface of that radio that is up; the helper makes a temporary one only on a radio your running profile owns, never on a card of the system. A radio that runs one of your access points is not scanned (it would leave its channel for seconds). Each user may scan one radio at a time, at most every 10 seconds; scans never delay an apply or a confirmation.

**No monitor interface is made and no frames are captured.** Channel planning does not need it.

## Autostart

```sh
axross-wifi autostart enable lab     # the profile and its secrets go to /var/lib/axross-wifi (root, 0600)
axross-wifi autostart disable
```

Without autostart, nothing survives a reboot.

If the helper crashes, is killed or is restarted (also by `needrestart` after a library update), it brings the autostart profile up again when that was what ran: not after `down`, not after `systemctl stop`, not while you keep another profile running, and not over a card that carries a remote session at that moment. Moving from the archive to a package, or removing and installing again, switches autostart off: enable it again.

## The GUI

```sh
axross-wifi-manager                # this machine's radios
axross-wifi-manager --demo         # three simulated radios and an example profile; no files touched
axross-wifi-manager --replay F     # radios from a recording
axross-wifi-manager --foreground   # stay in the terminal (also -F)
```

Started from a terminal, the window goes to the background and the prompt comes back at once: the program starts itself again in a session of its own (no hang-up when the terminal closes), its output appended to `~/.local/state/axross-wifi-manager/detached.log` (0600). The terminal waits up to two seconds for the window: a start that fails at once (no display it can open, say) prints its error there and exits 1. It stays in the terminal with `--foreground` (`-F`) or `--debug`, when neither stdout nor stderr is a terminal (a desktop entry, a script reading its output), under systemd, and without `DISPLAY` or `WAYLAND_DISPLAY`. Only the window does this: `axross-wifi` and the helper never go to the background.

The look is the Hallmark "Console" theme of the axross apps: graphite (dark) or paper (light). Amber marks your networks and actions; blue marks what the hardware and kernel report.

- **Top bar:** profile, New, Save, Delete (asks again), **Apply**, Stop, the helper's state, the theme and the **language** list (System, Deutsch, English, Polski, Español).
- **Canvas:** radios, networks, zones and uplinks. To build, drag a wire from a port:
  - a network's left port to a radio;
  - its right port to a zone;
  - a zone's port to another zone or an uplink, which makes a policy.

  Click a policy to change or remove it. Delete removes the selected node. Drag the background or scroll to pan, and Ctrl+scroll to zoom. Nodes with problems are outlined red, with the reasons on hover.
- **Networks:** the list, and an editor for the selected network (also "Bridge into LAN"). You can store its passphrase here (into your keyring).
- **Firewall:** the zone matrix (from × to), host access, NAT66, and the generated ruleset.
- **Radios:** the profile's radio settings (with the two takeover switches, each with its warning), "use this card", the survey and the capability cards.
- **Log:** the units and the helper's log.

Below every tab, the findings update live with each change.

When a change is pending, a dialog asks **"Keep these changes?"** with **Keep** and **Revert now**, and counts down with the helper's clock (also for a change made from the CLI). If iwd holds a card, a button asks your permission to restart iwd without it.

| | |
|---|---|
| ![Networks](screenshots/networks.png) | ![Firewall](screenshots/firewall.png) |
| ![Radios](screenshots/radios.png) | |

## Other network managers

| Manager | What happens to a selected card |
|---|---|
| NetworkManager | released for the runtime (`SetManaged`), managed again on stop |
| systemd-networkd | a runtime `Unmanaged=yes` file, removed on stop |
| iwd | iwd cannot release a card while it runs. **With your permission** (`up` asks; or `release_from_iwd = true`, `radio add … --release-from-iwd`) the helper writes a runtime drop-in for `iwd.service` that adds `-P phyN` to iwd's command line as systemd runs it (your own drop-ins kept) and restarts iwd (its other connections drop for a moment); it checks that iwd let go. On stop or revert the drop-in is removed and iwd restarted again. Without permission: refused |
| a wpa_supplicant or dhcpcd of its own | refused, with the process named |

**The interfaces we create** (`axw*`) are kept away from NetworkManager and networkd by a runtime udev rule.

**A system dhcpcd** in manager mode (Debian/Ubuntu `dhcpcd-base`, Arch, Raspberry Pi OS) would start DHCP on our interfaces too, where a Wi-Fi guest could answer as this host's DHCP server, DNS and router. So the plan is **refused** until `/etc/dhcpcd.conf` says `denyinterfaces axw*` (then `systemctl restart dhcpcd`). A Wi-Fi uplink cannot use dhcpcd at all while a manager runs (ours would hand the interface over to it): use `client = "networkd"` or `"static"`.

**The card carrying your internet stays yours:** it is refused unless the radio says `allow_uplink_takeover = true` (`--allow-uplink`, with a warning). **The card carrying your SSH session** is refused unless `force_session_takeover = true` (`--force-session`), and then only with keep-or-revert (see [Running a profile](#running-a-profile)).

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

## Languages

The window, the command line (`--help` and every message) and the polkit prompts speak German, English, Polish and Spanish. The language is the first of these that decides:

1. `--lang de|en|pl|es` on the command line (also `--lang=pl`);
2. `AXROSS_LANG`;
3. the language chosen in the window's top bar, kept in `~/.config/axross-wifi/settings.json` (the window switches at once; "System" means: not chosen);
4. the locale (`LC_ALL`, `LC_MESSAGES`, `LANG`);
5. German.

SSIDs, interface names, MAC addresses, country codes and what hostapd, wpa_supplicant, nl80211 and the system say are shown as they are, never translated. What a program reads (`--json`, the helper's log and journal lines) stays English. The texts live in `crates/axross-wifi-core/i18n/` (one catalog per language; `scripts/kit/check_catalogs.py` checks in CI that they are complete).

## Troubleshooting

- **"iwd manages wlan1":** see [Other network managers](#other-network-managers).
- **"dnsmasq is not installed (package dnsmasq-base …)":** install the package named; nothing is bundled.
- **"wlan1 carries a connection from another machine right now":** that is probably your SSH session (or a VPN on that card). Use another card, or see `--force-session`.
- **"uplink axw1s0 taken down: …":** its network handed out a lease that would have taken over routes of this host. Use another network.
- **Clients get no address on Fedora (firewalld) or with ufw:** the plan names the command that lets DHCP and DNS through.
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
- the D-Bus and polkit path as a user (`scripts/ci/hwsim-dbus.sh`), with dhcpcd inside the real systemd unit and secrets in a keyring;
- the README screenshots, drawn without a GPU and compared with the committed ones (`AXW_SCREENSHOTS=docs/screenshots cargo test -p axross-wifi-gui screenshots -- --ignored` renders them again).

To regenerate the nl80211 constants from a kernel header, run `python3 -I scripts/gen_nl80211_consts.py PATH/nl80211.h`.

Architecture: [DESIGN.md](DESIGN.md). Decisions: [QUESTIONS.md](QUESTIONS.md).
