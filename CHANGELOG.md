# Changelog

axross-wifi-manager brings up and manages several Wi-Fi networks at once on Linux.

## 0.1.0 - 2026-12-31

The first release, a preview (a GitHub pre-release). Linux only (x86_64, systemd, glibc 2.34 or later).

**Read before installing:** it has been tried only with simulated radios (mac80211_hwsim), never on real Wi-Fi
cards; try it where you can reach the machine without Wi-Fi. There is no arm64 build. The program does not look
for updates. Every local user can read the helper's status and log; clients of your networks can ask your
computer's name resolver. After a crash or restart of the helper the autostart profile comes back only if it was what ran.
If you lose the network: `sudo axross-wifi down`, or `sudo systemctl stop axross-wifi-helper`.

### Release files
- A `.deb`, an `.rpm` and an archive with `install.sh` / `uninstall.sh` (both list what they do, never overwrite
  foreign files, and remove exactly what they wrote); `SHA256SUMS`, its Ed25519 signature and GitHub's build
  provenance.
- Man pages, icons, `--self-test` in all three programs.

### Fixed (since the last preview state)
- The autostart profile is brought up again after the helper crashed, was killed or was restarted (by
  `needrestart` too), if it was what ran; only by the service's own restart, at most 3 times in 10 minutes, never
  after `down` or `systemctl stop`, and not over a card that carries a remote session.
- Where polkit cannot ask (SSH, no agent), the refusal says to use `sudo`.
- The archive's `install.sh` takes no folder argument (it could run a script lying beside the archive), and says
  when autostart is off. The `.rpm` owns its documentation folder.
- The helper under systemd lost its journal when it crashed, was killed or restarted (systemd removed
  `/run/axross-wifi`), so the next start could not undo what was left: interfaces, routes, forwarding settings,
  firewall tables, cards. The folder is now kept (`RuntimeDirectoryPreserve`).

### Added
- **Languages: German, English, Polish, Spanish.** The window, the command line (`--help` and every message), the polkit prompts, the menu entry, the AppStream texts and the READMEs. The language is your system's (German when it is none of the four); `--lang xx`, else `AXROSS_LANG`, else the list in the window's top bar change it, in this order (the window switches at once and remembers it). SSIDs, interface names, MAC addresses, country codes and the words of hostapd, wpa_supplicant and nl80211 are shown as they are; `--json` and the helper's log stay English. The catalogs are checked in CI (`scripts/kit/check_catalogs.py`).
- **Capabilities over nl80211** (own netlink layer, no privileges):
  - interface types and combinations, bands and channels, HT/VHT/HE/EHT;
  - ciphers, features, the regulatory domain, device facts from sysfs;
  - a verdict for every role and security mode;
  - `axross-wifi caps` with `--json`, `-v`, `--phy`, `--record` and `--replay`.
- **Profiles (TOML)** with radios, networks, zones and policies. Secrets are kept by name, in the desktop's keyring (Secret Service) or else a separate 0600 file. A random ULA prefix is set on the first save.
- **Validation** against the radios: the kernel's interface-combination rule, channels and widths, DFS opt-in, the security each card can do, subnet clashes, the secret rules.
- **Networks:**
  - access points, several per radio (hostapd multi-BSS);
  - stations with dhcpcd, networkd or static addresses;
  - open mesh and IBSS (nl80211), SAE mesh and RSN IBSS (wpa_supplicant);
  - every security mode: open, OWE, OWE transition, WPA2, WPA3-SAE, WPA2/3 transition, Enterprise with hostapd's EAP server or RADIUS, and WEP only after an explicit acknowledgement.
- **Addressing:** IPv4 subnets around the host's, ULA /64s with RA/DHCPv6 modes; dnsmasq per network, or networkd's DHCP server.
- **Zones and policies with nftables:**
  - one table `inet axross_wifi`, replaced and removed atomically, never touching other tables;
  - allow, NAT, internet-only (no private destinations) and deny;
  - host access per zone;
  - other firewalls that drop forwarded traffic are detected.
- **Routing:** per-interface forwarding, and policy routing for uplinks other than the host's default route.
- **Route suggestions**, each with its explanation and the profile change it makes.
- **The privileged helper**, a D-Bus service with polkit and an allowlist:
  - it changes only what differs (reconcile);
  - it supervises the programs with restarts;
  - keep-or-revert: a change not kept in time (or reverted on request) goes back exactly to the last confirmed state, the whole change, cards included;
  - it keeps a journal and cleans up after a crash;
  - it takes cards from NetworkManager and systemd-networkd and hands them back; from iwd only with your permission (a runtime drop-in, undone on stop);
  - it refuses the uplink card and the card that carries your SSH session unless you allow it explicitly, and then only with keep-or-revert;
  - scans run apart from changes, rate-limited per user, results only to the asker;
  - it has autostart.
- **Bridging into a wired LAN** (an existing bridge or an unaddressed port), AP and client bridge, with isolation in an nft bridge table.
- **A hardened DHCP client for Wi-Fi uplinks:** routes pushed by the upstream (options 121/249, TunnelVision, CVE-2024-3661) and its IPv6 RAs are ignored; the gateway goes into the uplink's own routing table.
- **Forwarding guards:** forwarding is switched on only where needed, and an interface that was not a router before forwards only to and from our networks (IPv4 and IPv6, with `accept_ra = 2`).
- **Multi-radio cards** (Linux 6.12 `WIPHY_RADIOS`): each radio's own combinations are read and checked.
- **No rogue routers:** our interfaces take no router advertisements or redirects, and the firewall accepts only the ICMP types a network needs.
- **Hostile leases:** a Wi-Fi uplink whose lease would take over routes (a wide mask, a router outside its subnet, a subnet over the host's networks or a VPN endpoint) is taken down.
- **System dhcpcd managers** are detected (also with dhcpcd 9+'s rewritten titles) and refuse the plan until they are told to leave our interfaces alone.
- **Sessions over tunnels:** a card that carries an SSH or mosh session, also one through a VPN that rides on it, is protected; a change that takes it cannot be kept at once.
- **The CLI** with every action of the GUI.
- **The GUI** (Hallmark Console look): a canvas built with wires between ports, a networks editor, a firewall matrix, radios with the survey, the log, and a keep-or-revert dialog with "Revert now". `--demo` mode. Helper calls never block the window (time limits on every call). README screenshots rendered without a GPU in CI.
- **The window gives the terminal back:** `axross-wifi-manager` started from a terminal goes to the background (a session of its own, its output in `~/.local/state/axross-wifi-manager/detached.log`) and the prompt comes back at once; a start that fails at once still says why there. `--foreground` (`-F`) or `--debug` keeps it in the terminal; it also stays without a terminal, under systemd and without a display. The CLI and the helper never go to the background.
- **Tests:**
  - unit tests;
  - a mac80211_hwsim fixture built after the driver's source;
  - the executor against a fake machine;
  - headless GUI frames;
  - CLI end to end;
  - CI scenarios on mac80211_hwsim with real hostapd, wpa_supplicant, dnsmasq, dhcpcd and nft, and through D-Bus and polkit (with dhcpcd in the real systemd unit and a keyring).
