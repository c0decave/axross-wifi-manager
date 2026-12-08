# Changelog

axross-wifi-manager brings up and manages several Wi-Fi networks at once on Linux.

## Unreleased

### Added
- **Capabilities over nl80211** (own netlink layer, no privileges):
  - interface types and combinations, bands and channels, HT/VHT/HE/EHT;
  - ciphers, features, the regulatory domain, device facts from sysfs;
  - a verdict for every role and security mode;
  - `axross-wifi caps` with `--json`, `-v`, `--phy`, `--record` and `--replay`.
- **Profiles (TOML)** with radios, networks, zones and policies. Secrets are kept by name in a separate 0600 file. A random ULA prefix is set on the first save.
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
  - it reverts firewall and routing changes not confirmed in time;
  - it keeps a journal and cleans up after a crash;
  - it takes cards from NetworkManager and systemd-networkd and hands them back;
  - it refuses iwd-managed cards and the uplink card;
  - it has autostart.
- **The CLI** with every action of the GUI.
- **The GUI** (Hallmark Console look): a canvas built with wires between ports, a networks editor, a firewall matrix, radios with the survey, the log, and a keep-or-revert dialog. `--demo` mode.
- **Tests:**
  - unit tests;
  - a recorded mac80211_hwsim fixture;
  - the executor against a fake machine;
  - headless GUI frames;
  - CLI end to end;
  - CI scenarios on mac80211_hwsim with real hostapd, wpa_supplicant, dnsmasq, dhcpcd and nft, and through D-Bus and polkit.
