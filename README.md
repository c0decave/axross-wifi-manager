**English** | [Deutsch](README_de.md) | [Polski](README_pl.md) | [Español](README_es.md)

# axross-wifi-manager

Bring up and manage **several Wi-Fi networks at once** on Linux. You get access points with several SSIDs per card, Wi-Fi uplinks, 802.11s mesh and IBSS, and a channel survey for planning.

It checks what each USB stick or PCIe card can do, plans addresses, DHCP and DNS, suggests routes and sets nftables rules for "what goes where". It comes as an egui GUI with a canvas to build the setup, and as a CLI with the same actions. Changes go through a small privileged helper (systemd + polkit) with an allowlist.

**Status: 0.1.0, a preview.** Everything is built and unit-tested; CI runs the scenarios against simulated radios (mac80211_hwsim, with real hostapd, wpa_supplicant, dnsmasq, dhcpcd and nft), but it has **never run on real Wi-Fi cards**. Try it where you can reach the machine without Wi-Fi.

![The canvas: radios, networks, zones and uplinks, with the policies between them](docs/screenshots/canvas.png)

| Networks | What goes where | Radios |
|---|---|---|
| ![Networks](docs/screenshots/networks.png) | ![Firewall](docs/screenshots/firewall.png) | ![Radios](docs/screenshots/radios.png) |

(The demo mode on simulated radios; CI renders these with a software rasterizer and checks the committed ones are current. The same pictures in [German](docs/screenshots/canvas-de.png), [Polish](docs/screenshots/canvas-pl.png) and [Spanish](docs/screenshots/canvas-es.png) are in `docs/screenshots/`.)

**Languages:** German, English, Polish and Spanish, in the window, on the command line (`--help` too) and in these READMEs. The language is your system's (German when it is none of the four); `--lang xx`, else `AXROSS_LANG`, else the list in the window's top bar change it (in this order; the window switches at once and remembers it).

## Install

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

## Known limits of 0.1.0

- Tried only with simulated radios. Real cards and drivers (USB sticks above all) may behave differently.
- No arm64 build.
- Moving from the archive to a package (or removing and installing again) switches autostart off: run `axross-wifi autostart enable NAME` again.
- After a crash or restart of the helper the autostart profile is brought up again only if it was what ran, at most 3 times in 10 minutes (not after `down`, `systemctl stop`, or another profile).
- Ubuntu 22.04: the .deb does not install there (no dhcpcd-base package); 24.04 and later.
- Every local user can read the helper's status and log (network names and rules, no passwords).
- Clients of your networks ask your computer's name resolver, so they can learn names it knows (VPN, /etc/hosts).
- `apt remove` and `dnf remove` keep the autostart profile with its passwords: `sudo rm -rf /var/lib/axross-wifi` (or `apt purge`).
- If you lose the network: `sudo axross-wifi down` (over SSH `axross-wifi` needs `sudo`), or `sudo systemctl stop axross-wifi-helper`; a reboot undoes everything except autostart (`sudo systemctl disable axross-wifi-autostart`).

## Quickstart

From source (Rust 1.95 or newer, Linux), with hostapd, wpa_supplicant, dnsmasq, dhcpcd and nftables installed (your distribution's; a missing one is named with its package):

```sh
cargo build --release
sudo dist/install.sh target/release          # helper, D-Bus, polkit and systemd files

axross-wifi caps                             # what every radio supports
axross-wifi-manager --demo                   # the GUI on simulated radios
axross-wifi-manager                          # the GUI on yours (from a terminal it goes to the background; -F keeps it)

axross-wifi profile new lab
axross-wifi radio add lab r1 --phy phy1 --channel 6 --country DE
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid Guest --zone guest --security wpa2-wpa3 --secret guest-psk
axross-wifi secret set guest-psk                # into your keyring (Secret Service), else a 0600 file
axross-wifi policy add lab guest wan internet
axross-wifi up lab                           # asks polkit; the whole change is reverted unless you keep it
axross-wifi down
```

More: **[the full README](docs/README-full.md)** ([Deutsch](docs/README-full_de.md), [Polski](docs/README-full_pl.md), [Español](docs/README-full_es.md)), the [design](docs/DESIGN.md), the [decisions](docs/QUESTIONS.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE).
