**English** | [Deutsch](README_de.md) | [Polski](README_pl.md) | [Español](README_es.md)

# axross-wifi-manager

Bring up and manage **several Wi-Fi networks at once** on Linux. You get access points with several SSIDs per card, Wi-Fi uplinks, 802.11s mesh and IBSS, and a channel survey for planning.

It checks what each USB stick or PCIe card can do, plans addresses, DHCP and DNS, suggests routes and sets nftables rules for "what goes where". It comes as an egui GUI with a canvas to build the setup, and as a CLI with the same actions. Changes go through a small privileged helper (systemd + polkit) with an allowlist.

**Status: before the first release.** Everything is built and unit-tested; CI runs the scenarios against simulated radios (mac80211_hwsim, with real hostapd, wpa_supplicant, dnsmasq, dhcpcd and nft), but it has **not yet been run on real sticks**.

![The canvas: radios, networks, zones and uplinks, with the policies between them](docs/screenshots/canvas.png)

| Networks | What goes where | Radios |
|---|---|---|
| ![Networks](docs/screenshots/networks.png) | ![Firewall](docs/screenshots/firewall.png) | ![Radios](docs/screenshots/radios.png) |

(The demo mode on simulated radios; CI renders these with a software rasterizer and checks the committed ones are current. The same pictures in [German](docs/screenshots/canvas-de.png), [Polish](docs/screenshots/canvas-pl.png) and [Spanish](docs/screenshots/canvas-es.png) are in `docs/screenshots/`.)

**Languages:** German, English, Polish and Spanish, in the window, on the command line (`--help` too) and in these READMEs. The language is your system's (German when it is none of the four); `--lang xx`, else `AXROSS_LANG`, else the list in the window's top bar change it (in this order; the window switches at once and remembers it).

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
