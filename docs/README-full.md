# axross-wifi-manager: the full README

Several Wi-Fi networks at once on Linux. Access points (several SSIDs per card), stations (Wi-Fi uplinks), 802.11s mesh, IBSS and a channel survey. It also plans addresses, DHCP and DNS, and sets routes and nftables rules. There is a GUI (egui) and a CLI.

## Capabilities: `axross-wifi caps`

For each radio (wiphy) it shows what the kernel reports through nl80211. It reads the kernel directly, never by parsing `iw`. Reading needs no privileges.

- **The device:** driver, bus, USB or PCI ids, and the strings a USB stick reports about itself.
- **Interface types:** AP, managed (station), mesh point, IBSS, monitor, P2P …. Software types (monitor, AP/VLAN) need no slot.
- **Interface combinations:** how many APs, stations and meshes can run at once, on how many different channels, and whether radar detection (DFS) works beside them.
- **Bands and channels:**
  - the 2.4, 5, 6 and 60 GHz bands;
  - disabled, no-IR (no AP here) and radar channels;
  - maximum power;
  - HT, VHT, HE and EHT.
- **Cipher suites, feature flags and extended features.**
- **The regulatory domain.**
- **A verdict for each role and security mode** (yes, likely with a reason, or no with a reason): AP and how many, station, AP plus station, mesh, IBSS, survey, WPA2, WPA3-SAE, OWE, PMF, Enterprise, WEP, DFS.

The command takes these options:

```sh
axross-wifi caps                 # text
axross-wifi caps -v              # every channel, rule, feature and command
axross-wifi caps --json          # the same as JSON
axross-wifi caps --phy phy1      # one radio
axross-wifi caps --record F      # also save what the kernel said (a fixture for bug reports)
axross-wifi caps --replay F      # read a saved recording instead of the kernel
```

A recording holds your radios' MAC addresses and the SSIDs of running interfaces. Check it before you share it. `fixtures/hwsim-3radios.json` is an example built after the mac80211_hwsim driver:

```sh
axross-wifi caps --replay fixtures/hwsim-3radios.json
```

The GUI (`axross-wifi-manager`) shows the same information as cards.

## Privacy and security

- No telemetry and no network access of its own.
- Reading capabilities is unprivileged. Changing anything goes through a small root helper with a fixed allowlist, after polkit ([DESIGN.md](DESIGN.md) § 1.3).
- Secrets never appear in logs, command lines or the process list ([DESIGN.md](DESIGN.md) § 8).

## Building

You need Rust 1.95 or newer.

```sh
cargo build --release
cargo test --workspace
```

Every dependency is reviewed with axross's supply-chain gate (`security/`); see [DESIGN.md](DESIGN.md) § 11.

## Architecture

See [DESIGN.md](DESIGN.md).
