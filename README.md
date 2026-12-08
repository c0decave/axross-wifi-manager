# axross-wifi-manager

Bring up and manage **several Wi-Fi networks at once** on Linux. You get access points with several SSIDs per card, Wi-Fi uplinks, 802.11s mesh and IBSS, and a channel survey.

It checks what each USB stick or PCIe card can do, plans addresses, DHCP and DNS, suggests routes and sets nftables rules for "what goes where". It comes as an egui GUI with a canvas to build the setup, and as a CLI with the same actions.

**Status: early development.** Capability detection works, the rest is being built ([docs/DESIGN.md](docs/DESIGN.md) § 10). It has been tested against simulated radios only, not yet on real sticks.

## Quickstart

From source (Rust 1.95 or newer, Linux):

```sh
cargo install axross-wifi-cli        # the command line: axross-wifi
cargo install axross-wifi-gui        # the GUI: axross-wifi-manager
axross-wifi caps                     # what every radio supports
axross-wifi caps --json
axross-wifi-manager
```

Reading the capabilities needs no privileges. Bringing networks up goes through a small privileged helper (systemd + polkit), described in the long README.

More: **[the full README](docs/README-full.md)**, the [design](docs/DESIGN.md), the [open questions](docs/QUESTIONS.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE).
