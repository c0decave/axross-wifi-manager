# Packaging axross-wifi-manager

For distributions that build from source. Linux only. Our own releases are built by
`.github/workflows/release.yml` ([docs/RELEASING.md](docs/RELEASING.md)).

Licence: Apache-2.0 ([LICENSE](LICENSE)); the linked crates: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

```sh
cargo build --release --locked
scripts/stage_files.sh target/release "$DESTDIR"
```

`stage_files.sh` lays out every file at its final path (the helper must be `/usr/libexec/axross-wifi-helper`, as
the systemd unit names it). It also places `uninstall.sh` below `/usr/share/axross-wifi-manager/`, which
belongs to the release archive: leave it out. Call `/usr/share/axross-wifi-manager/apparmor.sh add` after
installing and `remove` before removing; see `dist/deb/` for the other maintainer scripts.

- Build: Rust 1.95 or later. The window loads libxkbcommon, libwayland-client or libX11, and OpenGL by name.
- Run time: systemd, D-Bus, polkit, udev, hostapd, wpa_supplicant, dnsmasq, dhcpcd, nftables, iw.
- Do not enable any unit at installation; the helper starts over D-Bus.
- The program never looks for updates; there is nothing to switch off.
- Check: `axross-wifi --self-test` prints `axross-wifi VERSION ok` (likewise the two other programs).
