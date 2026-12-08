# Open questions

Each has a safe default that is built now; a decision changes only that part.

- **Q1. Where do secrets live on your side?**
  - Built: `~/.config/axross-wifi/secrets.toml`, mode 0600, separate from the profiles (which can be shared).
  - Alternative: the desktop's Secret Service (GNOME Keyring, KWallet) over D-Bus. It is encrypted at rest but needs a running keyring, and autostart still keeps a root-only copy.
- **Q2. iwd on a card you select.**
  - iwd has no runtime way to release a card. Built: we refuse and show the fix (an `iwd.service` drop-in with `-P phyN`, then restart iwd).
  - Should the helper write that drop-in and restart iwd itself, after a confirmation? Restarting iwd drops its other connections for a moment.
- **Q3. Taking the uplink card.**
  - Built: a card that carries the host's default route is never taken over unless you select it after a warning.
  - Keep that, or forbid it entirely?
- **Q4. Captive portal for guest networks.**
  - Not built (out of the stated scope).
  - Wanted later, for example a local "accept the rules" page before internet access?
- **Q5. IPv6 to the internet without a delegated prefix.**
  - Built: ULA inside, IPv6 internet only with an explicit NAT66 switch in the profile (`nat66`, off by default).
  - Is NAT66 acceptable to offer at all?
- **Q6. WEP.**
  - Built: offered after a warning, only when the radio has a WEP cipher. It also needs a hostapd built with `CONFIG_WEP`, which upstream disables by default since 2.10.
  - Keep it, or drop WEP?
- **Q7. Bridging a network into an existing LAN** (L2, instead of our routed subnets).
  - Not built: every network is its own routed subnet.
  - Wanted?
- **Q8. dnsmasq's user.**
  - Built: dnsmasq drops to its own user as packaged (Debian/Ubuntu: `dnsmasq`) after opening its files.
  - Keep that, or run it as root for simplicity? Root is less safe.
- **Q9. Screenshots in the README.**
  - Rendering needs a GPU stack (wgpu + Mesa) that is not in this sandbox.
  - Should CI render them (egui_kittest on lavapipe, as axross-files-matrix does) for the first release?
