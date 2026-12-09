# Questions and decisions

Each question had a safe default built first. The owner answered all nine on 2026-12-08; this is what was decided and what is built now.

- **Q1. Where do secrets live on your side?**
  - Decided: in the **desktop's keyring** through the Secret Service API, spoken directly over D-Bus with zbus (no new crate); fallback `~/.config/axross-wifi/secrets.toml` (0600) when there is no keyring.
  - Built: `AXW_SECRETS=keyring|file` chooses explicitly; `secret set/list/rm` and the GUI's "Store" use the keyring when one runs. Autostart still keeps a root-only copy in `/var/lib/axross-wifi`. CI tests it with gnome-keyring. (DESIGN § 8.1)
- **Q2. iwd on a card you select.**
  - Decided: the helper may write the `iwd.service` drop-in and restart iwd itself, **asking first**, and undo it on handback or revert.
  - Built: `release_from_iwd = true` on the radio (`--release-from-iwd`); `up` in the CLI and the GUI ask for it when iwd holds a selected card. The drop-in lives in `/run/systemd/system/iwd.service.d/zz-axross-wifi.conf`, repeats iwd's effective command (every admin drop-in applied) with `-P <phys>`, is checked to win and iwd to have let go, and is removed (iwd restarted again) on stop, revert and crash cleanup. (DESIGN § 3.6)
- **Q3. Taking the uplink card.**
  - Decided: possible with an explicit flag and a clear warning; a card that carries the current session is refused unless forced.
  - Built: `allow_uplink_takeover` (`--allow-uplink`) and `force_session_takeover` (`--force-session`), GUI switches with a warning line; the session card is found from the live connections (TCP, connected UDP, utmp logins such as mosh), routed to their interfaces, with tunnels, bonds, bridges and VLANs followed to the cards they ride on; such a plan is applied only with keep-or-revert, and a revert hands the card back. (DESIGN § 3.6, § 5.4)
- **Q4. Captive portal for guest networks.**
  - Decided: not wanted. Not built.
- **Q5. IPv6 to the internet without a delegated prefix.**
  - Decided: NAT66 is offered, off by default.
  - Built: `nat66 = true` in the profile's settings (GUI: Firewall tab). Without it, RAs of a zone without IPv6 way out say "no default router".
- **Q6. WEP.**
  - Decided: keep it behind the warning.
  - Built: only with `accept_broken_wep = true` (`--accept-broken-wep`, GUI "I know WEP is broken") and only when the radio has a WEP cipher. That hostapd needs `CONFIG_WEP` (off since 2.10) cannot be read beforehand: the plan says so, and hostapd refuses at start when it lacks it.
- **Q7. Bridging a network into an existing LAN.**
  - Decided: wanted, fitted into zones and the firewall, revertible.
  - Built: `bridge = "br0"` or an unaddressed wired port (`--bridge`, GUI "Bridge into LAN"): AP via hostapd `bridge=`, client bridge in 4-address mode; no own subnet or DHCP; the network sits in an uplink zone; isolation through an nft `bridge` table; `br_netfilter` warning; bridges and ports in the journal and undone on stop and revert. CI scenario `bridge_into_lan`. (DESIGN § 4.1)
- **Q8. dnsmasq.**
  - Decided: the host's dnsmasq, never bundled; detect it and name the missing package clearly; keep its privilege drop.
  - Built: every program the plan needs is looked up; a missing one is a plan error naming the package (Debian/Ubuntu and Fedora/Arch names). dnsmasq still drops to its own user.
- **Q9. Screenshots in the README.**
  - Decided: rendered in CI and committed.
  - Built: a software rasterizer in the GUI's tests draws egui's triangles into PNGs (`docs/screenshots/`, no GPU); CI renders them as an artifact and fails when the committed ones are stale.
