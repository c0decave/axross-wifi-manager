# Changelog

axross-wifi-manager brings up and manages several Wi-Fi networks at once on Linux.

## Unreleased

### Added
- Design (docs/DESIGN.md) and open questions (docs/QUESTIONS.md).
- Capability detection over nl80211 (own netlink layer, no privileges):
  - interface types and combinations, bands and channels, HT/VHT/HE/EHT;
  - ciphers, features, the regulatory domain, device facts from sysfs;
  - a verdict for every role and security mode.
- `axross-wifi caps` with `--json`, `-v`, `--phy`, `--record` and `--replay`.
- The GUI `axross-wifi-manager` shows the radios as cards (Hallmark "Console" look).
