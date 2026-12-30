# axross-wifi-manager: design

Status: 2026-12-08. Research and design (phase 0), written before the code and updated to it after phases 1-8 were built. The open decisions are in [QUESTIONS.md](QUESTIONS.md).

axross-wifi-manager brings up and manages **several Wi-Fi networks at once** on Linux:

- access points, several SSIDs per card where the hardware allows;
- stations (a Wi-Fi uplink);
- 802.11s mesh and IBSS (ad-hoc);
- a channel survey for planning.

It checks what every USB stick and PCIe card supports. It plans addresses, DHCP and DNS, suggests and sets routes, and sets nftables rules for "what goes where". It ships as a GUI (egui, with a canvas where the setup is built) and a CLI. Every GUI action has a CLI equivalent.

## 0. Rules

These bind every phase and are checked in review.

- **No attack features.** No deauthentication, no frame injection, no evil-twin or captive tricks against other people's networks, no cracking.
  - The survey reads what radios broadcast anyway (beacons, probe responses, channel load). By default it keeps only per-channel counts and signal levels (§ 8.4).
- **Never touch what is not ours.**
  - Only cards the user selects are taken over, and they are handed back on stop (§ 3.6).
  - Only one nftables table, `inet axross_wifi`, is written (§ 5.4).
  - Only routes and rules with our protocol number, and only interfaces with our name prefix `axw`.
- **Least privilege.** The GUI and the CLI run as the user. A small helper runs as root with a fixed allowlist of actions and validated parameters, after polkit (§ 1.3).
- **No secrets in logs, argv or the process list.**
  - Passphrases, PSKs, EAP passwords and RADIUS secrets go only into files mode 0600 under `/run/axross-wifi` (tmpfs) and, for autostart, `/var/lib/axross-wifi` (0700).
  - Every log line passes a redactor (§ 8.2).
- **No injection.** No value from a profile reaches a configuration file or a command line unescaped (§ 3.3).
  - SSIDs are written as hex.
  - Secrets are written as hex or derived keys where the program allows it, otherwise validated against a strict character set.
  - Commands are run with an argument vector, never through a shell.
- **No GUI freeze.** The window never waits on the kernel, the helper or a process. Every netlink exchange and every D-Bus call has a time budget.
- **No telemetry, no network access of our own.** The only traffic is the Wi-Fi networks the user brings up.
- **The supply-chain gate on every dependency** (§ 11): crates, CI actions and downloaded binaries; 14-day age rule; no git sources.

## 1. Architecture

### 1.1 Crates

| Crate | Kind | What | Depends on |
|---|---|---|---|
| `axross-wifi-core` | lib | The model: capabilities, profiles, zones and policies. Validation against the capabilities, address planning, config generation (hostapd, wpa_supplicant, dnsmasq, dhcpcd, networkd/udev runtime files), the nftables ruleset (JSON), routes and rules, route suggestions, the redactor, PBKDF2, example fixtures (tests, `--demo`). **Pure**: no I/O, no processes, no sockets, `#![forbid(unsafe_code)]`. | serde, serde_json, toml |
| `axross-wifi-netlink` | lib | Our own small netlink layer over `libc`: generic netlink, nl80211 (read capabilities, interfaces, regulatory; create or delete interfaces; join mesh or IBSS; scan, survey), rtnetlink (links, addresses, routes, rules), sysfs device facts. A `Transport` trait with the real socket, a recorder and a replay. | core, libc, serde |
| `axross-wifi-client` | lib | Used by CLI and GUI: local read-only capabilities and host state, the plan preview, profile and secret store (files), the helper's D-Bus proxy. | core, netlink, zbus |
| `axross-wifi-helper` | bin `axross-wifi-helper` | The privileged D-Bus service: polkit, allowlist, executor (reconcile), process supervision, takeover and handback, nftables, autostart. | core, netlink, zbus, libc, toml, async-signal, futures-lite |
| `axross-wifi-cli` | bin `axross-wifi` | The command line. | core, client, libc (terminal echo) |
| `axross-wifi-gui` | bin `axross-wifi-manager` | The egui app: canvas, lists, detail, firewall matrix, log, radios. | core, client, eframe |

The core holds every decision about *what* is done. The helper only does it. A plan shown by the GUI or by `axross-wifi profile plan` is computed by the same code that the helper runs, and the helper computes it again from the profile instead of trusting the client's copy.

### 1.2 Data flow

```
profile.toml + secrets ──► core::plan(profile, caps, host) ──► Plan
     (user's files)              (validation, addresses,        (interfaces, units with their
                                   generated configs)             config files, nft JSON, routes,
                                                                  rules, sysctls, takeovers)
GUI / CLI ──D-Bus──► helper: polkit ─► parse + validate again ─► reconcile(Plan, running state)
                                                                   ─► netlink, processes, nft
```

### 1.3 The helper

**Protocol: D-Bus on the system bus.** We chose it over our own Unix socket for these reasons:

- polkit identifies the caller safely through its **system-bus name** (`system-bus-name` subject). With a socket we would have to pass pid and start time (`unix-process`), which is racy on kernels or polkit versions without pidfd support.
- The bus policy file is a second, declarative gate.
- systemd can start the helper on demand (D-Bus activation), so nothing runs as root while no network is up.
- `zbus` is already in every axross Rust project's reviewed tree. There is no new protocol code, framing or parser of our own on the root side.

Name: `io.github.c0decave.AxrossWifi1`. Object path: `/io/github/c0decave/AxrossWifi1`. Interface: `io.github.c0decave.AxrossWifi1.Manager`.

| Method | polkit action | What |
|---|---|---|
| `Version() → s` | none | protocol and program version |
| `Status() → s` | none | JSON: running profile, the last confirmed profile, units, interfaces, bridges, networks, zones, the running nft ruleset, pending confirmation (id, seconds left, the uplink or session cards it takes), Wi-Fi uplinks refused for a hostile lease, the last jobs; never secrets, never scan results |
| `Logs(t since) → (t, as)` | none | the helper's log ring after `since` (redacted; dnsmasq runs with `quiet-dhcp*`, so no client host names) and the number to ask for next |
| `Apply(s profile_toml, s secrets_toml, b confirm) → t` | `…apply` | queue a reconcile to the profile; returns a job number. With `confirm` set, a change becomes *pending* (§ 5.4): its id is in the job's result in `Status` |
| `Confirm(s id) → t` | `…apply` | keep the pending change; only the user who applied it (or root) may; a change that takes the uplink or a remote session's card not before 5 s after it was applied (§ 5.4) |
| `Revert(s id) → t` | `…apply` | revert the pending change now: back to the last confirmed state (§ 5.4); same user rule as `Confirm` |
| `Stop() → t` | `…apply` | tear everything down, hand the cards back |
| `Scan(s phy, b show_networks) → t` | `…scan` | channel survey (§ 8.4), queued for the scanner thread: one per caller and radio, at most 4 at once, the same caller and radio at most every 10 s |
| `ScanResult(t job) → s` | the caller of `Scan` | the survey as JSON, once, only to the user who asked (§ 8.4) |
| `Autostart(s profile_toml, s secrets_toml, b enable) → t` | `…autostart` | store or remove the boot profile, enable or disable the unit |
| `StartAutostart() → t` | root only | bring the stored boot profile up (the autostart unit calls it) |

The changing methods only check, parse and **queue a job** for the worker thread, which owns the executor: a D-Bus handler never waits for hostapd or a radar check. Two queues feed the worker: an unbounded one for `Confirm`, `Revert`, `Stop` and shutdown (they are never refused and come first), and one of 8 for `Apply` and the autostart jobs (a full queue answers "busy"). Scans run on a thread of their own with its own netlink sockets, never on the worker: a caller without a password (`…scan` is `yes` for active sessions) cannot delay a confirmation and so cannot force a revert. Clients poll `Status` (the CLI and the GUI do, a few times a second while a job runs); there are no signals to subscribe to. Every client call has a time limit (5 s for reads, 5 minutes when polkit may ask for a password), so a hung helper never hangs the GUI; reads use `NoAutoStart`, so polling never starts the helper.

**polkit actions** (`dist/polkit/io.github.c0decave.axross-wifi.policy`):

| Action | allow_any | allow_inactive | allow_active |
|---|---|---|---|
| `io.github.c0decave.axross-wifi.apply` | no | no | auth_admin_keep |
| `io.github.c0decave.axross-wifi.scan` | no | no | yes |
| `io.github.c0decave.axross-wifi.autostart` | no | no | auth_admin |

The helper asks `org.freedesktop.PolicyKit1.Authority.CheckAuthorization` with the caller's bus name and the flag `AllowUserInteraction`. It refuses when polkit is not reachable (fail closed). Root callers (`uid 0`, e.g. the autostart unit) are not asked.

**The allowlist.** The helper does only these things, each with parameters it validates itself:

1. **Wireless interfaces.** It creates or deletes interfaces named `axw*` on the selected phys (nl80211 `NEW_INTERFACE`/`DEL_INTERFACE`, with `4ADDR` for a bridged station). It sets them up or down, and sets other netdevs of a selected phy down and back up on handback.
2. **Mesh and IBSS.** It joins and leaves an open mesh or IBSS (nl80211 `JOIN_MESH`/`JOIN_IBSS`/`LEAVE_*`) and scans (`TRIGGER_SCAN`, `GET_SCAN`, `GET_SURVEY`). A scan makes a temporary `axwscan*` interface only on a radio the running profile owns; on any other radio it uses an interface that is already up, or refuses.
2a. **Bridges** (§ 4.1). It creates and deletes bridges named `axwbr*` and sets ports' master: our `axw*` interfaces, and the one system interface the profile names as the bridge's port.
3. **Addresses, routes and rules.**
   - It adds and removes addresses on `axw*` interfaces.
   - It adds and removes routes and rules carrying protocol 213 (§ 5.6), in tables 31000-31099.
3a. **Our interfaces take no router advertisements and no redirects.** Every `axw*` interface (ours, hostapd's further BSSs — also each time hostapd makes them anew after a restart —, our bridges, a scan interface) gets `accept_ra = 0` and `accept_redirects = 0` as soon as it exists: a thread hears every new link from the kernel (`RTM_NEWLINK`) and switches them off at once, and the executor does it again after its own steps. The nft table that drops RAs and redirects from `axw*` (before any related accept) is applied before the first interface of ours is made: a Wi-Fi client or an untrusted upstream never becomes the host's router (also not an upstream of a Wi-Fi uplink: IPv6 there is off, as dhcpcd's `ipv4only` says).
4. **Forwarding sysctls.** It writes `net.ipv4.conf.<if>.forwarding` per interface, the one global switch `net.ipv6.conf.all.forwarding` (IPv6 has no working per-interface switch, § 5.3) and `net.ipv6.conf.<if>.accept_ra` (1 → 2 on the host's own interfaces, never ours, before IPv6 forwarding goes on, so they keep their router advertisements). Old values are recorded and restored. `all`, `default`, `lo` and `bonding_masters` are never interface names here; it never writes `net.ipv4.ip_forward`.
5. **Programs.** It starts and stops `hostapd`, `wpa_supplicant`, `dnsmasq` and `dhcpcd` (and runs `nft` and `udevadm`; networkd is reloaded over D-Bus) from fixed absolute paths, with argument vectors it builds itself. Their configuration files are written by the helper from the validated plan. They are the host's: nothing is bundled. A missing one is an error of the plan that names the distribution package to install.
6. **nftables.** It runs `nft -j -f FILE` (after `nft -c`) with a ruleset whose every command names the table `inet axross_wifi` (or, for bridged networks, `bridge axross_wifi`). The helper checks this on the JSON before running it, and reads `nft -j list ruleset` to find other firewalls in the way (a base forward chain with policy drop, or one that ends in an unconditional drop or reject, like firewalld's).
7. **Takeover and handback** (§ 3.6):
   - NetworkManager `SetManaged`/`Managed` on the selected devices;
   - iwd: a runtime drop-in `/run/systemd/system/iwd.service.d/zz-axross-wifi.conf` that adds `-P <phys>` to iwd's own command line, `daemon-reload`, restart of iwd; only with the user's permission, removed on handback;
   - a runtime udev rule for `axw*`;
   - runtime `.network` files `00-axross-wifi-*.network` for systemd-networkd, and networkd's `Reload` over D-Bus.
8. **Autostart.** It writes `/var/lib/axross-wifi/autostart.toml` (+ secrets, 0600) and enables or disables `axross-wifi-autostart.service` over systemd's D-Bus API.

Files are written only below `/run/axross-wifi/`, `/var/lib/axross-wifi/`, `/run/udev/rules.d/00-axross-wifi*`, `/run/systemd/network/00-axross-wifi-*` and `/run/systemd/system/iwd.service.d/zz-axross-wifi*` (atomically, never through a symlink, not even a symlinked directory); sysctls only `net.ipv4.conf.IF.forwarding`, `net.ipv6.conf.all.forwarding` and `net.ipv6.conf.IF.accept_ra` with the values 0, 1 or 2, and `net.ipv{4,6}.conf.IF.accept_redirects` = 0 on our own interfaces. Programs get an empty environment except `PATH`. The helper creates `/run/axross-wifi` 0700 at start, also outside systemd (`--run-profile`, `--cleanup`).

The paths of the programs are fixed (searched in `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, in that order). They can be changed only in the root-owned `/etc/axross-wifi/helper.toml`; an override is used only when the binary and its directory are owned by root and not writable by group or others.

**Small and auditable:**

- the helper is one crate of a few thousand lines with `#![deny(unsafe_code)]`: the only `unsafe` is a `kill(2)` wrapper (std has no SIGTERM) and `prctl`/`setrlimit` against core dumps; the netlink socket's `unsafe` lives in the netlink crate;
- every D-Bus method is one function: authorize, parse with a size limit (256 KiB per argument), validate, act;
- nothing the client sends is executed, written or interpreted except through the core's typed model;
- the systemd unit bounds it to `CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_KILL CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SYS_CHROOT` (no `CAP_SYS_MODULE`: the helper never loads modules; `CAP_FOWNER` and `CAP_SYS_CHROOT` are dhcpcd's, which runs inside this sandbox, chroots and drops to its own user) and sets `ProtectSystem=strict`, `ReadWritePaths=/run/axross-wifi /var/lib/axross-wifi` plus (if present) `/run/udev/rules.d /run/systemd/network /run/systemd/system/iwd.service.d /run/dhcpcd /var/lib/dhcpcd`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6 AF_PACKET`, `SystemCallFilter=@system-service chroot seccomp` (dhcpcd's privilege separation), `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`. CI runs a Wi-Fi uplink with dhcpcd through this very unit.
- SIGTERM and SIGINT tear down cleanly; SIGHUP is not a reason to stop.

### 1.4 State, crash safety, cleanup

- The helper writes a **journal** (`/run/axross-wifi/state.json`, 0600) before each step (a sysctl's old value is in it before the new one is written): interfaces it created, cards it took over (with the manager and the old state), sysctls (old values), routes and rules, the nft tables, bridges, child processes (pid, program and start time from `/proc/PID/stat`).
- One sysctl is not always put back: a system interface's IPv4 forwarding that was off stays on when the global `net.ipv4.ip_forward` was off at our apply and is on at our stop. Another program (Docker, libvirt, a VPN server) switched the host's forwarding on meanwhile, which sets every interface's flag; writing 0 would cut its traffic through that interface. The journal keeps the global switch's value for this (the helper never writes it).
- **On start** (after a crash, a kill, a helper update) it reads the journal and tears down what it lists, then hands the cards back. A child is stopped only when pid, program and start time all still match (a reused pid of the system's own dnsmasq is left alone); names from the journal are checked again (`axw*` for ours, valid system names for taken cards). Any `axw*` interface still there (a temporary scan interface, too) is deleted. Without a (readable) journal everything of ours is found by name: `axw*` interfaces, `axwbr*` bridges (their ports come free with them), our routes and rules, both nft tables, our runtime files, iwd's drop-in (iwd restarted). Nothing is brought up again by itself: at boot the autostart unit does that from a clean state; after a crash of a running helper, the next `up` (or a restart of the autostart unit) does.
- `/run` is a tmpfs: after a reboot there is nothing to clean. Our runtime udev rule and `.network` files there vanish with it.

## 2. Capability detection

### 2.1 What is read

From nl80211 per phy (`NL80211_CMD_GET_WIPHY`, split dump; Linux `include/uapi/linux/nl80211.h`):

- **interface types**: `SUPPORTED_IFTYPES`, `SOFTWARE_IFTYPES` (monitor, AP/VLAN: they need no slot);
- **interface combinations**: `INTERFACE_COMBINATIONS`, each with:
  - the limits (at most *n* of these types);
  - `MAXNUM`, `NUM_CHANNELS`, `STA_AP_BI_MATCH`;
  - the radar-detect widths and regions;
  - `BI_MIN_GCD`;
- on a **multi-radio wiphy** (Linux ≥ 6.12): `WIPHY_RADIOS` (each physical radio's frequency ranges and own combinations) and `WIPHY_INTERFACE_COMBINATIONS` (the whole wiphy's; the plain attribute then holds only the first radio's);
- **bands** (2.4, 5, 6, 60 GHz, S1G): the channels with disabled, no-IR, radar, DFS state, max power, indoor-only and the HT40-/HT40+/80/160/HE/EHT restrictions; the bitrates; HT and VHT capabilities and MCS sets; HE and EHT per interface type (`BAND_ATTR_IFTYPE_DATA`);
- **cipher suites** (`CIPHER_SUITES`):
  - CCMP for WPA2;
  - a BIP cipher for PMF, hence WPA3 and OWE;
  - WEP-40/104 for legacy;
- **feature flags** (`FEATURE_FLAGS`, e.g. `NL80211_FEATURE_SAE`) and extended features (`EXT_FEATURES`: SAE/OWE offload, beacon protection, DFS offload …);
- **multiple-BSSID limits** (`MBSSID_CONFIG`), max stations per AP, max scan SSIDs, antennas, hardware SME (`DEVICE_AP_SME`), self-managed regulatory, supported commands;
- the **interfaces** on each phy (`GET_INTERFACE`: name, type, MAC, frequency, width, SSID);
- the **regulatory domain**: the global one and the one of each self-managed radio (`GET_REG`).

From sysfs (`/sys/class/ieee80211/<phy>/device`): bus, driver, USB vendor/product id and the device's own manufacturer and product strings, PCI vendor/device/subsystem ids.

### 2.2 The combination rule

"How many APs, stations and meshes at once on which channels" is answered with the kernel's own rule (`cfg80211_iter_combinations`, `net/wireless/util.c`, verified against v6.12 and master):

- software types are not counted;
- one interface without radar detection is always allowed;
- otherwise some combination must hold. The total must be ≤ `max_interfaces` and the number of different channels ≤ `num_channels`.
- For every used type, **every** limit that names the type must still hold all its interfaces, and is used up by them.
- Every used type must appear in some limit of the combination.
- The radar widths needed must be in `radar_detect_widths` (and the region in `radar_detect_regions` when given; an unknown region counts as `NL80211_DFS_UNSET`, as in the kernel).
- With beacon intervals, their GCD must be ≥ `beacon_int_min_gcd`, or, without it, all must be equal.

`axross_wifi_core::combo::check` implements exactly this and says per combination why a plan does not fit. On a multi-radio wiphy the radio that serves the channel must allow it too (with no fixed channel: some radio must), as mac80211 checks both. The canvas shows this live (§ 6.2).

**Multiple SSIDs on one card:**

- The AP count of the combinations is the limit for hostapd's multi-BSS.
- `MBSSID_CONFIG` is shown too. That is the 802.11ax multiple-BSSID *beacon* feature, a different thing that we do not use yet.
- **AP isolation** (hostapd `ap_isolate`) works with mac80211 drivers, where hostapd does the SME. For hardware-SME drivers (`DEVICE_AP_SME`) the verdict is "likely" with that reason.

### 2.3 Libraries: our own netlink code

| Option | For | Against |
|---|---|---|
| `wl-nl80211` 0.9 (rust-netlink) | maintained, async | needs tokio, `netlink-proto`, `netlink-packet-core/-generic`, `futures`, `thiserror` …: about 20 new crates on the build and the root side. Coverage of interface combinations, iftype data and ext features had to be checked per release. `1.0.0-rc1` is from 2026-12-02 (too young). |
| `neli` 0.7 (jbaublitz) | mature generic netlink | no nl80211 definitions (we would write them anyway); macros, `derive_builder`, `getset`, `log`, `bitflags`, `byteorder`, `parking_lot` |
| `nl80211` / `neli-wifi` | small | unmaintained or station-only |
| **own (chosen)** | **one dependency (`libc`, already reviewed in every axross tree)**; we write the nl80211 attribute names out of the header with a generator script (`scripts/gen_nl80211_consts.py`); parsers are pure and fuzz-tested by truncation; recordings and replays for tests | we maintain ~1500 lines |

For **rtnetlink** (links, addresses, routes, rules) the same applies:

- `rtnetlink` 0.24 brings tokio and the `netlink-packet-route` tree. Its 1.0 is in release candidates since 2026-11/12.
- The ~400 lines we need (four message types) sit in the same small layer.

For **nftables**:

| Option | For | Against |
|---|---|---|
| **`nft -j -f FILE` (JSON, libnftables-json(5)) (chosen)** | the distribution's own, security-maintained parser; one atomic transaction per file (libnftables sends one batch: begin … end); `nft -c` checks without applying; JSON is built with serde: no string splicing | needs the `nft` binary (in every distribution with nftables) |
| `rustables` 0.9 | pure Rust | young, small user base, covers less of the expression set; we would have to review it fully |
| `nftnl` 0.9 (Mullvad) | mature | binds `libnftnl` and `libmnl` (C, build-time linking) |
| `nftables` crate 0.6 | JSON types | an extra layer over the same `nft` binary; we need ~15 expression types |

## 3. Bringing networks up

### 3.1 Programs

| Role | Program | Why |
|---|---|---|
| AP (all security modes, several SSIDs per radio) | **hostapd**, one process per radio: the first network on `interface=`, the others as `bss=` sections | the reference AP daemon; multi-BSS, SAE, OWE (incl. transition), PMF, 802.1X with its internal EAP server or an external RADIUS server |
| station | **wpa_supplicant** (`-D nl80211`), one per interface, own control socket | can run beside a system iwd or NetworkManager on other cards; iwd cannot (one daemon per system) |
| mesh, open | nl80211 `JOIN_MESH` from the helper | no extra program needed |
| mesh with SAE | wpa_supplicant `mode=5`, `sae_password` as hex | needs a wpa_supplicant built with `CONFIG_MESH` (off in upstream's defconfig; the error is shown when missing) |
| IBSS, open | nl80211 `JOIN_IBSS` | |
| IBSS with WPA2-PSK | wpa_supplicant `mode=1`, `proto=RSN` (IBSS RSN) | |
| channel survey | nl80211 `TRIGGER_SCAN`/`GET_SCAN`/`GET_SURVEY` on an interface of the radio | no monitor interface needed (§ 8.4) |

### 3.2 Security modes

| Mode | hostapd | station (wpa_supplicant) | needs |
|---|---|---|---|
| open | `wpa=0` | `key_mgmt=NONE` | warned: unencrypted |
| OWE | `wpa=2`, `wpa_key_mgmt=OWE`, `rsn_pairwise=CCMP`, `ieee80211w=2` | `key_mgmt=OWE`, `ieee80211w=2` | CCMP, BIP |
| OWE transition | an open BSS and a hidden OWE BSS on the same radio, `owe_transition_ifname=` both ways | | 2 AP slots |
| WPA2-Personal | `wpa=2`, `wpa_key_mgmt=WPA-PSK`, `wpa_psk=<64 hex>` (derived, § 3.3), `ieee80211w` per profile (default 1) | `key_mgmt=WPA-PSK`, `psk=<64 hex>` | CCMP |
| WPA3-Personal | `wpa_key_mgmt=SAE`, `sae_password=…`, `ieee80211w=2`, `sae_pwe` per profile | `key_mgmt=SAE`, `sae_password=<hex>`, `ieee80211w=2` | CCMP, BIP; SAE in hostapd (mac80211) or offload |
| WPA2/WPA3 transition | `wpa_key_mgmt=WPA-PSK SAE`, `ieee80211w=1`, `sae_require_mfp=1` | `key_mgmt=WPA-PSK SAE` | as WPA3 |
| WPA2/3-Enterprise, internal | `ieee8021x=1`, `eap_server=1`, `eap_user_file=`, `ca_cert`/`server_cert`/`private_key`(+`_passwd`), `wpa_key_mgmt=WPA-EAP` (WPA3: `WPA-EAP-SHA256`, `ieee80211w=2`) | `key_mgmt=WPA-EAP`, `eap=PEAP/TTLS/TLS`, identity and password in hex, `ca_cert` | CCMP |
| … external RADIUS | `auth_server_addr/port/shared_secret` (and accounting) | as above | |
| WEP (legacy) | `wep_key0=<hex>`, `wep_default_key=0` | `wep_key0=<hex>` | WEP cipher and a hostapd built with `CONFIG_WEP` (off by default since hostapd 2.10). **Offered only after a warning that WEP is broken**; never a default. |

### 3.3 Generated configuration: escaping and no injection

The parsers differ (verified in hostap's `hostapd/config_file.c`, `src/utils/config.c`, `wpa_supplicant/config.c`):

- **hostapd** reads lines raw. Only `\n` is stripped, there is no trimming, `#` is a comment only in column 0, a line is at most 4096 bytes, and keys are compared exactly.
- **wpa_supplicant** trims whitespace, treats `#` outside quotes as a comment and truncates long lines.

So the generator:

- writes **SSIDs** as hex: hostapd `ssid2=<hex>` (unquoted = hex), wpa_supplicant `ssid=<hex>`. A newline, quote or `#` in an SSID can therefore never break a line.
- derives the **WPA2 PSK** itself (PBKDF2-HMAC-SHA1, 4096 rounds, IEEE 802.11 J.4; own implementation with the standard test vectors). hostapd gets `wpa_psk=<64 hex>` and wpa_supplicant `psk=<64 hex>`: the passphrase never appears in those files.
- **SAE passwords**:
  - wpa_supplicant `sae_password=<hex>`;
  - hostapd takes `sae_password` raw and splits it at the markers `|mac=`, `|vlanid=`, `|pk=`, `|id=`. So an SAE password must be printable ASCII (0x20-0x7e), 8-128 characters, and must not contain `|`. The profile check says so before anything runs.
- **passphrases** (WPA2): 8-63 printable ASCII (IEEE 802.11).
- **EAP user file**: identities are printable without `"`. Passwords are written as unquoted hex, which the parser accepts.
- **EAP station**: besides `ca_cert`, `domain_suffix_match` pins the server's name (`server_domain` in the profile); without it the plan warns that any certificate of that CA is accepted (an evil twin with a certificate from a public CA could collect the credentials).
- **certificates and keys** are secrets too: the client sends their PEM text with the other secrets (the user can read the files; the helper never opens a path a user names). The helper writes them into the unit's runtime directory; only paths we generated appear in the config.
- **dnsmasq**: interface names (`axw…`, validated: `[a-z0-9]`, ≤ 15) and addresses (our types, formatted by us). There are no user strings except the DNS domain, which must be a valid hostname label set.
- **every value** of every generated file (hostapd, wpa_supplicant, dnsmasq, dhcpcd) is checked for being free of control characters and below 1000 bytes before writing, as a second line of defence. A failure is a bug and stops the plan with an error; nothing is silently left out.

**Where configuration files live:**

- `/run/axross-wifi/` (0700 root). Per unit there is a subdirectory, e.g. `hostapd-r1/hostapd.conf`, `dnsmasq-guest/dnsmasq.conf`, `wpa-uplink/wpa_supplicant.conf`.
- Files are 0600, written as temporary file, fsync, rename.
- They are deleted when the unit stops.
- Control sockets are in the same tree, `ctrl_interface_group=0`.

### 3.4 Supervision

- The helper starts each program as its child, in the foreground (hostapd without `-B`, wpa_supplicant without `-B`, `dnsmasq --keep-in-foreground`, `dhcpcd -B`), with stdout and stderr piped into reader threads.
- Lines go through the redactor into the log ring and the helper's journal (stderr → journald).
- **Stopping during an apply:** SIGTERM/SIGINT end the waits of a running apply at once (hostapd's radar check can take 150 s), so a `systemctl stop` tears down and hands back instead of ending in SIGKILL (`TimeoutStopSec=180` covers the tear-down).
- **Restart:** a unit that exits is restarted after 1, 2, 4, 8, 16 s: five restarts. The sixth exit within 2 minutes marks it *failed*, and the GUI and `status` show the last lines.
- The systemd unit's `KillMode=control-group` ends all children with the helper. Stopping a unit sends SIGTERM, waits 5 s, then SIGKILL.
- Readiness (what an apply waits for before the next step):
  - hostapd: its control socket answers `STATUS` with `state=ENABLED` on every BSS (30 s; 150 s on a DFS channel for the radar check);
  - wpa_supplicant: not waited for. A station's network may be out of reach for now, and it keeps trying; `status` shows its state;
  - dnsmasq and dhcpcd: still running one second after the start (a bad configuration makes them exit at once; the apply then fails with their log).

### 3.5 The order of an apply (reconcile)

The plan is a set of **units** with content hashes:

- interface;
- takeover;
- address;
- hostapd per radio;
- wpa_supplicant per interface;
- mesh/IBSS join;
- dnsmasq per network;
- dhcpcd per interface;
- bridge (§ 4.1);
- sysctl;
- route;
- rule;
- nft table.

The executor compares the plan with what runs. It stops the units that are gone or changed (in reverse dependency order) and starts the new or changed ones (in order):

1. takeovers (each written to the journal before it is done);
2. bridges, interfaces (written to the journal first, so a crash in between still cleans them);
3. hostapd, wpa_supplicant, joins;
4. addresses;
5. sysctls: `accept_ra` 1 → 2 on the system interfaces before IPv6 forwarding goes on (and back after it is off);
6. nft: our table, the guard rules (§ 5.3), the bridge table;
7. routes and rules;
8. dnsmasq, dhcpcd.

So one network can go up or down without the others noticing, unless they share a hostapd (same radio), which restarts. An apply that fails part-way goes back to the last confirmed state (§ 5.4), not to nothing.

### 3.6 Coexistence: taking cards over and handing them back

Per selected radio, before anything else:

| Manager | Detect | Release | Hand back |
|---|---|---|---|
| NetworkManager | D-Bus `GetDeviceByIpIface` for each netdev of the phy | `Device.SetManaged(0, RUNTIME)` (NM ≥ 1.58), else property `Managed=false` (NM ≥ 1.2; runtime only, needs `network-control`, which root has) | `SetManaged(1, RUNTIME)` / `Managed=true` |
| systemd-networkd | `org.freedesktop.network1` link state (`AdministrativeState` ≠ `unmanaged`) | `/run/systemd/network/00-axross-wifi-<if>.network` with `[Match] Name=<if>`, `[Link] Unmanaged=yes`, then `networkctl reload` | delete the file, `networkctl reload` |
| iwd | `net.connman.iwd` has an Adapter for this phy | **No runtime release exists** (iwd's D-Bus API has none; only the `-P/--nophys` command line option, applied at start). Only with the user's permission (`release_from_iwd = true`; the CLI and the GUI ask before `up`): a runtime drop-in `/run/systemd/system/iwd.service.d/zz-axross-wifi.conf` (it sorts after the usual admin drop-ins) that repeats iwd's **effective** command — systemd's `ExecStart` property of `iwd.service` with every drop-in applied, so an admin's `-i`/`-I` lists stay — with `-P <phys>` added (an admin's own `-P`/`--nophys` list is merged into the one `-P`; a `-p` whitelist naming one of our cards is refused), every word quoted; `daemon-reload`; then the effective command is read again and must carry our `-P` (else an admin drop-in sorts after ours: refused, with the fix); restart of iwd; then iwd must no longer list the card (else the takeover fails and is reverted). Restarting iwd drops its other connections for a moment (the plan warns). Without permission the takeover is refused with this explanation. | delete the drop-in, `daemon-reload`, restart iwd (also on revert and after a crash, from the journal) |
| wpa_supplicant / dhcpcd started by hand or by another tool | a process with the interface in its command line (`/proc/*/cmdline`) | not touched: we refuse and name the process | |

Our **own interfaces** (`axw*`) are kept away from NetworkManager and networkd by a runtime udev rule, `/run/udev/rules.d/00-axross-wifi.rules`:

```
SUBSYSTEM=="net", ENV{INTERFACE}=="axw*", ENV{NM_UNMANAGED}="1", ENV{ID_NET_MANAGED_BY}="io.github.c0decave.AxrossWifi"
```

`udevadm control --reload` loads it. **A system dhcpcd in manager mode** would still start DHCP on new interfaces, where a Wi-Fi client could answer before nft sees anything (dhcpcd reads DHCP through a packet socket): the host would take its address, DNS, routes. We find it by its program (`/proc/PID/exe`, `comm`) and its title (dhcpcd 9+ rewrites it to `dhcpcd: [manager] …`), and refuse the plan unless `/etc/dhcpcd.conf` keeps it off `axw*` (`denyinterfaces axw*`, or an `allowinterfaces` without them), naming that fix. A Wi-Fi uplink with `client = "dhcpcd"` is refused while a manager runs, whatever its config: dhcpcd's control socket and lease paths are compiled in, so ours would hand its interface to the manager (and its hooks, routes and gateway); networkd or static work. (Only `/etc/dhcpcd.conf` is read: a manager started with another config file is judged by that one. We do not edit `/etc` in `/etc/dhcpcd.conf`); we do not edit `/etc`.

The **uplink card stays with the system**: a radio whose netdev carries the host's default route is refused unless the radio says `allow_uplink_takeover = true` (CLI `--allow-uplink`, a GUI switch, each with a warning).

**The session card.** A radio whose netdev carries a connection from another machine right now is refused as well. The connections are the established TCP sockets and connected UDP sockets of `/proc/net/{tcp,tcp6,udp,udp6}` (SSH, QUIC, a VPN client's socket) and the logins in utmp (sshd and mosh-server write the peer there: mosh's UDP socket is not connected); each peer is routed (`RTM_GETROUTE`) to the interface its packets leave through, and a tunnel counts with its **underlay**: the route to each WireGuard peer's endpoint (with the device's fwmark; the helper reads the peers over the `wireguard` generic netlink family), to an ipip/gre/vxlan/geneve remote, the device a tunnel is bound to. So an SSH session over a VPN that rides on `wlan0` protects `wlan0`. A bond's or bridge's ports and a VLAN's (macvlan's, ipvlan's) lower device count the same way. A userspace VPN (wireguard-go, boringtun, OpenVPN on `tun`) has no underlay the kernel knows; its client's own UDP socket to the server is seen as a session, which protects the card it uses. When the sessions cannot be read at all, every addressed interface counts as carrying one (fail closed). The same underlays count for the uplink: a default route through `wg0` makes `wg0`'s underlay the uplink card, and default routes through nexthop objects (`RTA_NH_ID`) resolve to their devices. Such a card is refused unless the radio says `force_session_takeover = true` (CLI `--force-session`, a GUI switch). Even then the helper applies such a plan only with the keep-or-revert confirmation (§ 5.4): taking the card cuts the session, and if nobody keeps the change in time the card is handed back and the session can come back. The same holds for an allowed uplink takeover. Such a change cannot be kept within its first 5 s (a script or `up --yes` would keep it before anyone can tell whether the session survived; the CLI refuses `--yes` for it and asks instead); while it is pending, a second apply that still takes the card needs the confirmation too (the card no longer shows the session once it is taken). The autostart at boot is the exception: nobody is there to confirm, so it takes what the stored profile explicitly allows.

## 4. Addresses, DHCP and DNS

**IPv4 planning.**

- Each internal network gets a /24 (configurable /16–/30) out of a pool, by default `10.42.0.0/16`.
- A subnet is skipped when it overlaps any address or route of the host (all tables), any uplink's subnet, or another network.
- The router address is `.1` and the DHCP range `.100`–`.199` (scaled to the prefix).
- Fixed subnets in the profile and the pool itself are checked against the same rules, and must be private address space (10/8, 172.16/12, 192.168/16, 100.64/10) with a prefix of /8 to /30: never a public, loopback or multicast range.

**IPv6.**

- The profile gets a random **ULA /48** (RFC 4193) on first save, and each network a /64 from it.
- Modes per network:
  - `off`;
  - `slaac` (RA only, dnsmasq `ra-only`, default);
  - `slaac+dhcp` (`ra-stateless`);
  - `dhcp` (stateful).
- IPv6 to the internet:
  - optional NAT66 (masquerade) with an explanation;
  - or **a delegated prefix** from the uplink when dhcpcd has one (dhcpcd's prefix delegation, phase 6).

**DHCP and DNS servers.**

- **Default: dnsmasq**, one instance per network. Its options:
  - `--conf-file=` our file;
  - `bind-interfaces` with `interface=`, `except-interface=lo` and `listen-address=` the router address, so several instances and a system resolver on 127.0.0.53 coexist (dnsmasq adds `lo` to every `--interface` list otherwise, and the second instance could not bind `127.0.0.1:53`);
  - `dhcp-range`;
  - `dhcp-option=option:router` / `dns-server`;
  - `enable-ra` with `ra-*` ranges; when the zone has no IPv6 way out, `ra-param=<if>,60,0` (router lifetime 0), so clients do not take this host as their IPv6 default router;
  - `quiet-dhcp`, `quiet-dhcp6`, `quiet-ra`: no client host names in the helper's log (which every local user can read);
  - `dhcp-leasefile=/run/axross-wifi/dnsmasq-<net>/leases`;
  - DNS forwarding to the host's resolvers through the system's `resolv.conf` (dnsmasq reads and follows it; with systemd-resolved that is its stub at 127.0.0.53);
  - `port=0` when DNS is off for a network.
- Where AppArmor confines dnsmasq (Ubuntu's `usr.sbin.dnsmasq`), the install adds our folder `/run/axross-wifi/**` through a file included from its local override and reloads it when it is loaded; CI checks `aa-status` first and does the same (plus the fixtures' folder).
- dnsmasq keeps its own privilege drop (`user=`/`group=` of the distribution's dnsmasq user, else `nobody`). It is the host's dnsmasq, never one we bring along; when it is missing the plan says which package to install.
- **Alternative: systemd-networkd** (`DHCPServer=yes`, `IPv6SendRA=yes` in a runtime `.network`), offered when networkd runs. In that case our udev rule leaves the interface to networkd.
- **No server:** for bridges to other routers or static setups.

**DHCP client** (Wi-Fi uplinks):

- **Default: dhcpcd** (`-B`, its own config), hardened against an untrusted upstream network:
  - `ipv4only`, `noipv6rs`, `noipv4ll`: no routes or addresses from IPv6 router advertisements of that network;
  - `nooption classless_static_routes ms_classless_static_routes static_routes` and no request for options 121/249/33: a hostile DHCP server cannot push routes into the main table (TunnelVision, CVE-2024-3661: `0.0.0.0/1` + `128.0.0.0/1` would steer every connection of the host, VPN included, past the VPN);
  - `nogateway` and `metric 3000` unless the profile says `default_route = true`; the router from the lease is read with `dhcpcd -U -4 <if>` (`routers=`) and goes into the uplink's own policy table (§ 5.6) instead;
  - `script ""`: no hook script at all (a distribution's hooks with other names, such as timezone or chrony hooks, would run as root with the upstream's data), and the `nohook` lines as a second line of defence.
- **Every lease is checked** (the helper reads dhcpcd's with `dhcpcd -U -4`, networkd's from `/run/systemd/netif/leases/`, every 2 s). The lease's subnet becomes a route in the main table, so a hostile one could steer the host's traffic (LocalNet/TunnelCrack: mask `128.0.0.0` gives `0.0.0.0/1`, which a VPN's `suppress_prefixlength 0` does not cover). The uplink is taken down — its DHCP client stopped, its addresses (and so their routes) removed, the reason in `status` and the log — when the mask is wider than /16 (or /31, /32), when it is public address space wider than /24, the router is outside the subnet, or the subnet overlaps one of the host's other networks, one of ours, a tunnel's endpoint or a DNS server the host uses (resolv.conf, systemd-resolved's list). The rule: no lease may steer traffic for addresses that are not on its own link. It stays down until the next apply. Only the lease of the client that runs now counts: dhcpcd's lease files of our interfaces are removed when it starts and must be newer than its start; networkd's likewise. The check also runs while an apply waits. (For the seconds before the check the route exists; with dhcpcd there is no way to install the address without its prefix route.)

  CI checks this against a dnsmasq that pushes the TunnelVision routes (option 121), with dhcpcd inside the shipped systemd unit.
- **Alternatives:** systemd-networkd (when running), hardened the same way: `DHCP=ipv4`, `IPv6AcceptRA=no`, `LinkLocalAddressing=no`, `[DHCPv4] UseRoutes=no UseGateway=no UseDNS=no UseNTP=no UseDomains=no UseMTU=no UseHostname=no UseTimezone=no` (`UseGateway=yes` only with `default_route = true`); the router comes from its lease into the uplink's policy table. Or static.

### 4.1 Bridged networks: into an existing LAN

A network may be **bridged** (`bridge = "br0"` or a wired port such as `eth1`) instead of getting a subnet of its own: its clients are then part of that LAN, served by the LAN's own router and DHCP. Nothing of § 4 runs for it.

- **Into an existing bridge** (`br0`): our interfaces join it as ports.
- **Into a wired port** without addresses (`eth1`): the helper makes a bridge of its own (`axwbr0`, …) with that port and our interfaces, and takes it apart on stop. A port that has addresses or carries a session is refused (moving it into a bridge would move its network); the user makes such a bridge themselves and names it.
- **AP**: hostapd's `bridge=` per BSS. **Station (client bridge)**: a 4-address interface (`NL80211_ATTR_4ADDR`) and wpa_supplicant `-b`; the plan warns that the access point must accept 4-address frames (WDS), which most home routers do not.
- A bridged network belongs to an **uplink zone** (the LAN it joins). Zone policies do not apply to its frames: they are switched, not routed. Our `inet` table leaves bridged ports out of its catch-all rules.
- **Bridged clients are full members of that LAN**, with what that allows. The `bridge axross_wifi` table (nft bridge family, forward and input hooks) keeps them from acting as its router or DHCP server: router advertisements, redirects and DHCP/DHCPv6 server answers (`udp sport 67, 547`) from our bridged ports are dropped. ARP/ND spoofing inside the LAN is not filtered (that is the LAN's switch's business).
- **Client isolation** of a bridged network: hostapd's `ap_isolate` inside the BSS, plus a rule in that table that drops frames between that network's ports and our other ports in the bridge.
- **br_netfilter**: when the module is loaded, bridged IPv4/IPv6 also passes the IP hooks of every table, with the bridge as both in- and out-interface. Ours leaves bridged ports alone, and the forwarding guards (§ 5.3) let frames bridged inside one of the host's bridges pass (`iifname B oifname B accept` for each bridge the host has when the profile is applied), so VMs on `br0` keep working; another firewall's drop rules may still block the bridged clients: the plan warns.
- **The wired port** is taken from NetworkManager or networkd like a card (handed back after), its link state recorded and restored, and it leaves the bridge only if it is still in ours.
- Everything is reverted like the rest (bridges and port membership are in the journal).

## 5. Routing and firewall: "what goes where"

### 5.1 Zones

Every network belongs to a **zone** (several networks may share one). **Uplinks** are zones of kind `uplink`, made of interfaces: a Wi-Fi station of the profile, or a system interface (e.g. `eth0`, chosen from the host's interfaces). The **host** (the machine itself) is an implicit zone.

### 5.2 Policies

A policy is an edge **from zone → to zone** with an action:

- `allow`: forward, stateful (replies allowed back);
- `allow+nat`: forward and masquerade out of the target (uplinks);
- `deny`: the default.

Presets per zone, as the canvas offers them:

| Preset | Edges |
|---|---|
| isolated | none (only DHCP/DNS/ICMP to the host) |
| internet only | → every uplink, `allow+nat`, **minus private destinations**: RFC 1918, 100.64/10, 169.254/16, fc00::/7, fe80::/10, the uplinks' own IPv4 subnets and IPv6 prefixes. Guest networks cannot reach the upstream LAN. Also excluded: 192.0.0.0/24 (DS-Lite) and 198.18.0.0/15. **IPv6 gap:** with `nat66`, only the uplink's own prefixes and ULA/link-local are excluded; a site's other global /64s (the rest of a home /56) stay reachable. |
| LAN access | → uplink `allow+nat` without the private exception |
| between networks | → another internal zone `allow` (one way; the reverse is a second edge) |

Further options:

- **Host access** per zone (beyond DHCP/DNS): `none` (default), `ssh`, `all`.
- **Client isolation inside a network**: hostapd `ap_isolate=1` (L2, inside one BSS).
- **Between BSSes of the same radio**: they are different interfaces, so the zones decide.
- **Guest pattern**: the preset "internet only" plus client isolation plus a separate SSID.
- **Captive portal**: not wanted (decided, [QUESTIONS.md](QUESTIONS.md) Q4).
- **Policy routing picks the uplink device**: when a zone's way out is not the host's default route, the uplink zone's system interface is preferred over a Wi-Fi station of the profile (then the first station).

### 5.3 The ruleset

One table `inet axross_wifi`, created and replaced atomically, with these chains:

- `input` (hook input, priority filter, **policy accept**): from our interfaces, allow established/related, the ICMP types a network needs (ICMPv6: neighbour solicitation and advertisement, router solicitation for dnsmasq's RAs, echo, the error messages; ICMP: echo and errors) and nothing else — no router advertisement (134), no redirect (ICMPv6 137, ICMP 5) —, DHCP (udp 67, 547), DNS (udp/tcp 53) **to the network's own router address** (per interface, IPv4 and IPv6), and the zone's host access. Then **drop what came in on our interfaces**. Everything else is not ours and falls through unchanged.
- `forward` (hook forward, priority filter, **policy accept**): established/related accept for our interfaces. For a network with client isolation, a drop of traffic that comes back out of the interface it came in on (no hairpin through the router). Networks of one zone reach each other. Then per policy edge `iifname @zone_<from> oifname @zone_<to> [private-destination exception] accept`. The private-destination exception of internet-only edges is private space plus the named sets `uplink_nets4`/`uplink_nets6`: the uplinks' own networks, which the helper refills (one `flush set` + `add element` transaction) whenever their addresses change — so a Wi-Fi uplink's LAN counts as soon as its lease is in, also a public one, and after any renumbering. Then **drop anything that enters or leaves through one of our interfaces**. Again, foreign traffic (Docker, VMs, other routers) is untouched.
- **Guard rules** (same chain, before the catch-all). Forwarding is switched on only where needed: IPv4 per interface (`net.ipv4.conf.<if>.forwarding`) for our interfaces and the uplinks in use. A system uplink whose forwarding was off would otherwise become a router for traffic that is not ours (a LAN neighbour routing through this host into a VPN or a container network). So for every system interface whose IPv4 forwarding the helper switched on: `iifname <it> oifname != <ours> meta nfproto ipv4 drop`. IPv6 has no working per-interface forwarding switch (`net.ipv6.conf.<if>.forwarding` only changes the host/router behaviour of that interface, `all.forwarding` is what forwards), so the helper sets `net.ipv6.conf.all.forwarding = 1` only when a zone forwards IPv6, and when it was off before adds `iifname != <ours> oifname != <ours> meta nfproto ipv6 drop`. Before switching IPv6 forwarding on it sets `accept_ra = 2` on the system interfaces that had 1, so they keep their router advertisements (a router ignores RAs otherwise and would lose its IPv6 default route); all of it is put back on stop.
- `postrouting` (type nat, hook postrouting, priority srcnat): `iifname @zone_<from> oifname @zone_<uplink> masquerade` per `allow+nat` edge.
- named sets of interface names per zone (`zone_<id>`), so policies read as zones.

Two cases beside our routed interfaces:
- **A bridge the helper made** (`axwbr*`, around a wired port without addresses): `input` accepts established/related and drops the rest that comes in on it. The host was not on that LAN and does not join it through the bridge's link-local address.
- **An edge between system interfaces** (both zones hold some): its replies get a rule of their own (`iifname <to> oifname <from> ct state established,related accept`), and the guard rules apply also when the profile has no routed interface of ours (then without the `!= <ours>` exception: nothing but the edges is forwarded where forwarding was off).

A second table, `bridge axross_wifi`, exists whenever a network is bridged (§ 4.1), also when every network of the profile is.

**Other firewalls.** A base chain of *another* table with policy drop on the same hook still drops our forwarded traffic: nftables evaluates every base chain, and a drop anywhere is final. We **detect** it (`nft -j list ruleset`, read-only): a forward base chain with policy drop, or one whose last rule is an unconditional drop or reject (firewalld's `filter_FORWARD` has policy accept and ends with `reject with icmpx admin-prohibited`). The plan says which table it is (firewalld, ufw, docker's …). We do not touch it. The same holds for the **input** hook: firewalld's `filter_INPUT` (new interfaces fall into its default zone) and ufw's input policy drop our clients' DHCP and DNS. A drop in another base chain is final whatever our priority, so we cannot allow it from our table; the plan names the chain and the exact command (`firewall-cmd --zone=trusted --change-interface=axw0a0`, `ufw allow in on axw0a0 to any port 67,53 proto udp …`).

### 5.4 Apply, remove, confirm or revert

- **Apply:** one JSON file with `add table`, `delete table`, `add table`, then chains, sets and rules, run as one `nft -j -f` (one atomic batch). Before that, `nft -c -j -f` (check only).
- **Remove:** `add table` + `delete table` (idempotent).
- **Confirm or revert.** The helper keeps the **last confirmed plan** (nothing, at first). An apply with `confirm` set that changes anything (networks, takeovers, firewall, routes, sysctls) becomes **pending**:
  - a timer runs (the profile's `confirm_seconds`, default 30 s, 10–300 s);
  - the apply's job returns a confirmation id; `Status` shows it with the seconds left.

  The GUI shows a countdown dialog ("Keep these changes?" with *Keep* and *Revert now*); the CLI asks on the terminal (an answer other than yes, or none, reverts at once through `Revert`), or the change is kept later with `axross-wifi confirm ID`. **Revert** — by `Revert`, by the timer, or when an apply fails part-way — reconciles back to the last confirmed plan **exactly**: interfaces, programs, takeovers (a card taken from the system, also the session card, is handed back), sysctls, routes, rules and the nft tables. When there is no confirmed plan, everything is torn down and every card handed back. A second apply while one is pending keeps the same revert target: it is the confirmed state, never the unconfirmed one in between. When the caller's D-Bus connection drops, the timer keeps running and reverts.
- A plan that takes a card carrying a remote session or the host's uplink (§ 3.6) is refused without `confirm`: the keep-or-revert confirmation is the way back.
- `--yes` (CLI) and autostart apply without confirmation; the result is the new confirmed state at once.

### 5.5 Route suggestions

`axross-wifi routes suggest PROFILE` and the canvas's "Suggest" read the host's routes (main table and others), addresses and the profile. Each suggestion comes with an id, a title, an **explanation** and the exact profile change it would make:

1. **NAT to the uplink.** For an internal zone with no edge to any uplink: "Clients in *guest* have no way out. Add *guest → wan* with NAT (masquerade), internet only?"
2. **Choose the uplink per network** (several default routes, or a Wi-Fi uplink in the profile): policy routing. Rule `from <subnet> lookup <table>`, table with `default via <gw> dev <uplink>`. "*lab* leaves through *wlan-uplink*, *guest* through *eth0*."
3. **The station and the AP share a radio with one channel:** "The AP must follow the uplink's channel; with DFS or a roaming uplink it restarts. Use a second card?"
4. **Subnet clash** with an uplink or the host: "10.42.1.0/24 is in use on eth0; move *lab* to 10.42.2.0/24?"
5. **IPv6:** the uplink has global IPv6 but no delegated prefix. Choose ULA only (internal IPv6, internet over IPv4) or NAT66, each explained.
6. **Firewall in the way:** a foreign drop policy on forward. The explanation says which table and the command the user can run themselves.
7. **Forwarding off:** reminds that the helper switches `forwarding` on only for our interfaces and the uplinks in use, and back off on stop.

### 5.6 Our routes and rules

- Routes and rules carry **protocol 213** (`RTPROT` value; unassigned in iproute2's `rt_protos`), so we can find and remove exactly ours.
- Tables are 31000–31099, rule priorities 31000–31099.
- On stop and after a crash everything with protocol 213 in those ranges is removed.

## 6. GUI

### 6.1 Look

The **Hallmark "Console" theme** of the axross Rust apps (the shared design spec): graphite dark (default) and paper light, the same tokens (OKLCH source, sRGB in `theme.rs`), WCAG AA contrast checked by a test.

- **Amber means you**: your networks, your actions, the primary control, the selection.
- **Cool blue means the instrument**: what the kernel and the hardware report (capabilities, channels, signal, live state).
- There are no shadows and no gradients. Fonts are egui's bundled ones (proportional for reading, monospace for reported values), as in the other axross apps.

**States:** every pane that loads has four (loading, empty, error, ready).

### 6.2 Screens

A top bar holds:

- the wordmark;
- the profile picker;
- the helper state;
- **Apply** (primary) and **Stop**;
- the confirmation countdown when one is pending.

Tabs:

1. **Canvas.**
   - **Columns, left to right:** radios → networks (interfaces) → zones → uplinks.
   - **Building.** A palette adds an AP, station, mesh, IBSS, zone or uplink; the Radios tab adds a detected card. Wires are dragged from ports: a network's left port onto a radio assigns it, its right port onto a zone puts it there, a zone's port onto another zone or an uplink creates a policy (internet-only to an uplink, allow between zones); a click on a policy chooses allow, allow+NAT, internet-only or deny, or removes it. Delete removes the selected node (refused while networks depend on it).
   - **Live validation.** Every change runs the planner (without secrets, so no key derivation on the window's thread) plus the secret rules: nodes with errors get a red outline and the reasons on hover, and the findings list below names them all. Each radio shows its AP count against its combination ("AP 3/2048"). Route suggestions are in the CLI (`routes suggest --apply`).
   - **Navigation.** Pan, zoom, keyboard focus and delete. Positions are saved in the profile's `[layout]`.
2. **Networks**: a list and the details of the selected one (SSID, security with secret fields, channel, addressing, zone), the same model as the canvas.
3. **Firewall**: the zone matrix (from × to, action per cell), the private-destination switch, host access, and the generated ruleset (read-only JSON or nft text), with the warnings about other firewalls.
4. **Radios**: the capability cards (phase 1) and the channel survey.
5. **Log**: the helper's redacted log ring and the units' state.

Every helper call, file access and netlink read runs on a worker thread; results come back over a channel and repaint the window. `axross-wifi-manager --demo` runs the whole window on simulated radios with the example profile and touches no files; `--replay FILE` reads radios from a recording.

### 6.3 CLI

| GUI | CLI |
|---|---|
| Radios | `axross-wifi caps [--json] [-v] [--phy P] [--record F] [--replay F]` |
| survey | `axross-wifi scan PHY [--json] [--show-networks]` |
| profile picker, new, save | `axross-wifi profile list\|show\|new\|path\|rm NAME` |
| live validation | `axross-wifi profile check NAME [--json]` |
| plan preview | `axross-wifi profile plan NAME [--configs]` (secrets redacted) |
| Apply + confirm dialog | `axross-wifi up NAME [--yes] [--no-confirm] [--timeout S]` (the confirmation time is the profile's `confirm_seconds`), `axross-wifi confirm ID`, `axross-wifi revert ID` |
| Stop | `axross-wifi down` |
| network on/off | `axross-wifi net up\|down NAME NET` (sets `enabled` in the profile and applies when NAME runs) |
| Networks tab | `axross-wifi net list NAME`, `axross-wifi net add NAME --role ap --radio R --ssid S … [--bridge BR\|IF] [--server-domain D]`, `net set`, `net rm` |
| canvas policy edges | `axross-wifi policy add NAME FROM TO ACTION`, `policy rm`, `policy list`, `zone add\|rm` |
| radios in a profile | `axross-wifi radio add NAME ID --phy\|--mac\|--usb\|--pci … [--band] [--channel] [--width] [--country] [--dfs] [--allow-uplink] [--force-session] [--release-from-iwd]`, `radio rm` |
| Suggest | `axross-wifi routes suggest NAME [--apply ID]` |
| Firewall tab | `axross-wifi fw show [NAME] [--json]` (with NAME: generated for that profile; without: the ruleset that runs, from the helper's `Status`) |
| secrets | `axross-wifi secret set NAME [--file PATH]` (from the terminal without echo, stdin read whole or a file such as a PEM, at most 64 KiB; never argv), `secret list`, `secret rm` |
| autostart | `axross-wifi autostart enable\|disable NAME`, `autostart status` |
| Log | `axross-wifi status [--json]`, `axross-wifi log [--follow]` |

Unknown options are refused. Exit codes: 0 success, 1 a failure, 2 a usage error.

## 7. Profiles and autostart

### 7.1 Files

| What | Where | Mode |
|---|---|---|
| profiles | `$XDG_CONFIG_HOME/axross-wifi/profiles/<name>.toml` | 0600 |
| secrets | the desktop's keyring (Secret Service, § 8.1); without one `$XDG_CONFIG_HOME/axross-wifi/secrets.toml` | 0600 (directory 0700) |
| `caps --record` files | where the user says | 0600 (they hold MAC addresses and SSIDs) |

Profiles hold no secrets, only references by name, so a profile can be shared as it is.

### 7.2 Format (version 1)

```toml
format = 1
name = "lab"
ula_prefix = "fd5e:9c1a:77b2::/48"   # written on first save

[[radio]]
id = "r1"
match = { mac = "02:00:00:00:01:00" }  # the phy's permanent address; or { phy = "phy1" }, { usb = "0e8d:7961" }, { pci = "0000:02:00.0" }
band = "2.4"
channel = 6                            # or "auto": survey picks the least-busy non-DFS channel at apply
width = 20                             # 20, 40, 80, 160
country = "DE"                         # hostapd country_code + ieee80211d

[[network]]
id = "guest"
role = "ap"                            # ap | station | mesh | ibss
radio = "r1"
ssid = "Guest"
security = { mode = "wpa2-wpa3", secret = "guest-psk" }
isolate_clients = true
zone = "guest"
ipv4 = { subnet = "auto" }             # or "10.42.7.0/24"
ipv6 = "slaac"
dhcp = "dnsmasq"

[[network]]
id = "uplink"
role = "station"
radio = "r2"
ssid = "Home"
security = { mode = "wpa2", secret = "home-psk" }
zone = "wan"
client = "dhcpcd"

[[zone]]
id = "guest"
host_access = "none"

[[zone]]
id = "wan"
kind = "uplink"
interfaces = ["eth0"]                  # system interfaces in this uplink zone (plus its stations)

[[policy]]
from = "guest"
to = "wan"
action = "internet"                    # allow | nat | internet | deny

[layout]
guest = [420.0, 120.0]
```

The parser rejects unknown keys and is versioned (`format`). The GUI and the CLI write the same file.

### 7.3 Autostart

`axross-wifi autostart enable NAME`:

- sends the profile and its secrets to the helper;
- the helper stores them as `/var/lib/axross-wifi/autostart.toml` and `/var/lib/axross-wifi/autostart.secrets.toml` (0600, root, directory 0700);
- it enables `axross-wifi-autostart.service`: `Type=oneshot`, `After=dbus.service network-pre.target NetworkManager.service systemd-networkd.service iwd.service`, which calls the helper's `StartAutostart` with `busctl`. That starts the helper (D-Bus activation), which brings the stored profile up and keeps running.

There is no confirmation timer at boot; the profile was confirmed when it was enabled. It takes cards that carry the uplink or a session only when the stored profile explicitly allows it (`allow_uplink_takeover`, `force_session_takeover`): nobody is there to confirm. **Without autostart nothing survives a reboot.**

## 8. Security and privacy

### 8.1 Secrets

- **On the user's side** (decided, [QUESTIONS.md](QUESTIONS.md) Q1): in the **desktop's keyring** through the Secret Service API (`org.freedesktop.secrets` on the session bus: GNOME Keyring, KWallet, KeePassXC), spoken directly with zbus, no extra crate. Each secret is one item of the default collection with the attributes `application = axross-wifi`, `name = NAME`; a locked keyring is unlocked through its own prompt. The session uses the "plain" algorithm: the value crosses the user's own session bus, which only the user and root can read. Without a keyring (a server, a headless session) the fallback is `secrets.toml` (0600, owned by the user, changed under a lock). `AXW_SECRETS=keyring` or `=file` chooses explicitly; reads merge both (a keyring entry wins). The keyring is opened only when a secret is first needed (never by `--demo`). The GUI and `profile check` read the secrets to check their rules (length, characters); they stay in the user's process. The CLI, the GUI and the helper switch off core dumps (`PR_SET_DUMPABLE` 0); the helper also sets `RLIMIT_CORE` 0, which hostapd, wpa_supplicant, dnsmasq and dhcpcd inherit, and the unit says `LimitCORE=0`: a crash leaves no secret in systemd-coredump's store.
- **In transit:** on the local system bus, as one argument of `Apply` (D-Bus messages to the helper are not readable by other unprivileged users; bus monitoring needs root).
- **On the helper's side:**
  - in memory;
  - in runtime configs (0600 on tmpfs, deleted on stop);
  - for autostart, `/var/lib/axross-wifi/autostart/*.secrets.toml` (0600).
- **Never:** in argv, the environment, a log line, the `Status` JSON or a `profile plan` output (redacted as `<secret:name>`).

### 8.2 Logs

The log ring and stderr carry:

- unit names;
- interface names;
- channels;
- states;
- program output lines after redaction. The redactor drops lines that contain a known secret value (or its hex form) or the keys `passphrase`, `psk`, `password`, `sae_password`, `wpa_passphrase`, `private_key_passwd`, `auth_server_shared_secret`.

**Client MAC addresses** in hostapd's lines (`AP-STA-CONNECTED`) are masked to the OUI (`aa:bb:cc:XX:XX:XX`) unless the user switches on "show client addresses" in the GUI. **SSIDs of other people's networks** (survey) never enter a log.

### 8.3 The helper's attack surface

- **Inputs:** D-Bus method arguments from local users who pass polkit.
- **Size limits:** 256 KiB per argument.
- **Parsing:** strict TOML/JSON (`deny_unknown_fields`), then `core::validate` (the same checks as the GUI), then generation.
- **Certificates and keys** come as PEM text inside the secrets (§ 3.3): the helper never opens a path a user names.
- **Execution:** no shell; four programs plus `nft` and `udevadm`, from fixed paths.
- **Outputs:** status JSON without secrets and without scan results. `Status` and `Logs` need no polkit (any local user may see what runs); they show the profile, SSIDs, subnets and redacted program lines, never secrets, client host names (dnsmasq is quiet) or full client MACs.
- **Denial of service:** at most one apply at a time, a queue of 8 (then "busy"); confirm, revert and stop on a queue of their own that is never refused; scans on their own thread, one per caller and radio, at most 4, at most every 10 s; per call time budgets; restart limits.

### 8.4 Channel survey without collecting other people's data

- The survey scans and reads the channel survey (busy time).
- Per channel it keeps:
  - the number of networks;
  - the strongest signal;
  - the busy share.
- With `--show-networks` (CLI) or the GUI's switch it also lists SSID, signal and channel of the networks seen, on screen only and never stored. The result goes only to the user who asked (`ScanResult`, once); it is not in `Status` or the log.
- A scan uses an interface of the radio that is up, or makes a temporary `axwscan*` interface, but only on a radio the running profile owns: never on a card of the system or another program. A radio that runs an access point, mesh or IBSS of the profile is not scanned at all (a scan takes it off its channel for seconds, and any user in an active session may ask for one).
- **No monitor interface is created and no frames are captured.** Channel planning does not need it. "Monitor" in this tool means the survey.

### 8.5 No telemetry

No network access of our own, no update check (updates come with the distribution or the signed GitHub release).

## 9. Tests

1. **Unit tests (core)**, everything pure:
   - combination rule;
   - capability assessment;
   - profile parsing (good and bad);
   - validation messages;
   - subnet planner;
   - config generators: golden files plus hostile SSIDs/secrets (newlines, quotes, `#`, `|mac=`, NUL, non-UTF-8);
   - PBKDF2 test vectors (RFC 6070, IEEE 802.11 J.4);
   - nft JSON (structure, only our table, policies);
   - route suggestions;
   - redactor.
2. **Netlink.**
   - Attribute and message parsers with truncation at every byte.
   - A recording of mac80211_hwsim radios built after the documented sources (`tests/hwsim.rs`, `fixtures/hwsim-3radios.json`), replayed through the real reader.
   - `axross-wifi caps --record` writes real recordings from the user's own sticks for more fixtures.
3. **Helper.**
   - The executor against a fake system (records every netlink call, file and process; enforces the sysctl allowlist and "our table only"). Covers the order, the diff, going back to the confirmed state on a failing step, confirm-or-revert (the whole change, the session card, a second apply keeping the target), crash cleanup from a journal (start times, names), handback, bridges, IPv6 forwarding with `accept_ra`.
   - The worker's queues (busy, priority of confirm/revert/stop, scan limits per caller), path/sysctl/route allowlists, the program runner with large output, foreign-firewall detection (firewalld).
   - polkit and D-Bus for real in CI (`hwsim-dbus.sh`: refused without a rule, allowed with the CI rule).
4. **GUI.** The canvas model (pure), a wire dragged in a real egui frame (`Context::run_ui` without a renderer) with simulated pointer input, and every tab of the window rendered headless in demo mode. The README's screenshots are drawn by a small software rasterizer from egui's triangles (no GPU) and CI checks that the committed ones are current (§ 10).
5. **hwsim in CI** (GitHub `ubuntu-24.04`, `scripts/ci/`). `mac80211_hwsim radios=5` (from the running kernel's modules or `linux-modules-extra-$(uname -r)`; if the runner's kernel lacks it, built from the kernel source of the running version, hash logged). Each scenario puts clients in network namespaces with hwsim radios of their own (`iw phy phyN set netns`) and runs the real helper (as root, without D-Bus, through its `--run-profile` test entry) against these profiles, then checks that nothing of ours is left:
   - `caps` and `caps --json` against the five radios;
   - open AP + client (wpa_supplicant in the netns), DHCP lease from dnsmasq, ping;
   - multi-SSID (two BSS on one radio) with separate subnets and zones, isolation between them checked by ping, with a positive control (an allow policy lets the same ping through);
   - WPA2-PSK, WPA3-SAE (PMF required), transition mode with a WPA2-only and an SAE client;
   - OWE and OWE transition;
   - Enterprise with hostapd's internal EAP server (PEAP-MSCHAPv2, test certificates generated in the job) and a client;
   - open mesh and open IBSS (nl80211 joins) with a peer made with `iw`;
   - NAT: client → uplink (veth pairs `ciwan0`/`ciwan1` into a third namespace as "internet"), masquerade checked by the source address seen there; internet-only: a listener on a public address is reached, one on an RFC 1918 address of the upstream side is not (it must time out and see nothing);
   - firewall: our table only (`nft list tables` before and after), revert without confirm (the whole change: interfaces, programs, tables, sysctls);
   - a Wi-Fi uplink (station) to an AP of the job's own, with dhcpcd, the host's default route unchanged, and the upstream's option 121/249 routes (TunnelVision) not installed;
   - IPv6 between zones; a network bridged into a wired LAN (veths `cilan0`/`cilan1`);
   - after every scenario: no interface, table, route, rule (31000-31099), runtime file, program or changed sysctl of ours left;
   - through D-Bus and polkit as the runner user with the installed files (`scripts/ci/hwsim-dbus.sh`): polkit refuses before the CI rule, then `up --yes`, `status`, `log`, `fw show`, `scan`, `down`; revert on request; a Wi-Fi uplink with dhcpcd **inside the shipped systemd unit**; a card taken from NetworkManager (NM installed in the job, limited to `wlan*`) and handed back; secrets in a keyring (gnome-keyring in a `dbus-run-session`).

   Since review 3 also: a system dhcpcd manager refuses the plan; a hostapd killed and restarted leaves its BSS interfaces without RAs; SIGKILL and `--cleanup` leave nothing; wrong WPA2 and SAE passwords, WPA2-only and no-PMF clients stay out of a WPA3-only network; client isolation and IPv6 isolation between zones are checked with positive controls; option 121/249 are forced on the wire and a plain dhcpcd proves they arrive; every test RA is seen arriving on the wire (a packet socket, before netfilter) and not counted by the kernel (dropped by nft); sysctls are compared on the keys present before and after; stale leases are removed between scenarios; each scenario has a 10-minute limit, skipped ones are reported as skipped; the logs are an artifact.

   Since review 2 also: a client's and an upstream's router advertisement leave the host without route or address, and our interfaces have `accept_ra = 0`; a lease with a too wide mask takes the uplink down; a station through systemd-networkd; ufw's input policy is named in the plan; two networks with dnsmasq run at once.

   Not in CI yet: SAE mesh and RSN IBSS through wpa_supplicant (the generated configs are unit-tested; the runner's wpa_supplicant build decides), DFS (hwsim's world domain has no radar channels to clear), the networkd DHCP server, the iwd drop-in (unit-tested; the runner has no iwd), multi-radio wiphys (hwsim has none; parser and rule unit-tested).

## 10. Phases

| Phase | What | State |
|---|---|---|
| 0 | research, design, questions | done |
| 1 | workspace, capability detection (nl80211 + sysfs), `caps` text/JSON/record/replay, capability cards in egui, CI skeleton | done |
| 2 | core model: profile TOML, validation, address planning, config generators, PBKDF2, redactor | done |
| 3 | netlink write side (interfaces, joins, scan/survey, rtnetlink) | done |
| 4 | helper: D-Bus, polkit, allowlist, executor, supervision, takeover/handback, journal, confirm-or-revert | done |
| 5 | firewall and routing: zones, policies, nft JSON, policy routing, suggestions, other-firewall detection | done |
| 6 | client library and full CLI; autostart | done |
| 7 | GUI: canvas builder, lists, firewall matrix, log, survey | done |
| 8 | hwsim CI scenarios, docs | done (CI runs them) |
| 9 | three independent reviews and their fixes | reviews 1 and 2 fixed; review 3 next |
| 10 | real sticks; release (crates.io, signed binaries); screenshots rendered in CI (done) | after the reviews |

## 11. Supply chain

Every dependency goes through axross's gate (`security/supply-chain-cargo.toml`, `security/cargo_baseline/`, run in CI before anything is built). Versions are at least 14 days old, with two **young exceptions** the owner decided for security fixes (each recorded as `young_release` in its baseline entry, accepted by the gate):

- `serde_json` **1.0.157** (published 2026-12-07): the first release with the fixes for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (1.0.154 is affected); adopted after a full diff review (decided 2026-12-07);
- `pin-project-lite` **0.2.19** (published 2026-12-02): a soundness fix (taiki-e/pin-project-lite#100); crates.io yanked every 0.2.7-0.2.18, so 0.2.19 is the only clean 0.2 release (decided 2026-12-02; 14 days would be 2026-12-16).

There are no git sources. Crates and versions already reviewed for axross-amp and axross-files-matrix are copied from their baselines (same `.crate`, same SHA-256); new ones get a full review.

| Crate | Version | Why | Alternatives considered |
|---|---|---|---|
| `libc` | 0.2.191 | netlink socket, `recvfrom`, `setsockopt` | `nix`, `rustix` (bigger; libc is in every tree anyway) |
| `serde` / `serde_json` | 1.0.229 / 1.0.157 (young exception, above) | model, `--json`, nft JSON, D-Bus payloads | none sensible |
| `toml` | 1.1.8 (+ `toml_writer` 1.1.3, new: reviewed) | profiles (user decision: TOML) | `toml_edit` (keeps comments; more code); JSON (not the user's choice) |
| `zbus` | 5.19.0 | helper service, polkit call, NetworkManager/networkd/iwd, client proxy | `dbus` (libdbus C binding), own Unix socket (§ 1.3) |
| `eframe` / `egui` | 0.37.0 (glow, x11, wayland) | GUI, like the other axross apps; 0.38 is younger than 14 days | — |
| `async-signal` / `futures-lite` | 0.2.14 / 2.6.1 (in the tree through zbus) | SIGTERM/SIGINT in the helper without `unsafe` (tear down, hand back) | `signal-hook` (not in the tree), own `sigaction` (`unsafe`) |
| `png` | 0.18.1 (dev only; in the tree through eframe) | the GUI's screenshot test writes and compares PNGs | `egui_kittest` (wgpu and more new crates) |

Every locked crate (332 crate versions) has a baseline entry; all but `toml_writer` (reviewed for this project) come from axross-amp's and axross-files-matrix's baselines at the same versions, and the lock was pinned to those versions where cargo picked newer ones. To be exact about "reviewed": about 95 entries record a real check (build scripts, proc macros, `unsafe` hot spots, findings); the other ~237 carry the gate's automatic verdict (RustSec/OSV clean, age, names, YARA and content scan over every file: nothing flagged) without a line-by-line read. That is the inherited axross policy; the reviews that matter for the root side are the netlink layer (our own) and zbus.

There is **no** tokio, no argument-parsing crate (the CLI parses by hand; every option is in `--help`), no logging framework, no netlink crate and no nftables crate.

**Programs at run time** (from the distribution, not bundled): hostapd, wpa_supplicant, dnsmasq, dhcpcd, nft, iw, udevadm; `busctl` (systemd) for the autostart unit. A missing one is reported by the plan with the package that brings it (Debian/Fedora/Arch names).

**CI actions:**

- pinned by commit SHA, the same pins as axross-amp: `actions/checkout`, `actions/setup-python`, `actions/cache`, `actions/upload-artifact`;
- the gate itself is checked out from `c0decave/axross` at a pinned commit.

## Autostart after a helper restart

`/run/axross-wifi/boot-up` is kept while the confirmed state is the stored boot profile (same profile and secrets,
the canvas layout aside): `up SECONDS`, rewritten every 5 s. A helper that starts restores the profile only if the
mark is younger than 30 s and either systemd restarted it (`NRestarts` above zero) or the helper before it was
restarted by a job and left `restart SECONDS`. A later D-Bus activation finds a stale mark or a zero counter and
stays down. The mark is removed at that decision, so a crash during the restore is tried once; at most 3 restores
in 10 minutes. The restore waits 5 s and is held while a `Stop` is being authorised, which cancels it. It also
stays down when a card it would take carries a remote session. `down`, `autostart disable`, another kept profile,
a stop, `--cleanup` and the removal scripts delete the mark.
