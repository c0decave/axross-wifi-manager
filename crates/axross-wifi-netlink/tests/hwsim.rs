//! The capability reader against a recording of what the kernel says about
//! mac80211_hwsim radios, built message by message after the documented
//! sources (no Wi-Fi hardware here, and nothing invented):
//!
//! - the netlink and nl80211 message formats: Linux v6.12
//!   `include/uapi/linux/{netlink,genetlink,nl80211}.h`;
//! - the split wiphy dump: every message carries `NL80211_ATTR_WIPHY`,
//!   `_WIPHY_NAME` and `_GENERATION` (`nl80211_send_wiphy`), a band's
//!   channels may be spread over several messages;
//! - the radio: `drivers/net/wireless/virtual/mac80211_hwsim.c` (v6.12,
//!   `mac80211_hwsim_new_radio`) with the module defaults
//!   (`support_p2p_device=1`, `channels=1`): interface limits, radar widths,
//!   the 2.4 and 5 GHz channel lists, HT and VHT capabilities, max scan
//!   SSIDs 255 only with channel contexts (so not here);
//! - what mac80211 adds (`net/mac80211/main.c`, v6.12): the default cipher
//!   suites, monitor and AP/VLAN as software types, the SM-PS bits of the HT
//!   capabilities, the feature flags (`NL80211_FEATURE_SAE` among them).
//!
//! Left out (they are not needed by these tests and would need more of the
//! driver's tables): the 6 GHz and S1G bands, HE capabilities, rates, the
//! regulatory flags the world domain puts on channels.

use axross_wifi_core::caps::{BandId, Cipher, IfType};
use axross_wifi_core::combo::{self, ComboRequest};
use axross_wifi_netlink::attr::AttrWriter;
use axross_wifi_netlink::msg::{self, NLM_F_MULTI, NLMSG_DONE, NLMSG_ERROR};
use axross_wifi_netlink::nl80211::Nl80211;
use axross_wifi_netlink::nl80211_consts as c;
use axross_wifi_netlink::transport::{Exchange, Recording, Replay, Transport};
use axross_wifi_netlink::{genl, system_caps};

const FAMILY: u16 = 0x1c;

fn genl_msg(cmd: u16, flags: u16, attrs: &[u8]) -> Vec<u8> {
    msg::build(FAMILY, flags, 0, 0, &msg::genl_payload(cmd as u8, 1, attrs))
}

fn ack() -> String {
    let mut p = 0i32.to_ne_bytes().to_vec();
    p.extend_from_slice(&[0u8; 16]);
    msg::to_hex(&msg::build(NLMSG_ERROR, 0, 0, 0, &p))
}

fn done() -> String {
    msg::to_hex(&msg::build(
        NLMSG_DONE,
        NLM_F_MULTI,
        0,
        0,
        &0i32.to_ne_bytes(),
    ))
}

fn head(w: &mut AttrWriter, idx: u32) {
    w.u32(c::ATTR_WIPHY, idx)
        .string(c::ATTR_WIPHY_NAME, &format!("phy{idx}"))
        .u32(c::ATTR_GENERATION, 1);
}

const CH_2G: [u32; 14] = [
    2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 2484,
];
const CH_5G: [u32; 32] = [
    5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640,
    5660, 5680, 5700, 5745, 5765, 5785, 5805, 5825, 5845, 5855, 5860, 5865, 5870, 5875, 5880, 5885,
];

fn iftypes(w: &mut AttrWriter, kind: u16, types: &[IfType]) {
    w.nested(kind, |n| {
        for t in types {
            n.flag(t.to_nl() as u16);
        }
    });
}

/// HT capabilities: SUP_WIDTH_20_40 | GRN_FLD | SGI_20 | SGI_40 |
/// DSSSCCK40 (hwsim) plus SM_PS_DISABLED << 2 (mac80211).
const HT_CAPA: u16 = 0x0002 | 0x0010 | 0x0020 | 0x0040 | 0x1000 | (3 << 2);
/// VHT: MAX_MPDU_11454 | 160_80PLUS80 | RXLDPC | SGI_80 | SGI_160 | TXSTBC
/// | RXSTBC_4 | MAX_A_MPDU_LENGTH_EXPONENT_MASK.
const VHT_CAPA: u32 = 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x400 | 0x0380_0000;

fn ht_mcs() -> Vec<u8> {
    let mut m = vec![0u8; 16];
    m[0] = 0xff;
    m[1] = 0xff;
    m[12] = 0x01; // IEEE80211_HT_MCS_TX_DEFINED
    m
}

fn band(w: &mut AttrWriter, band: u16, freqs: &[u32], caps: bool, vht: bool) {
    w.nested(c::ATTR_WIPHY_BANDS, |bands| {
        bands.nested(band, |b| {
            if caps {
                b.bytes(c::BAND_ATTR_HT_MCS_SET, &ht_mcs())
                    .u16(c::BAND_ATTR_HT_CAPA, HT_CAPA);
                if vht {
                    let map = 0xaaaau16.to_le_bytes();
                    b.bytes(
                        c::BAND_ATTR_VHT_MCS_SET,
                        &[map[0], map[1], 0, 0, map[0], map[1], 0, 0],
                    )
                    .u32(c::BAND_ATTR_VHT_CAPA, VHT_CAPA);
                }
            }
            b.nested(c::BAND_ATTR_FREQS, |fs| {
                for (i, f) in freqs.iter().enumerate() {
                    fs.nested(i as u16, |ch| {
                        ch.u32(c::FREQUENCY_ATTR_FREQ, *f)
                            .u32(c::FREQUENCY_ATTR_MAX_TX_POWER, 2000);
                    });
                }
            });
        });
    });
}

/// The split dump of one hwsim radio, in several messages.
fn wiphy_messages(idx: u32) -> Vec<String> {
    let mut out = Vec::new();
    let mut m = AttrWriter::new();
    head(&mut m, idx);
    m.bytes(c::ATTR_MAC, &[0x02, 0x00, 0x00, 0x00, idx as u8, 0x00]);
    out.push(m);

    let mut m = AttrWriter::new();
    head(&mut m, idx);
    let ciphers: Vec<u8> = [
        Cipher::WEP40,
        Cipher::WEP104,
        Cipher::TKIP,
        Cipher::CCMP,
        Cipher::CCMP_256,
        Cipher::GCMP,
        Cipher::GCMP_256,
        Cipher::BIP_CMAC_128,
        Cipher::BIP_CMAC_256,
        Cipher::BIP_GMAC_128,
        Cipher::BIP_GMAC_256,
    ]
    .iter()
    .flat_map(|c| c.0.to_ne_bytes())
    .collect();
    m.bytes(c::ATTR_CIPHER_SUITES, &ciphers);
    out.push(m);

    let mut m = AttrWriter::new();
    head(&mut m, idx);
    iftypes(
        &mut m,
        c::ATTR_SUPPORTED_IFTYPES,
        &[
            IfType::Adhoc,
            IfType::Station,
            IfType::Ap,
            IfType::ApVlan,
            IfType::Monitor,
            IfType::MeshPoint,
            IfType::P2pClient,
            IfType::P2pGo,
            IfType::P2pDevice,
            IfType::Ocb,
        ],
    );
    out.push(m);

    // bands: 2.4 GHz whole; 5 GHz in two messages (the capabilities only in
    // the first, as the kernel's chan_start continuation does)
    let mut m = AttrWriter::new();
    head(&mut m, idx);
    band(&mut m, 0, &CH_2G, true, false);
    out.push(m);
    let mut m = AttrWriter::new();
    head(&mut m, idx);
    band(&mut m, 1, &CH_5G[..16], true, true);
    out.push(m);
    let mut m = AttrWriter::new();
    head(&mut m, idx);
    band(&mut m, 1, &CH_5G[16..], false, false);
    out.push(m);

    let mut m = AttrWriter::new();
    head(&mut m, idx);
    m.nested(c::ATTR_SUPPORTED_COMMANDS, |n| {
        for (i, cmd) in [
            c::CMD_NEW_INTERFACE,
            c::CMD_START_AP,
            c::CMD_JOIN_MESH,
            c::CMD_JOIN_IBSS,
        ]
        .iter()
        .enumerate()
        {
            n.u32(i as u16 + 1, *cmd as u32);
        }
    });
    out.push(m);

    let mut m = AttrWriter::new();
    head(&mut m, idx);
    iftypes(
        &mut m,
        c::ATTR_SOFTWARE_IFTYPES,
        &[IfType::ApVlan, IfType::Monitor],
    );
    m.nested(c::ATTR_INTERFACE_COMBINATIONS, |combs| {
        combs.nested(1, |comb| {
            comb.nested(c::IFACE_COMB_LIMITS, |limits| {
                limits.nested(1, |l| {
                    l.u32(c::IFACE_LIMIT_MAX, 1);
                    iftypes(l, c::IFACE_LIMIT_TYPES, &[IfType::Adhoc]);
                });
                limits.nested(2, |l| {
                    l.u32(c::IFACE_LIMIT_MAX, 2048);
                    iftypes(
                        l,
                        c::IFACE_LIMIT_TYPES,
                        &[
                            IfType::Station,
                            IfType::P2pClient,
                            IfType::Ap,
                            IfType::P2pGo,
                            IfType::MeshPoint,
                        ],
                    );
                });
                limits.nested(3, |l| {
                    l.u32(c::IFACE_LIMIT_MAX, 1);
                    iftypes(l, c::IFACE_LIMIT_TYPES, &[IfType::P2pDevice]);
                });
            });
            comb.u32(c::IFACE_COMB_MAXNUM, 2050)
                .u32(c::IFACE_COMB_NUM_CHANNELS, 1);
            // 5, 10, 20_NOHT, 20, 40, 80, 160
            let widths = (1 << 6) | (1 << 7) | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5);
            comb.u32(c::IFACE_COMB_RADAR_DETECT_WIDTHS, widths);
        });
    });
    // SK_TX_STATUS | SAE | HT_IBSS | VIF_TXPOWER | MAC_ON_CREATE |
    // USERSPACE_MPM | FULL_AP_CLIENT_STATE (mac80211), plus LOW_PRIORITY_SCAN
    // | AP_SCAN (no hw_scan without channel contexts)
    let flags = 1
        | (1 << 5)
        | (1 << 1)
        | (1 << 9)
        | (1 << 27)
        | (1 << 16)
        | (1 << 15)
        | (1 << 6)
        | (1 << 8);
    m.u32(c::ATTR_FEATURE_FLAGS, flags);
    m.nested(c::ATTR_MBSSID_CONFIG, |n| {
        n.u8(c::MBSSID_CONFIG_ATTR_MAX_INTERFACES, 8)
            .u8(c::MBSSID_CONFIG_ATTR_MAX_EMA_PROFILE_PERIODICITY, 3);
    });
    out.push(m);

    out.iter()
        .map(|w| msg::to_hex(&genl_msg(c::CMD_NEW_WIPHY, NLM_F_MULTI, w.as_slice())))
        .collect()
}

fn interface_message(idx: u32) -> String {
    let mut w = AttrWriter::new();
    w.u32(c::ATTR_IFINDEX, 10 + idx)
        .string(c::ATTR_IFNAME, &format!("wlan{idx}"))
        .u32(c::ATTR_WIPHY, idx)
        .u32(c::ATTR_IFTYPE, IfType::Station.to_nl())
        .u64(c::ATTR_WDEV, ((idx as u64) << 32) | 1)
        .bytes(c::ATTR_MAC, &[0x02, 0x00, 0x00, 0x00, idx as u8, 0x00])
        .u32(c::ATTR_GENERATION, 1);
    msg::to_hex(&genl_msg(c::CMD_NEW_INTERFACE, NLM_F_MULTI, w.as_slice()))
}

fn request(cmd: u16, flags: u16, attrs: &[u8]) -> String {
    msg::to_hex(&Nl80211 { family: FAMILY }.request(cmd, flags, attrs))
}

/// The recording `system_caps` needs for `radios` hwsim radios.
fn recording(radios: u32) -> Recording {
    let mut fam = AttrWriter::new();
    fam.u16(genl::CTRL_ATTR_FAMILY_ID, FAMILY)
        .string(genl::CTRL_ATTR_FAMILY_NAME, "nl80211");
    let fam_reply = msg::to_hex(&msg::build(
        genl::GENL_ID_CTRL,
        0,
        0,
        0,
        &msg::genl_payload(1, 2, fam.as_slice()),
    ));
    let mut pf = AttrWriter::new();
    pf.u32(c::ATTR_PROTOCOL_FEATURES, 1);
    let pf_reply = msg::to_hex(&genl_msg(c::CMD_GET_PROTOCOL_FEATURES, 0, pf.as_slice()));
    let mut split = AttrWriter::new();
    split.flag(c::ATTR_SPLIT_WIPHY_DUMP);
    let mut wiphys: Vec<String> = (0..radios).flat_map(wiphy_messages).collect();
    wiphys.push(done());
    let mut ifaces: Vec<String> = (0..radios).map(interface_message).collect();
    ifaces.push(done());
    let mut reg = AttrWriter::new();
    reg.string(c::ATTR_REG_ALPHA2, "00")
        .u8(c::ATTR_DFS_REGION, 0);
    let reg_reply = msg::to_hex(&genl_msg(c::CMD_GET_REG, 0, reg.as_slice()));
    Recording {
        about: "built by tests/hwsim.rs after mac80211_hwsim v6.12".into(),
        exchanges: vec![
            Exchange {
                request: msg::to_hex(&genl::family_request("nl80211")),
                replies: vec![fam_reply, ack()],
            },
            Exchange {
                request: request(c::CMD_GET_PROTOCOL_FEATURES, msg::NLM_F_ACK, &[]),
                replies: vec![pf_reply, ack()],
            },
            Exchange {
                request: request(c::CMD_GET_WIPHY, msg::NLM_F_DUMP, split.as_slice()),
                replies: wiphys,
            },
            Exchange {
                request: request(c::CMD_GET_INTERFACE, msg::NLM_F_DUMP, &[]),
                replies: ifaces,
            },
            Exchange {
                request: request(c::CMD_GET_REG, msg::NLM_F_ACK, &[]),
                replies: vec![reg_reply, ack()],
            },
        ],
    }
}

#[test]
fn hwsim_three_radios() {
    let rec = recording(3);
    let mut t = Replay::new(&rec).unwrap();
    let caps = system_caps(&mut t, None).unwrap();
    assert!(caps.notes.is_empty(), "{:?}", caps.notes);
    assert_eq!(caps.regulatory.as_ref().unwrap().alpha2, "00");
    assert_eq!(caps.phys.len(), 3);
    let p = &caps.phys[1];
    assert_eq!(p.name, "phy1");
    assert_eq!(p.mac.as_deref(), Some("02:00:00:00:01:00"));
    assert!(p.supports(IfType::Ap) && p.supports(IfType::MeshPoint) && p.supports(IfType::Adhoc));
    assert_eq!(p.software_iftypes, vec![IfType::ApVlan, IfType::Monitor]);
    assert_eq!(p.combinations.len(), 1);
    assert_eq!(p.combinations[0].max_interfaces, 2050);
    assert_eq!(p.combinations[0].limits[1].max, 2048);
    assert_eq!(p.max_of(IfType::Ap), Some(2048));
    assert_eq!(p.bands.len(), 2);
    let b2 = &p.bands[0];
    assert_eq!(b2.band, BandId::Ghz2);
    assert_eq!(b2.channels.len(), 14);
    assert_eq!(b2.channels[13].number, Some(14));
    let ht = b2.ht.as_ref().unwrap();
    assert!(ht.ht40 && ht.sgi20 && ht.sgi40);
    assert_eq!(ht.rx_streams, 2);
    assert!(b2.vht.is_none());
    let b5 = &p.bands[1];
    assert_eq!(
        b5.channels.len(),
        32,
        "the two parts of the 5 GHz band are merged"
    );
    assert_eq!(b5.channels[0].number, Some(36));
    let vht = b5.vht.as_ref().unwrap();
    assert!(vht.w160 && vht.w80p80 && vht.sgi80 && vht.sgi160);
    assert_eq!(vht.rx_streams, 8);
    assert_eq!(p.ciphers.len(), 11);
    assert!(p.features.has("sae"));
    assert!(p.commands.iter().any(|c| c == "join-mesh"));
    assert_eq!(p.mbssid.as_ref().unwrap().max_interfaces, Some(8));
    assert_eq!(p.interfaces.len(), 1);
    assert_eq!(p.interfaces[0].name, "wlan1");
    assert_eq!(p.interfaces[0].iftype, IfType::Station);

    let a = p.assess();
    assert!(a.ap.is_usable() && a.mesh.is_usable() && a.ibss.is_usable());
    assert_eq!(a.max_ap, 2048);
    assert_eq!(a.wpa3_sae, axross_wifi_core::caps::Support::Yes);
    assert_eq!(a.owe, axross_wifi_core::caps::Support::Yes);
    assert!(a.ap_and_station.is_usable());

    // four APs and a station on one channel fit; two channels do not
    let req = ComboRequest {
        ifaces: vec![
            IfType::Ap,
            IfType::Ap,
            IfType::Ap,
            IfType::Ap,
            IfType::Station,
        ],
        channels: 1,
        ..Default::default()
    };
    assert!(combo::check(p, &req).fits());
    let req2 = ComboRequest { channels: 2, ..req };
    assert!(!combo::check(p, &req2).fits());

    // the report and the JSON carry the same
    let text = axross_wifi_core::report::render(&caps, true);
    assert!(text.contains("phy2 (wiphy 2)"));
    assert!(text.contains("combination 1"));
    let json = serde_json::to_string(&caps).unwrap();
    let back: axross_wifi_core::caps::SystemCaps = serde_json::from_str(&json).unwrap();
    assert_eq!(back, caps);
}

#[test]
fn recording_survives_json_and_truncation() {
    let rec = recording(1);
    let json = serde_json::to_string(&rec).unwrap();
    let mut t = Replay::from_json(&json).unwrap();
    assert_eq!(system_caps(&mut t, None).unwrap().phys.len(), 1);
    // every reply cut short anywhere: an error or a result, never a panic
    let n = rec.exchanges[2].replies.len();
    for i in 0..n - 1 {
        let full = rec.exchanges[2].replies[i].clone();
        for keep in (32..full.len()).step_by(18) {
            let mut r = rec.clone();
            r.exchanges[2].replies[i] = full[..keep - keep % 2].to_string();
            if let Ok(mut t) = Replay::new(&r) {
                let _ = system_caps(&mut t, None);
            }
        }
    }
}

#[test]
fn no_nl80211_means_no_radios() {
    let mut p = (-libc_enoent()).to_ne_bytes().to_vec();
    p.extend_from_slice(&[0u8; 16]);
    let rec = Recording {
        about: String::new(),
        exchanges: vec![Exchange {
            request: msg::to_hex(&genl::family_request("nl80211")),
            replies: vec![msg::to_hex(&msg::build(NLMSG_ERROR, 0, 0, 0, &p))],
        }],
    };
    let mut t = Replay::new(&rec).unwrap();
    let caps = system_caps(&mut t, None).unwrap();
    assert!(caps.phys.is_empty());
    assert_eq!(caps.notes.len(), 1);
    // an unknown request is refused, not guessed
    assert!(t.exchange(&msg::build(1, 1, 0, 0, &[])).is_err());
}

fn libc_enoent() -> i32 {
    2
}

/// `fixtures/hwsim-3radios.json` (for `axross-wifi caps --replay` and the
/// GUI's `--replay`) is exactly this recording; regenerate it with
/// `AXW_WRITE_FIXTURES=1 cargo test -p axross-wifi-netlink --test hwsim`.
#[test]
fn committed_fixture_is_current() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/hwsim-3radios.json"
    );
    let text = serde_json::to_string_pretty(&recording(3)).unwrap() + "\n";
    if std::env::var_os("AXW_WRITE_FIXTURES").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    let have = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        have == text,
        "fixtures/hwsim-3radios.json is stale: regenerate it (see this test's doc)"
    );
}
