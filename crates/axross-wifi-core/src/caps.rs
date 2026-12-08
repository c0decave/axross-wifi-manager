//! What the radios can do: the model the nl80211 layer fills in
//! (`axross-wifi-netlink`) and everything else reads (CLI, GUI, the plan
//! validator). No I/O here.
//!
//! The numeric values (interface types, bands, cipher suites, channel
//! widths, DFS regions) are those of Linux's `include/uapi/linux/nl80211.h`
//! and IEEE 802.11-2020 (cipher suite selectors, table 9-149).

use serde::{Deserialize, Serialize};

/// An nl80211 interface type (`enum nl80211_iftype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IfType {
    Adhoc,
    Station,
    Ap,
    ApVlan,
    Wds,
    Monitor,
    MeshPoint,
    P2pClient,
    P2pGo,
    P2pDevice,
    Ocb,
    Nan,
    Unknown(u32),
}

impl IfType {
    pub fn from_nl(v: u32) -> IfType {
        match v {
            1 => IfType::Adhoc,
            2 => IfType::Station,
            3 => IfType::Ap,
            4 => IfType::ApVlan,
            5 => IfType::Wds,
            6 => IfType::Monitor,
            7 => IfType::MeshPoint,
            8 => IfType::P2pClient,
            9 => IfType::P2pGo,
            10 => IfType::P2pDevice,
            11 => IfType::Ocb,
            12 => IfType::Nan,
            other => IfType::Unknown(other),
        }
    }

    pub fn to_nl(self) -> u32 {
        match self {
            IfType::Adhoc => 1,
            IfType::Station => 2,
            IfType::Ap => 3,
            IfType::ApVlan => 4,
            IfType::Wds => 5,
            IfType::Monitor => 6,
            IfType::MeshPoint => 7,
            IfType::P2pClient => 8,
            IfType::P2pGo => 9,
            IfType::P2pDevice => 10,
            IfType::Ocb => 11,
            IfType::Nan => 12,
            IfType::Unknown(v) => v,
        }
    }

    /// The name `iw` and the kernel documentation use.
    pub fn label(self) -> String {
        match self {
            IfType::Adhoc => "IBSS".into(),
            IfType::Station => "managed".into(),
            IfType::Ap => "AP".into(),
            IfType::ApVlan => "AP/VLAN".into(),
            IfType::Wds => "WDS".into(),
            IfType::Monitor => "monitor".into(),
            IfType::MeshPoint => "mesh point".into(),
            IfType::P2pClient => "P2P-client".into(),
            IfType::P2pGo => "P2P-GO".into(),
            IfType::P2pDevice => "P2P-device".into(),
            IfType::Ocb => "outside context of a BSS".into(),
            IfType::Nan => "NAN".into(),
            IfType::Unknown(v) => format!("type {v}"),
        }
    }

    /// Every type a bitmap (bit n = nl80211 type n) names, in order.
    pub fn from_bitmap(bits: u32) -> Vec<IfType> {
        (0..32)
            .filter(|b| bits & (1 << b) != 0)
            .map(IfType::from_nl)
            .collect()
    }
}

/// A frequency band (`enum nl80211_band`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BandId {
    #[serde(rename = "2.4ghz")]
    Ghz2,
    #[serde(rename = "5ghz")]
    Ghz5,
    #[serde(rename = "60ghz")]
    Ghz60,
    #[serde(rename = "6ghz")]
    Ghz6,
    #[serde(rename = "s1g")]
    S1g,
    /// Light communication (IEEE 802.11bb).
    Lc,
    Unknown(u32),
}

impl BandId {
    pub fn from_nl(v: u32) -> BandId {
        match v {
            0 => BandId::Ghz2,
            1 => BandId::Ghz5,
            2 => BandId::Ghz60,
            3 => BandId::Ghz6,
            4 => BandId::S1g,
            5 => BandId::Lc,
            other => BandId::Unknown(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            BandId::Ghz2 => "2.4 GHz".into(),
            BandId::Ghz5 => "5 GHz".into(),
            BandId::Ghz60 => "60 GHz".into(),
            BandId::Ghz6 => "6 GHz".into(),
            BandId::S1g => "sub-1 GHz".into(),
            BandId::Lc => "light".into(),
            BandId::Unknown(v) => format!("band {v}"),
        }
    }
}

/// A channel width (`enum nl80211_chan_width`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChanWidth {
    W20NoHt,
    W20,
    W40,
    W80,
    W80P80,
    W160,
    W5,
    W10,
    W1,
    W2,
    W4,
    W8,
    W16,
    W320,
    Unknown(u32),
}

impl ChanWidth {
    pub fn from_nl(v: u32) -> ChanWidth {
        match v {
            0 => ChanWidth::W20NoHt,
            1 => ChanWidth::W20,
            2 => ChanWidth::W40,
            3 => ChanWidth::W80,
            4 => ChanWidth::W80P80,
            5 => ChanWidth::W160,
            6 => ChanWidth::W5,
            7 => ChanWidth::W10,
            8 => ChanWidth::W1,
            9 => ChanWidth::W2,
            10 => ChanWidth::W4,
            11 => ChanWidth::W8,
            12 => ChanWidth::W16,
            13 => ChanWidth::W320,
            other => ChanWidth::Unknown(other),
        }
    }

    pub fn to_nl(self) -> u32 {
        match self {
            ChanWidth::W20NoHt => 0,
            ChanWidth::W20 => 1,
            ChanWidth::W40 => 2,
            ChanWidth::W80 => 3,
            ChanWidth::W80P80 => 4,
            ChanWidth::W160 => 5,
            ChanWidth::W5 => 6,
            ChanWidth::W10 => 7,
            ChanWidth::W1 => 8,
            ChanWidth::W2 => 9,
            ChanWidth::W4 => 10,
            ChanWidth::W8 => 11,
            ChanWidth::W16 => 12,
            ChanWidth::W320 => 13,
            ChanWidth::Unknown(v) => v,
        }
    }

    pub fn label(self) -> String {
        match self {
            ChanWidth::W20NoHt => "20 MHz (no HT)".into(),
            ChanWidth::W20 => "20 MHz".into(),
            ChanWidth::W40 => "40 MHz".into(),
            ChanWidth::W80 => "80 MHz".into(),
            ChanWidth::W80P80 => "80+80 MHz".into(),
            ChanWidth::W160 => "160 MHz".into(),
            ChanWidth::W5 => "5 MHz".into(),
            ChanWidth::W10 => "10 MHz".into(),
            ChanWidth::W1 => "1 MHz".into(),
            ChanWidth::W2 => "2 MHz".into(),
            ChanWidth::W4 => "4 MHz".into(),
            ChanWidth::W8 => "8 MHz".into(),
            ChanWidth::W16 => "16 MHz".into(),
            ChanWidth::W320 => "320 MHz".into(),
            ChanWidth::Unknown(v) => format!("width {v}"),
        }
    }

    pub fn from_bitmap(bits: u32) -> Vec<ChanWidth> {
        (0..32)
            .filter(|b| bits & (1 << b) != 0)
            .map(ChanWidth::from_nl)
            .collect()
    }
}

/// A DFS region (`enum nl80211_dfs_regions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DfsRegion {
    Unset,
    Fcc,
    Etsi,
    Jp,
    Unknown(u32),
}

impl DfsRegion {
    pub fn from_nl(v: u32) -> DfsRegion {
        match v {
            0 => DfsRegion::Unset,
            1 => DfsRegion::Fcc,
            2 => DfsRegion::Etsi,
            3 => DfsRegion::Jp,
            other => DfsRegion::Unknown(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            DfsRegion::Unset => "unset".into(),
            DfsRegion::Fcc => "FCC".into(),
            DfsRegion::Etsi => "ETSI".into(),
            DfsRegion::Jp => "JP".into(),
            DfsRegion::Unknown(v) => format!("region {v}"),
        }
    }

    /// The regions of a bitmap (bit n = region n), as in
    /// `NL80211_IFACE_COMB_RADAR_DETECT_REGIONS`.
    pub fn from_bitmap(bits: u32) -> Vec<DfsRegion> {
        (0..32)
            .filter(|b| bits & (1 << b) != 0)
            .map(DfsRegion::from_nl)
            .collect()
    }
}

/// A cipher suite selector (OUI << 8 | type), e.g. `0x000FAC04` = CCMP-128.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cipher(pub u32);

impl Cipher {
    pub const WEP40: Cipher = Cipher(0x000F_AC01);
    pub const TKIP: Cipher = Cipher(0x000F_AC02);
    pub const CCMP: Cipher = Cipher(0x000F_AC04);
    pub const WEP104: Cipher = Cipher(0x000F_AC05);
    pub const BIP_CMAC_128: Cipher = Cipher(0x000F_AC06);
    pub const GCMP: Cipher = Cipher(0x000F_AC08);
    pub const GCMP_256: Cipher = Cipher(0x000F_AC09);
    pub const CCMP_256: Cipher = Cipher(0x000F_AC0A);
    pub const BIP_GMAC_128: Cipher = Cipher(0x000F_AC0B);
    pub const BIP_GMAC_256: Cipher = Cipher(0x000F_AC0C);
    pub const BIP_CMAC_256: Cipher = Cipher(0x000F_AC0D);

    pub fn name(self) -> String {
        match self {
            Cipher::WEP40 => "WEP-40".into(),
            Cipher::TKIP => "TKIP".into(),
            Cipher::CCMP => "CCMP-128".into(),
            Cipher::WEP104 => "WEP-104".into(),
            Cipher::BIP_CMAC_128 => "BIP-CMAC-128".into(),
            Cipher::GCMP => "GCMP-128".into(),
            Cipher::GCMP_256 => "GCMP-256".into(),
            Cipher::CCMP_256 => "CCMP-256".into(),
            Cipher::BIP_GMAC_128 => "BIP-GMAC-128".into(),
            Cipher::BIP_GMAC_256 => "BIP-GMAC-256".into(),
            Cipher::BIP_CMAC_256 => "BIP-CMAC-256".into(),
            Cipher(0x0014_7201) => "SMS4 (WAPI)".into(),
            Cipher(v) => format!(
                "{:02X}-{:02X}-{:02X}:{}",
                (v >> 24) & 0xff,
                (v >> 16) & 0xff,
                (v >> 8) & 0xff,
                v & 0xff
            ),
        }
    }

    /// A group management cipher (BIP): the driver can protect management
    /// frames (802.11w, needed for WPA3 and OWE).
    pub fn is_bip(self) -> bool {
        matches!(
            self,
            Cipher::BIP_CMAC_128
                | Cipher::BIP_CMAC_256
                | Cipher::BIP_GMAC_128
                | Cipher::BIP_GMAC_256
        )
    }
}

/// One entry of an interface combination: at most `max` interfaces whose
/// types are in `types` (`NL80211_IFACE_LIMIT_*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceLimit {
    pub max: u32,
    pub types: Vec<IfType>,
}

/// A set of interfaces the driver can run at the same time
/// (`NL80211_ATTR_INTERFACE_COMBINATIONS`, one `NL80211_IFACE_COMB_*` entry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceCombination {
    pub limits: Vec<IfaceLimit>,
    /// The most interfaces in total.
    pub max_interfaces: u32,
    /// How many different channels they may use at once.
    pub num_channels: u32,
    /// All beacon intervals must match (station and AP).
    pub sta_ap_bi_match: bool,
    /// Widths radar detection works on while this combination runs; empty:
    /// no DFS channels with this combination.
    pub radar_detect_widths: Vec<ChanWidth>,
    pub radar_detect_regions: Vec<DfsRegion>,
    /// Beacon intervals must have this GCD (TU), when given.
    pub beacon_int_min_gcd: Option<u32>,
}

/// The DFS state of a radar channel (`enum nl80211_dfs_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DfsState {
    /// Usable after a channel availability check (CAC).
    Usable,
    /// A radar was detected: not usable for now.
    Unavailable,
    /// The CAC passed: usable now.
    Available,
    Unknown(u32),
}

impl DfsState {
    pub fn from_nl(v: u32) -> DfsState {
        match v {
            0 => DfsState::Usable,
            1 => DfsState::Unavailable,
            2 => DfsState::Available,
            other => DfsState::Unknown(other),
        }
    }
}

/// A channel of a band as the driver and the regulatory domain allow it
/// (`NL80211_FREQUENCY_ATTR_*`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Channel {
    pub freq_mhz: u32,
    /// The IEEE channel number, computed from the frequency and band.
    pub number: Option<u32>,
    pub disabled: bool,
    /// No initiating radiation: no AP, mesh or IBSS here (passive only).
    pub no_ir: bool,
    pub radar: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dfs_state: Option<DfsState>,
    /// mBm (dBm × 100).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tx_power_mbm: Option<u32>,
    pub indoor_only: bool,
    pub no_ht40_minus: bool,
    pub no_ht40_plus: bool,
    pub no_80mhz: bool,
    pub no_160mhz: bool,
    pub no_he: bool,
    pub no_eht: bool,
}

impl Channel {
    /// Allowed for an interface that sends on its own (AP, mesh, IBSS).
    pub fn can_initiate(&self) -> bool {
        !self.disabled && !self.no_ir
    }
}

/// HT (802.11n) capabilities of a band.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtCaps {
    /// The HT Capabilities Info field (IEEE 802.11-2020 9.4.2.55.2).
    pub capa: u16,
    pub ht40: bool,
    pub sgi20: bool,
    pub sgi40: bool,
    pub ldpc: bool,
    /// Receive spatial streams from the MCS set (count of non-zero bytes of
    /// the first four of the Rx MCS bitmask).
    pub rx_streams: u8,
}

impl HtCaps {
    pub fn new(capa: u16, mcs_set: Option<&[u8]>) -> HtCaps {
        let rx_streams = mcs_set
            .map(|m| m.iter().take(4).filter(|b| **b != 0).count() as u8)
            .unwrap_or(0);
        HtCaps {
            capa,
            ldpc: capa & 0x0001 != 0,
            ht40: capa & 0x0002 != 0,
            sgi20: capa & 0x0020 != 0,
            sgi40: capa & 0x0040 != 0,
            rx_streams,
        }
    }
}

/// VHT (802.11ac) capabilities of a band.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhtCaps {
    /// The VHT Capabilities Info field (IEEE 802.11-2020 9.4.2.157.2).
    pub capa: u32,
    pub w160: bool,
    pub w80p80: bool,
    pub sgi80: bool,
    pub sgi160: bool,
    /// Receive spatial streams (fields of the Rx VHT-MCS map that are not 3).
    pub rx_streams: u8,
}

impl VhtCaps {
    pub fn new(capa: u32, mcs_set: Option<&[u8]>) -> VhtCaps {
        // Supported Channel Width Set, bits 2-3: 0 = 80 only, 1 = 160,
        // 2 = 160 and 80+80.
        let set = (capa >> 2) & 0x3;
        let rx_streams = mcs_set
            .filter(|m| m.len() >= 2)
            .map(|m| {
                let map = u16::from_le_bytes([m[0], m[1]]);
                (0..8).filter(|i| (map >> (2 * i)) & 0x3 != 0x3).count() as u8
            })
            .unwrap_or(0);
        VhtCaps {
            capa,
            w160: set == 1 || set == 2,
            w80p80: set == 2,
            sgi80: capa & 0x0000_0020 != 0,
            sgi160: capa & 0x0000_0040 != 0,
            rx_streams,
        }
    }
}

/// HE (802.11ax) or EHT (802.11be) support of some interface types on a band
/// (`NL80211_BAND_ATTR_IFTYPE_DATA`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IftypeData {
    pub iftypes: Vec<IfType>,
    /// HE PHY capabilities (11 bytes), when HE is supported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub he_phy: Option<Vec<u8>>,
    /// EHT PHY capabilities, when EHT is supported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eht_phy: Option<Vec<u8>>,
}

impl IftypeData {
    pub fn he(&self) -> bool {
        self.he_phy.as_ref().is_some_and(|p| !p.is_empty())
    }

    pub fn eht(&self) -> bool {
        self.eht_phy.as_ref().is_some_and(|p| !p.is_empty())
    }

    /// HE widths from the Channel Width Set (HE PHY capabilities, byte 0,
    /// bits 1-4; IEEE 802.11ax-2021 9.4.2.248.3).
    pub fn he_widths(&self) -> Vec<&'static str> {
        let Some(b0) = self.he_phy.as_ref().and_then(|p| p.first().copied()) else {
            return Vec::new();
        };
        let mut v = Vec::new();
        if b0 & 0x02 != 0 {
            v.push("40 MHz (2.4 GHz)");
        }
        if b0 & 0x04 != 0 {
            v.push("40/80 MHz (5/6 GHz)");
        }
        if b0 & 0x08 != 0 {
            v.push("160 MHz");
        }
        if b0 & 0x10 != 0 {
            v.push("80+80 MHz");
        }
        v
    }

    /// EHT 320 MHz in 6 GHz (EHT PHY capabilities, byte 0, bit 1; IEEE
    /// 802.11be).
    pub fn eht_320(&self) -> bool {
        self.eht_phy
            .as_ref()
            .and_then(|p| p.first())
            .is_some_and(|b| b & 0x02 != 0)
    }
}

/// One band of a radio.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Band {
    pub band: BandId,
    pub channels: Vec<Channel>,
    /// Legacy bitrates in 100 kbit/s.
    pub rates: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ht: Option<HtCaps>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vht: Option<VhtCaps>,
    pub iftype_data: Vec<IftypeData>,
}

impl Band {
    pub fn new(band: BandId) -> Band {
        Band {
            band,
            channels: Vec::new(),
            rates: Vec::new(),
            ht: None,
            vht: None,
            iftype_data: Vec::new(),
        }
    }

    pub fn he(&self) -> bool {
        self.iftype_data.iter().any(IftypeData::he)
    }

    pub fn eht(&self) -> bool {
        self.iftype_data.iter().any(IftypeData::eht)
    }

    /// The standards the band supports, oldest first ("a/b/g" by band).
    pub fn standards(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        match self.band {
            BandId::Ghz2 => {
                v.push("802.11b/g");
            }
            BandId::Ghz5 => v.push("802.11a"),
            BandId::Ghz60 => v.push("802.11ad"),
            BandId::S1g => v.push("802.11ah"),
            _ => {}
        }
        if self.ht.is_some() {
            v.push("802.11n (HT)");
        }
        if self.vht.is_some() {
            v.push("802.11ac (VHT)");
        }
        if self.he() {
            v.push("802.11ax (HE)");
        }
        if self.eht() {
            v.push("802.11be (EHT)");
        }
        v
    }
}

/// Where the radio sits: bus, driver, ids (from sysfs).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// `pci`, `usb`, `sdio`, `platform`, `virtual`, ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bus: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    /// Vendor and product (USB) or device (PCI) id, lower-case hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsystem_vendor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsystem_device_id: Option<String>,
    /// The strings a USB device reports about itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The sysfs device path (for the takeover's own checks).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysfs_path: Option<String>,
}

/// A network interface on a radio (`NL80211_CMD_GET_INTERFACE`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetIf {
    pub ifindex: u32,
    pub name: String,
    pub iftype: IfType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<ChanWidth>,
    /// The SSID it serves or is connected to; shown as text when valid
    /// UTF-8, else as hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
}

/// The multiple-BSSID limits (`NL80211_ATTR_MBSSID_CONFIG`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbssidConfig {
    pub max_interfaces: Option<u32>,
    pub max_ema_profile_periodicity: Option<u32>,
}

/// One rule of a regulatory domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegRule {
    pub start_khz: u32,
    pub end_khz: u32,
    pub max_bw_khz: u32,
    /// mBm.
    pub max_eirp_mbm: u32,
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dfs_cac_ms: Option<u32>,
}

/// A regulatory domain (`NL80211_CMD_GET_REG`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegDomain {
    /// ISO 3166 alpha-2, `00` for the world domain.
    pub alpha2: String,
    pub dfs_region: DfsRegion,
    pub rules: Vec<RegRule>,
}

/// Selected driver features (`NL80211_ATTR_FEATURE_FLAGS`,
/// `NL80211_ATTR_EXT_FEATURES`), named.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    /// `NL80211_FEATURE_*` flags that are set, by name.
    pub flags: Vec<String>,
    /// `NL80211_EXT_FEATURE_*` that are set, by name (unknown ones as
    /// `ext-N`).
    pub ext: Vec<String>,
}

impl Features {
    pub fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name) || self.ext.iter().any(|f| f == name)
    }
}

/// Everything known about one radio (wiphy).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Phy {
    pub index: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub supported_iftypes: Vec<IfType>,
    /// Types that need no slot in a combination (usually monitor, AP/VLAN).
    pub software_iftypes: Vec<IfType>,
    pub combinations: Vec<IfaceCombination>,
    pub bands: Vec<Band>,
    pub ciphers: Vec<Cipher>,
    pub features: Features,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_scan_ssids: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ap_assoc_sta: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbssid: Option<MbssidConfig>,
    /// The driver keeps the AP's station state itself (hardware SME).
    pub device_ap_sme: bool,
    /// The driver brings its own regulatory domain.
    pub self_managed_reg: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antennas_tx: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antennas_rx: Option<u32>,
    /// The supported nl80211 commands, by name (as far as known).
    pub commands: Vec<String>,
    pub device: DeviceInfo,
    pub interfaces: Vec<NetIf>,
    /// The regulatory domain of a self-managed radio.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regulatory: Option<RegDomain>,
}

impl Phy {
    pub fn new(index: u32) -> Phy {
        Phy {
            index,
            name: format!("phy{index}"),
            mac: None,
            supported_iftypes: Vec::new(),
            software_iftypes: Vec::new(),
            combinations: Vec::new(),
            bands: Vec::new(),
            ciphers: Vec::new(),
            features: Features::default(),
            max_scan_ssids: None,
            max_ap_assoc_sta: None,
            mbssid: None,
            device_ap_sme: false,
            self_managed_reg: false,
            antennas_tx: None,
            antennas_rx: None,
            commands: Vec::new(),
            device: DeviceInfo::default(),
            interfaces: Vec::new(),
            regulatory: None,
        }
    }

    pub fn supports(&self, t: IfType) -> bool {
        self.supported_iftypes.contains(&t)
    }

    pub fn has_cipher(&self, c: Cipher) -> bool {
        self.ciphers.contains(&c)
    }

    /// The most interfaces of type `t` that can run at once, in any
    /// combination (software types: unlimited, reported as `None`). A radio
    /// without combinations runs one interface at a time.
    pub fn max_of(&self, t: IfType) -> Option<u32> {
        if self.software_iftypes.contains(&t) {
            return None;
        }
        if !self.supports(t) {
            return Some(0);
        }
        if self.combinations.is_empty() {
            return Some(1);
        }
        Some(
            self.combinations
                .iter()
                .map(|c| {
                    let per_limit = c
                        .limits
                        .iter()
                        .filter(|l| l.types.contains(&t))
                        .map(|l| l.max)
                        .min()
                        .unwrap_or(0);
                    per_limit.min(c.max_interfaces)
                })
                .max()
                .unwrap_or(0),
        )
    }

    /// The summary the CLI's and the GUI's cards show (see
    /// [`Assessment`]).
    pub fn assess(&self) -> Assessment {
        Assessment::of(self)
    }
}

/// Support for one role or one security mode: yes, no, or depends (with why).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "support", content = "why")]
pub enum Support {
    Yes,
    No(String),
    /// Possible, with the reason it is not certain.
    Likely(String),
}

impl Support {
    pub fn is_usable(&self) -> bool {
        !matches!(self, Support::No(_))
    }

    pub fn word(&self) -> &'static str {
        match self {
            Support::Yes => "yes",
            Support::No(_) => "no",
            Support::Likely(_) => "likely",
        }
    }
}

/// What a radio is good for, derived from its capabilities. Each verdict
/// says why when it is not a plain yes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub ap: Support,
    /// The most AP interfaces (SSIDs) at once.
    pub max_ap: u32,
    pub station: Support,
    pub max_station: u32,
    pub mesh: Support,
    pub ibss: Support,
    pub monitor: Support,
    /// AP and station at the same time (an uplink and a hotspot on one card).
    pub ap_and_station: Support,
    pub wpa2_psk: Support,
    pub wpa3_sae: Support,
    pub owe: Support,
    pub pmf: Support,
    pub enterprise: Support,
    pub wep: Support,
    pub dfs: Support,
    pub bands: Vec<String>,
}

impl Assessment {
    pub fn of(p: &Phy) -> Assessment {
        let max_ap = p.max_of(IfType::Ap).unwrap_or(u32::MAX);
        let max_station = p.max_of(IfType::Station).unwrap_or(u32::MAX);
        let role = |t: IfType| {
            if p.supports(t) {
                Support::Yes
            } else {
                Support::No(format!("the driver does not offer the {} type", t.label()))
            }
        };
        let ap = role(IfType::Ap);
        let ccmp = p.has_cipher(Cipher::CCMP);
        let bip = p.ciphers.iter().any(|c| c.is_bip());
        let mac80211_sme = !p.device_ap_sme;
        let wpa2_psk = if ccmp {
            Support::Yes
        } else {
            Support::No("no CCMP-128 cipher".into())
        };
        let pmf = if bip {
            Support::Yes
        } else {
            Support::No("no BIP cipher (management frame protection)".into())
        };
        let sae_flag = p.features.has("sae")
            || p.features.has("sae-offload-ap")
            || p.features.has("sae-offload");
        let wpa3_sae = match (ccmp, bip, sae_flag) {
            (false, _, _) => Support::No("no CCMP-128 cipher".into()),
            (_, false, _) => {
                Support::No("WPA3 needs management frame protection (no BIP cipher)".into())
            }
            (true, true, true) => Support::Yes,
            (true, true, false) if mac80211_sme => Support::Likely(
                "SAE runs in hostapd/wpa_supplicant; the driver does not set the SAE feature flag"
                    .into(),
            ),
            _ => Support::No("hardware SME without SAE support".into()),
        };
        let owe = match (ccmp, bip) {
            (true, true) if mac80211_sme || p.features.has("owe-offload-ap") => Support::Yes,
            (true, true) => Support::Likely("hardware SME: OWE depends on the firmware".into()),
            (false, _) => Support::No("no CCMP-128 cipher".into()),
            (_, false) => {
                Support::No("OWE needs management frame protection (no BIP cipher)".into())
            }
        };
        let enterprise = if ccmp {
            if mac80211_sme {
                Support::Yes
            } else {
                Support::Likely("hardware SME: 802.1X depends on the firmware".into())
            }
        } else {
            Support::No("no CCMP-128 cipher".into())
        };
        let wep = if p.has_cipher(Cipher::WEP40) || p.has_cipher(Cipher::WEP104) {
            Support::Likely("WEP is broken; offered only with a warning, and hostapd must be built with CONFIG_WEP".into())
        } else {
            Support::No("no WEP cipher".into())
        };
        let any_radar = p
            .bands
            .iter()
            .flat_map(|b| &b.channels)
            .any(|c| c.radar && !c.disabled);
        let dfs = if !any_radar {
            Support::No("no radar channels in the current regulatory domain".into())
        } else if p
            .combinations
            .iter()
            .any(|c| !c.radar_detect_widths.is_empty())
            || p.combinations.is_empty()
            || p.features.has("dfs-offload")
        {
            Support::Likely(
                "radar channels need a channel availability check (CAC) before an AP starts".into(),
            )
        } else {
            Support::No("no interface combination allows radar detection".into())
        };
        let ap_and_station = if !p.supports(IfType::Ap) || !p.supports(IfType::Station) {
            Support::No("needs both AP and station types".into())
        } else if p.combinations.iter().any(|c| {
            c.max_interfaces >= 2 && fits(c, &[IfType::Ap, IfType::Station], &p.software_iftypes)
        }) {
            if p.combinations.iter().all(|c| c.num_channels <= 1) {
                Support::Likely(
                    "both must share one channel: the AP follows the uplink's channel".into(),
                )
            } else {
                Support::Yes
            }
        } else {
            Support::No("no interface combination has an AP and a station together".into())
        };
        Assessment {
            ap: if max_ap > 1 && p.supports(IfType::Ap) {
                Support::Yes
            } else {
                ap
            },
            max_ap: if p.supports(IfType::Ap) { max_ap } else { 0 },
            station: role(IfType::Station),
            max_station: if p.supports(IfType::Station) {
                max_station
            } else {
                0
            },
            mesh: role(IfType::MeshPoint),
            ibss: role(IfType::Adhoc),
            monitor: role(IfType::Monitor),
            ap_and_station,
            wpa2_psk,
            wpa3_sae,
            owe,
            pmf,
            enterprise,
            wep,
            dfs,
            bands: p.bands.iter().map(|b| b.band.label()).collect(),
        }
    }
}

/// Whether interfaces of the given types (one each, or repeated for more)
/// fit a combination, with the kernel's rule (`cfg80211_iter_combinations`
/// in `net/wireless/util.c`): software types take no slot; for every other
/// type, *every* limit that names the type must hold all interfaces of that
/// type, and those limits are used up by them; the total must not exceed
/// `max_interfaces`. Channels and radar detection are checked by
/// [`crate::combo`].
pub fn fits(c: &IfaceCombination, ifaces: &[IfType], software: &[IfType]) -> bool {
    crate::combo::fits_types(c, ifaces, software)
}

/// The capabilities of the whole machine.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemCaps {
    pub phys: Vec<Phy>,
    /// The global regulatory domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regulatory: Option<RegDomain>,
    /// What could not be read (a missing sysfs entry, an old kernel).
    pub notes: Vec<String>,
}

/// The IEEE channel number of a frequency (as the kernel's
/// `ieee80211_freq_khz_to_channel`).
pub fn channel_number(band: BandId, freq_mhz: u32) -> Option<u32> {
    match band {
        BandId::Ghz2 => match freq_mhz {
            2484 => Some(14),
            2412..=2472 => Some((freq_mhz - 2407) / 5),
            _ => None,
        },
        BandId::Ghz5 => {
            if (4910..=4980).contains(&freq_mhz) {
                Some((freq_mhz - 4000) / 5)
            } else if (5000..=5925).contains(&freq_mhz) {
                Some((freq_mhz - 5000) / 5)
            } else {
                None
            }
        }
        BandId::Ghz6 => match freq_mhz {
            5935 => Some(2),
            5955..=7115 => Some((freq_mhz - 5950) / 5),
            _ => None,
        },
        BandId::Ghz60 => {
            if (58320..=70200).contains(&freq_mhz) {
                Some((freq_mhz - 56160) / 2160)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_numbers() {
        assert_eq!(channel_number(BandId::Ghz2, 2412), Some(1));
        assert_eq!(channel_number(BandId::Ghz2, 2472), Some(13));
        assert_eq!(channel_number(BandId::Ghz2, 2484), Some(14));
        assert_eq!(channel_number(BandId::Ghz5, 5180), Some(36));
        assert_eq!(channel_number(BandId::Ghz5, 5825), Some(165));
        assert_eq!(channel_number(BandId::Ghz6, 5955), Some(1));
        assert_eq!(channel_number(BandId::Ghz6, 5935), Some(2));
        assert_eq!(channel_number(BandId::Ghz60, 58320), Some(1));
        assert_eq!(channel_number(BandId::Ghz2, 5180), None);
    }

    #[test]
    fn cipher_names() {
        assert_eq!(Cipher::CCMP.name(), "CCMP-128");
        assert_eq!(Cipher(0x00AB_CD07).name(), "00-AB-CD:7");
        assert!(Cipher::BIP_GMAC_256.is_bip());
        assert!(!Cipher::GCMP.is_bip());
    }

    #[test]
    fn ht_vht_decoding() {
        let ht = HtCaps::new(
            0x0062,
            Some(&[0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        );
        assert!(ht.ht40 && ht.sgi20 && ht.sgi40 && !ht.ldpc);
        assert_eq!(ht.rx_streams, 2);
        // 2 streams MCS 0-9 (0b10), the rest not supported (0b11): 0xfffa
        let vht = VhtCaps::new(0x0000_0064, Some(&[0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0]));
        assert!(vht.w160 && !vht.w80p80 && vht.sgi80 && vht.sgi160);
        assert_eq!(vht.rx_streams, 2);
    }

    #[test]
    fn iftype_bitmap() {
        assert_eq!(
            IfType::from_bitmap(0b1100),
            vec![IfType::Station, IfType::Ap]
        );
        assert_eq!(
            IfType::from_nl(IfType::MeshPoint.to_nl()),
            IfType::MeshPoint
        );
    }
}
