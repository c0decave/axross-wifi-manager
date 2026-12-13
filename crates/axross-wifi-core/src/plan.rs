//! From a profile to a plan: validation against the radios' capabilities
//! and the host, address planning, interface names, the units (hostapd,
//! wpa_supplicant, dnsmasq, dhcpcd) with their generated files, joins,
//! sysctls, routes and rules, the nftables ruleset. The helper executes a
//! plan; the GUI and `axross-wifi profile plan` show the same one.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::caps::{BandId, ChanWidth, Channel, IfType, Phy, Support, SystemCaps};
use crate::combo::{self, ComboRequest, ComboVerdict};
use crate::host::{HostState, Manager};
use crate::net::{IfAddr, V4Net, V6Net, valid_ifname};
use crate::profile::{
    Action, Band, ChannelSel, ClientMode, DhcpServer, Network, Profile, Radio, Role, SecMode, Secrets, SubnetSel,
    ZoneKind, valid_id, valid_profile_name,
};
use crate::{firewall, generate, secrets_check};

/// The route and rule protocol number of everything we add (unassigned in
/// iproute2's `rt_protos`).
pub const RTPROT_AXW: u8 = 213;
/// Our routing tables and rule priorities.
pub const TABLE_BASE: u32 = 31000;
pub const TABLE_LAST: u32 = 31099;
/// The runtime directory of the helper.
pub const RUN_DIR: &str = "/run/axross-wifi";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
    Info,
}

/// One finding about a profile: what it is about (`network:guest`,
/// `radio:r1`, `zone:lan`, `policy:guest->wan`, `profile`) and what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diag {
    pub level: Level,
    pub subject: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Takeover {
    pub ifname: String,
    pub manager: Manager,
    /// The phy (iwd's drop-in names it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioPlan {
    pub id: String,
    pub phy: u32,
    pub phy_name: String,
    /// The operating channel of the beaconing interfaces (AP, mesh, IBSS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelPlan>,
    /// Other netdevs on the phy: set down while we use it, back up after.
    pub park: Vec<String>,
    /// Managers to release these netdevs from (and to hand them back to).
    pub takeovers: Vec<Takeover>,
    /// What the combination check said.
    pub combination: Option<ComboVerdict>,
    /// The country for hostapd (`country_code`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPlan {
    pub band: Band,
    pub number: u32,
    pub freq_mhz: u32,
    pub width_mhz: u32,
    /// Centre frequency of the whole channel (40/80/160 MHz).
    pub center_mhz: u32,
    /// The centre's channel index (hostapd `*_oper_centr_freq_seg0_idx`).
    pub center_index: u32,
    /// HT40 above (+) or below (-) the primary channel.
    pub ht40_plus: bool,
    /// A radar channel: the AP waits for the availability check.
    pub dfs: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CreatedBy {
    /// The helper creates it (nl80211 NEW_INTERFACE).
    Helper,
    /// hostapd creates it for a further BSS (`bss=`).
    Hostapd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfacePlan {
    pub name: String,
    pub phy: u32,
    pub iftype: IfType,
    pub network: String,
    pub created_by: CreatedBy,
    /// The SSID this interface serves (the OWE BSS of a transition pair has
    /// its own).
    pub ssid: String,
    /// A locally administered address for the second and further
    /// interfaces the helper creates on one phy (two running interfaces
    /// must not share the phy's address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// A station in a bridge: made in 4-address mode.
    #[serde(default, skip_serializing_if = "is_false")]
    pub four_addr: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrPlan {
    pub ifname: String,
    pub addr: IfAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum JoinKind {
    Mesh,
    Ibss,
}

/// An open mesh or IBSS joined by the helper through nl80211.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPlan {
    pub ifname: String,
    pub kind: JoinKind,
    /// Mesh ID or SSID (raw bytes as UTF-8 text from the profile).
    pub id: String,
    pub freq_mhz: u32,
    pub width_mhz: u32,
    pub center_mhz: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_interval: Option<u32>,
}

/// A generated file of a unit (mode 0600 in the unit's runtime directory).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenFile {
    pub name: String,
    pub content: String,
    /// The secret values inside (for the redactor; never serialized).
    #[serde(skip)]
    pub secrets: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitKind {
    Hostapd,
    WpaSupplicant,
    Dnsmasq,
    Dhcpcd,
}

impl UnitKind {
    pub fn program(self) -> &'static str {
        match self {
            UnitKind::Hostapd => "hostapd",
            UnitKind::WpaSupplicant => "wpa_supplicant",
            UnitKind::Dnsmasq => "dnsmasq",
            UnitKind::Dhcpcd => "dhcpcd",
        }
    }
}

/// An argument: literal text, or a generated file's or the unit
/// directory's absolute path (filled in by the helper).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "arg", content = "value")]
pub enum Arg {
    Lit(String),
    File(String),
    Dir,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "ready")]
pub enum Ready {
    /// hostapd's control socket says `state=ENABLED` for every BSS.
    HostapdEnabled,
    /// wpa_supplicant says `wpa_state=COMPLETED` (station) or joined.
    WpaConnected,
    /// The process runs for a second without exiting.
    Running,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unit {
    /// `hostapd-r1`, `wpa-uplink`, `dnsmasq-axw0a0`, `dhcpcd-uplink`.
    pub id: String,
    pub kind: UnitKind,
    pub files: Vec<GenFile>,
    pub args: Vec<Arg>,
    pub ready: Ready,
    /// The interfaces it needs (they must exist before it starts).
    pub ifaces: Vec<String>,
    /// The network ids it serves.
    pub networks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sysctl {
    /// Below `/proc/sys`, e.g. `net/ipv4/conf/axw0a0/forwarding`.
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "via", content = "value")]
pub enum Gateway {
    /// The gateway of the default route the main table has on the device:
    /// looked up when applying, and followed.
    FromMain,
    /// The router of dhcpcd's lease on the device (dhcpcd installs no
    /// default route for an uplink): looked up when applying, and followed.
    FromLease,
    Fixed(IpAddr),
    /// On-link (no gateway).
    OnLink,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePlan {
    pub table: u32,
    /// `None`: the default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    pub dev: String,
    pub gateway: Gateway,
    pub v6: bool,
    pub metric: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePlan {
    pub priority: u32,
    pub src: String,
    pub table: u32,
    /// `suppress_prefixlength`: use the table except for routes this short
    /// (0: everything but the default route).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_prefixlen: Option<u8>,
    pub v6: bool,
}

/// A file outside the unit directories (runtime udev rule, networkd
/// `.network` files), always under `/run`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeFile {
    pub path: String,
    pub content: String,
}

/// A network as planned: its interfaces and addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPlan {
    pub id: String,
    pub role: Role,
    pub zone: String,
    pub ifaces: Vec<String>,
    /// Per interface: subnet and router address.
    pub v4: Vec<(String, V4Net, Ipv4Addr)>,
    pub v6: Vec<(String, V6Net)>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub profile: String,
    pub radios: Vec<RadioPlan>,
    pub interfaces: Vec<IfacePlan>,
    pub networks: Vec<NetPlan>,
    pub units: Vec<Unit>,
    pub addresses: Vec<AddrPlan>,
    pub joins: Vec<JoinPlan>,
    pub sysctls: Vec<Sysctl>,
    pub routes: Vec<RoutePlan>,
    pub rules: Vec<RulePlan>,
    pub runtime_files: Vec<RuntimeFile>,
    /// Zone id → interface names (ours and the system's).
    pub zones: BTreeMap<String, Vec<String>>,
    /// The nftables ruleset (`nft -j -f`), our table only.
    pub nft: serde_json::Value,
    pub diags: Vec<Diag>,
    /// The confirmation time for firewall and routing changes.
    pub confirm_seconds: u32,
    /// Interfaces this plan takes that carry the host's uplink or a remote
    /// session: such a plan is applied only with the keep-or-revert
    /// confirmation.
    #[serde(default)]
    pub session_risk: Vec<String>,
    /// IPv6 is forwarded (net.ipv6.conf.all.forwarding; the helper keeps
    /// router advertisements working on the other interfaces).
    #[serde(default)]
    pub ipv6_forwarding: bool,
    /// Bridges this plan creates or joins.
    #[serde(default)]
    pub bridges: Vec<BridgePlan>,
    /// The host's bridges when br_netfilter is loaded (the forwarding guards
    /// let frames bridged inside one of them pass).
    #[serde(default)]
    pub host_bridges: Vec<String>,
    /// What a Wi-Fi uplink's lease must not cover: the host's other
    /// networks and ours (docs/DESIGN.md § 4, LocalNet).
    #[serde(default)]
    pub lease_avoid: Vec<V4Net>,
    /// Tunnel endpoints a lease must not cover.
    #[serde(default)]
    pub tunnel_endpoints: Vec<IpAddr>,
    /// The host's DNS servers: a lease must not cover them either.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// Interfaces internet-only edges leave through: the helper keeps
    /// their networks in the uplink sets (a Wi-Fi uplink's LAN is known
    /// only once its lease is in).
    #[serde(default)]
    pub internet_uplinks: Vec<String>,
    /// Wi-Fi uplinks whose DHCP lease the helper checks.
    #[serde(default)]
    pub dhcp_uplinks: Vec<String>,
}

/// A network bridged into a wired LAN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePlan {
    /// The bridge (an existing one, or `axwbrN` made by the helper).
    pub name: String,
    /// The helper makes it (and puts `port` into it).
    pub create: bool,
    /// The wired port put into a bridge the helper makes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// Our interfaces in it (an AP joins through hostapd's `bridge=`, a
    /// 4-address station through the helper).
    pub members: Vec<String>,
    /// The wired port taken from NetworkManager or networkd while it is in
    /// our bridge (handed back after).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub takeovers: Vec<Takeover>,
}

impl Plan {
    pub fn has_errors(&self) -> bool {
        self.diags.iter().any(|d| d.level == Level::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diag> {
        self.diags.iter().filter(|d| d.level == Level::Error)
    }

    /// Every secret value in the generated files (for the redactor).
    pub fn secret_values(&self) -> Vec<String> {
        let mut v: Vec<String> =
            self.units.iter().flat_map(|u| u.files.iter()).flat_map(|f| f.secrets.clone()).collect();
        v.retain(|s| !s.is_empty());
        v.sort();
        v.dedup();
        v
    }

    /// The same plan with every secret in the generated files replaced.
    pub fn redacted(&self) -> Plan {
        let mut p = self.clone();
        let values = self.secret_values();
        for u in &mut p.units {
            for f in &mut u.files {
                f.content = crate::redact::redact(&f.content, &values);
                f.secrets.clear();
            }
        }
        p
    }
}

struct Ctx<'a> {
    profile: &'a Profile,
    secrets: Option<&'a Secrets>,
    caps: &'a SystemCaps,
    host: &'a HostState,
    diags: Vec<Diag>,
}

impl Ctx<'_> {
    fn err(&mut self, subject: impl Into<String>, msg: impl Into<String>) {
        self.diags.push(Diag { level: Level::Error, subject: subject.into(), message: msg.into() });
    }
    fn warn(&mut self, subject: impl Into<String>, msg: impl Into<String>) {
        self.diags.push(Diag { level: Level::Warning, subject: subject.into(), message: msg.into() });
    }
    fn info(&mut self, subject: impl Into<String>, msg: impl Into<String>) {
        self.diags.push(Diag { level: Level::Info, subject: subject.into(), message: msg.into() });
    }
}

/// Channel quality from a survey, for `channel = "auto"` and the channel
/// planning view.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChannelLoad {
    pub freq_mhz: u32,
    /// How many networks were seen on it.
    pub networks: u32,
    /// Share of time the channel was busy (0..1), when the driver reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<f32>,
    /// The strongest network's signal (dBm).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strongest_dbm: Option<f32>,
    /// Noise floor (dBm), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noise_dbm: Option<i8>,
}

/// A network seen by a survey: only listed when the user asks, never
/// stored (docs/DESIGN.md § 8.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SeenNetwork {
    pub ssid: String,
    pub freq_mhz: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<f32>,
}

/// The channel survey of one radio.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Survey {
    pub phy: String,
    pub channels: Vec<ChannelLoad>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<SeenNetwork>,
}

impl Survey {
    /// The channel `channel = "auto"` would take on this radio, per band.
    pub fn recommend(&self, phy: &Phy) -> Vec<(Band, u32)> {
        let mut out = Vec::new();
        for band in [Band::G2, Band::G5, Band::G6] {
            let radio = Radio {
                id: "survey".into(),
                matcher: crate::profile::RadioMatch::default(),
                band,
                channel: ChannelSel::Auto,
                width: 20,
                country: None,
                dfs: false,
                allow_uplink_takeover: false,
                force_session_takeover: false,
                release_from_iwd: false,
            };
            if let Ok(c) = plan_channel(phy, &radio, &self.channels) {
                out.push((band, c.number));
            }
        }
        out
    }
}

/// Which phy a radio entry means.
pub fn match_radio<'a>(r: &Radio, caps: &'a SystemCaps) -> Result<&'a Phy, String> {
    let m = &r.matcher;
    let given = [m.mac.is_some(), m.phy.is_some(), m.usb.is_some(), m.pci.is_some()].iter().filter(|b| **b).count();
    if given != 1 {
        return Err("give exactly one of match.mac, match.phy, match.usb, match.pci".into());
    }
    let found: Vec<&Phy> = caps
        .phys
        .iter()
        .filter(|p| {
            if let Some(mac) = &m.mac {
                p.mac.as_deref().map(|x| x.eq_ignore_ascii_case(&mac.to_string())).unwrap_or(false)
            } else if let Some(name) = &m.phy {
                &p.name == name
            } else if let Some(usb) = &m.usb {
                let (v, pid) = usb.split_once(':').unwrap_or(("", ""));
                p.device.bus.as_deref() == Some("usb")
                    && p.device.vendor_id.as_deref() == Some(&v.to_ascii_lowercase())
                    && p.device.product_id.as_deref() == Some(&pid.to_ascii_lowercase())
            } else if let Some(pci) = &m.pci {
                p.device.bus.as_deref() == Some("pci")
                    && p.device.sysfs_path.as_deref().map(|s| s.ends_with(&format!("/{pci}"))).unwrap_or(false)
            } else {
                false
            }
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err("no radio matches (is the stick plugged in?)".into()),
        [first, ..] if m.usb.is_some() => Ok(first),
        _ => Err("more than one radio matches; use match.mac".into()),
    }
}

fn ifname_for(radio_index: usize, role: Role, k: usize) -> String {
    format!("axw{radio_index}{}{k}", role.letter())
}

fn band_channels(phy: &Phy, band: Band) -> Vec<&Channel> {
    phy.bands.iter().filter(|b| b.band == band.caps_band()).flat_map(|b| b.channels.iter()).collect()
}

/// The 40/80/160 MHz blocks (first channel number of each) by band.
fn block_start(band: Band, number: u32, width: u32) -> Option<u32> {
    match (band, width) {
        (_, 20) => Some(number),
        (Band::G2, 40) => Some(number),
        (Band::G5, 40) => {
            let starts = [36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165, 173];
            starts.iter().copied().find(|s| number >= *s && number < s + 8)
        }
        (Band::G5, 80) => {
            let starts = [36, 52, 100, 116, 132, 149, 165];
            starts.iter().copied().find(|s| number >= *s && number < s + 16)
        }
        (Band::G5, 160) => {
            let starts = [36, 100, 149];
            starts.iter().copied().find(|s| number >= *s && number < s + 32)
        }
        (Band::G6, 40 | 80 | 160) => {
            // 6 GHz channels 1, 5, 9 ...: blocks aligned to the width
            let step = width / 5;
            Some(((number - 1) / step) * step + 1)
        }
        _ => None,
    }
}

fn freq_of(band: Band, number: u32) -> u32 {
    match band {
        Band::G2 => {
            if number == 14 {
                2484
            } else {
                2407 + 5 * number
            }
        }
        Band::G5 => 5000 + 5 * number,
        Band::G6 => {
            if number == 2 {
                5935
            } else {
                5950 + 5 * number
            }
        }
    }
}

/// Work out the operating channel; `Err` says why it cannot be used.
pub fn plan_channel(phy: &Phy, radio: &Radio, survey: &[ChannelLoad]) -> Result<ChannelPlan, String> {
    let chans = band_channels(phy, radio.band);
    if chans.is_empty() {
        return Err(format!("{} has no {} band", phy.name, radio.band.label()));
    }
    if ![20, 40, 80, 160].contains(&radio.width) || (radio.band == Band::G2 && radio.width > 40) {
        return Err(format!("{} MHz is not a width for {}", radio.width, radio.band.label()));
    }
    let usable = |c: &Channel| !c.disabled && (c.can_initiate() || (c.radar && radio.dfs));
    let number = match radio.channel {
        ChannelSel::Fixed(n) => n,
        ChannelSel::Auto => {
            let mut candidates: Vec<&&Channel> = chans
                .iter()
                .filter(|c| usable(c) && !c.radar && c.number.is_some())
                .filter(|c| channel_ok(phy, radio, c.number.unwrap_or(0)).is_ok())
                .collect();
            if candidates.is_empty() {
                return Err(format!("no usable channel for an AP in {}", radio.band.label()));
            }
            // least busy first, then fewest networks, then lowest number;
            // without a survey the lowest number (2.4 GHz: prefer 1/6/11)
            candidates.sort_by(|a, b| {
                let la = survey.iter().find(|s| s.freq_mhz == a.freq_mhz);
                let lb = survey.iter().find(|s| s.freq_mhz == b.freq_mhz);
                let key = |l: Option<&ChannelLoad>, c: &Channel| {
                    let non_overlap = radio.band != Band::G2 || matches!(c.number, Some(1 | 6 | 11));
                    (
                        !non_overlap,
                        l.and_then(|l| l.busy).map(|b| (b * 1000.0) as u32).unwrap_or(0),
                        l.map(|l| l.networks).unwrap_or(0),
                        c.freq_mhz,
                    )
                };
                key(la, a).cmp(&key(lb, b))
            });
            candidates[0].number.unwrap_or(1)
        }
    };
    channel_ok(phy, radio, number)
}

fn channel_ok(phy: &Phy, radio: &Radio, number: u32) -> Result<ChannelPlan, String> {
    let chans = band_channels(phy, radio.band);
    let find = |n: u32| chans.iter().find(|c| c.number == Some(n)).copied();
    let primary =
        find(number).ok_or_else(|| format!("channel {number} is not in {}'s {} band", phy.name, radio.band.label()))?;
    let start = block_start(radio.band, number, radio.width)
        .ok_or_else(|| format!("channel {number} cannot be used with {} MHz", radio.width))?;
    let mut dfs = false;
    let members: Vec<u32> = match (radio.band, radio.width) {
        (_, 20) => vec![number],
        (Band::G2, 40) => {
            if number <= 7 {
                vec![number, number + 4]
            } else {
                vec![number - 4, number]
            }
        }
        (_, w) => (0..w / 20).map(|i| start + 4 * i).collect(),
    };
    for n in &members {
        let c = find(*n).ok_or_else(|| format!("channel {n} (part of the {} MHz channel) is missing", radio.width))?;
        if c.disabled {
            return Err(format!("channel {n} is disabled in the current regulatory domain"));
        }
        if c.radar {
            if !radio.dfs {
                return Err(format!(
                    "channel {n} is a DFS (radar) channel: set dfs = true to allow it (the AP waits for the radar check)"
                ));
            }
            dfs = true;
        } else if c.no_ir {
            return Err(format!(
                "channel {n} does not allow an AP here (no-IR in the regulatory domain; set the radio's country)"
            ));
        }
        if radio.width >= 80 && c.no_80mhz {
            return Err(format!("channel {n} does not allow 80 MHz"));
        }
        if radio.width >= 160 && c.no_160mhz {
            return Err(format!("channel {n} does not allow 160 MHz"));
        }
    }
    let ht40_plus = members.first() == Some(&number);
    if radio.width == 40 {
        if ht40_plus && primary.no_ht40_plus {
            return Err(format!("channel {number} does not allow HT40+"));
        }
        if !ht40_plus && primary.no_ht40_minus {
            return Err(format!("channel {number} does not allow HT40-"));
        }
    }
    let first = freq_of(radio.band, *members.first().unwrap_or(&number));
    let last = freq_of(radio.band, *members.last().unwrap_or(&number));
    let center_mhz = (first + last) / 2;
    let center_index = match radio.band {
        Band::G2 => (center_mhz.saturating_sub(2407)) / 5,
        Band::G5 => (center_mhz - 5000) / 5,
        Band::G6 if center_mhz == 5935 => 2,
        Band::G6 => center_mhz.saturating_sub(5950) / 5,
    };
    // the band must offer the width
    let band = phy.bands.iter().find(|b| b.band == radio.band.caps_band());
    if let Some(b) = band {
        let ht40 = b.ht.as_ref().is_some_and(|h| h.ht40);
        let vht = b.vht.as_ref();
        let ok = match radio.width {
            20 => true,
            40 => ht40 || b.he(),
            80 => vht.is_some() || (b.he() && radio.band != Band::G2),
            160 => vht.is_some_and(|v| v.w160) || b.iftype_data.iter().any(|d| d.he_widths().contains(&"160 MHz")),
            _ => false,
        };
        if !ok {
            return Err(format!("{} cannot do {} MHz on {}", phy.name, radio.width, radio.band.label()));
        }
    }
    Ok(ChannelPlan {
        band: radio.band,
        number,
        freq_mhz: primary.freq_mhz,
        width_mhz: radio.width,
        center_mhz,
        center_index,
        ht40_plus,
        dfs,
    })
}

fn width_enum(w: u32) -> ChanWidth {
    match w {
        40 => ChanWidth::W40,
        80 => ChanWidth::W80,
        160 => ChanWidth::W160,
        _ => ChanWidth::W20,
    }
}

/// Build the plan. Without `secrets` (a preview) the files show
/// placeholders and the plan cannot be applied.
pub fn plan(
    profile: &Profile,
    secrets: Option<&Secrets>,
    caps: &SystemCaps,
    host: &HostState,
    survey: &[ChannelLoad],
) -> Plan {
    let mut cx = Ctx { profile, secrets, caps, host, diags: Vec::new() };
    let mut plan = Plan {
        profile: profile.name.clone(),
        confirm_seconds: profile.settings.confirm_seconds.clamp(10, 300),
        ..Plan::default()
    };
    check_structure(&mut cx);
    if secrets.is_none() {
        cx.info("profile", "preview without secrets: generated files show placeholders");
    }

    // radios, interfaces, channels
    let enabled: Vec<&Network> = profile.networks.iter().filter(|n| n.enabled).collect();
    let mut used_phys: BTreeMap<u32, String> = BTreeMap::new();
    for (ri, radio) in profile.radios.iter().enumerate() {
        let subject = format!("radio:{}", radio.id);
        let nets: Vec<&&Network> = enabled.iter().filter(|n| n.radio == radio.id).collect();
        let phy = match match_radio(radio, caps) {
            Ok(p) => p,
            Err(e) => {
                cx.err(&subject, e);
                continue;
            }
        };
        if let Some(other) = used_phys.insert(phy.index, radio.id.clone()) {
            cx.err(&subject, format!("{} is already used by radio {other}", phy.name));
            continue;
        }
        if nets.is_empty() {
            cx.info(&subject, "no enabled network uses this radio: it is left alone");
            continue;
        }
        let mut rp = RadioPlan {
            id: radio.id.clone(),
            phy: phy.index,
            phy_name: phy.name.clone(),
            channel: None,
            park: Vec::new(),
            takeovers: Vec::new(),
            combination: None,
            country: radio.country.clone(),
        };
        if let Some(c) = &radio.country
            && !(c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
        {
            cx.err(&subject, format!("country {c:?}: two upper-case letters (ISO 3166)"));
        }
        // the phy's current netdevs: parked, taken over, never the uplink or
        // the caller's session without an explicit flag
        // (also the underlay of a VPN whose default route rides on this card)
        let defaults: Vec<String> = host.uplink_ifaces();
        for i in &phy.interfaces {
            if crate::net::is_own_ifname(&i.name) {
                continue;
            }
            if host.session_ifaces.contains(&i.name) {
                if radio.force_session_takeover {
                    cx.warn(
                        &subject,
                        format!(
                            "{} carries a connection from another machine right now (an SSH session?): it drops when the card is taken; unless you keep the change in time, the card is handed back",
                            i.name
                        ),
                    );
                    plan.session_risk.push(i.name.clone());
                } else {
                    cx.err(
                        &subject,
                        format!(
                            "{} carries a connection from another machine right now (an SSH session?): taking the card would cut it (set force_session_takeover = true to take it anyway, with the keep-or-revert confirmation)",
                            i.name
                        ),
                    );
                }
            } else if defaults.contains(&i.name) {
                if radio.allow_uplink_takeover {
                    cx.warn(
                        &subject,
                        format!("{} carries the host's default route: the connection through it may drop while the card is ours", i.name),
                    );
                    plan.session_risk.push(i.name.clone());
                } else {
                    cx.err(
                        &subject,
                        format!(
                            "{} carries the host's default route: the uplink card stays with the system (set allow_uplink_takeover = true to take it anyway; the connection through it may drop)",
                            i.name
                        ),
                    );
                }
            }
            for m in host.manager_of(&i.name) {
                match m {
                    Manager::Iwd if radio.release_from_iwd => {
                        cx.warn(
                            &subject,
                            format!("iwd manages {}: it is restarted without {} (its other connections drop for a moment) and restarted again on stop", i.name, phy.name),
                        );
                        let t = Takeover { ifname: i.name.clone(), manager: m.clone(), phy: Some(phy.name.clone()) };
                        if !rp.takeovers.contains(&t) {
                            rp.takeovers.push(t);
                        }
                    }
                    Manager::Iwd => cx.err(
                        &subject,
                        format!(
                            "iwd manages {} and cannot release it while running: allow the helper to restart iwd without {} (release_from_iwd = true; it is undone on stop), or add `-P {}` to iwd yourself",
                            i.name, phy.name, phy.name
                        ),
                    ),
                    Manager::Process(p) => cx.err(&subject, format!("{} is used by {p}; stop it first", i.name)),
                    Manager::NetworkManager | Manager::Networkd => {
                        rp.takeovers.push(Takeover { ifname: i.name.clone(), manager: m.clone(), phy: Some(phy.name.clone()) })
                    }
                }
            }
            rp.park.push(i.name.clone());
        }
        // roles and security against the hardware
        let a = phy.assess();
        let beaconing = nets.iter().any(|n| n.role != Role::Station);
        if beaconing {
            match plan_channel(phy, radio, survey) {
                Ok(c) => {
                    if c.dfs {
                        cx.warn(
                            &subject,
                            format!(
                                "channel {} is a radar channel: the AP starts only after the availability check (at least 60 s) and moves when a radar appears",
                                c.number
                            ),
                        );
                    }
                    rp.channel = Some(c);
                }
                Err(e) => cx.err(&subject, e),
            }
        }
        let mut counts: BTreeMap<Role, usize> = BTreeMap::new();
        let mut req = ComboRequest::default();
        for n in &nets {
            let ns = format!("network:{}", n.id);
            let (iftype, support) = match n.role {
                Role::Ap => (IfType::Ap, &a.ap),
                Role::Station => (IfType::Station, &a.station),
                Role::Mesh => (IfType::MeshPoint, &a.mesh),
                Role::Ibss => (IfType::Adhoc, &a.ibss),
            };
            if let Support::No(why) = support {
                cx.err(&ns, format!("{} cannot be a {}: {why}", phy.name, n.role.label()));
                continue;
            }
            check_security(&mut cx, n, &a, radio);
            let k = counts.entry(n.role).or_insert(0);
            let pair = n.role == Role::Ap && n.security.mode == SecMode::OweTransition;
            let names: Vec<String> = if pair {
                let v = vec![ifname_for(ri, n.role, *k), ifname_for(ri, n.role, *k + 1)];
                *k += 2;
                v
            } else {
                let v = vec![ifname_for(ri, n.role, *k)];
                *k += 1;
                v
            };
            for (j, name) in names.iter().enumerate() {
                if !valid_ifname(name) {
                    cx.err(&ns, format!("too many interfaces on this radio ({name})"));
                }
                req.ifaces.push(iftype);
                let first_ap =
                    n.role == Role::Ap && !plan.interfaces.iter().any(|i| i.phy == phy.index && i.iftype == IfType::Ap);
                let ssid = if j == 1 {
                    n.security.owe_ssid.clone().unwrap_or_else(|| format!("{}-owe", n.ssid))
                } else {
                    n.ssid.clone()
                };
                plan.interfaces.push(IfacePlan {
                    name: name.clone(),
                    phy: phy.index,
                    iftype,
                    network: n.id.clone(),
                    created_by: if n.role == Role::Ap && !first_ap { CreatedBy::Hostapd } else { CreatedBy::Helper },
                    ssid,
                    mac: None,
                    four_addr: n.role == Role::Station && n.bridge.is_some(),
                });
                if n.role != Role::Station {
                    req.beacon_intervals.push(n.beacon_interval.unwrap_or(100));
                }
            }
        }
        let stations = nets.iter().filter(|n| n.role == Role::Station).count();
        req.channels = 1;
        if beaconing && stations > 0 {
            let two = phy.combinations.iter().any(|c| c.num_channels >= 2);
            if two {
                req.channels = 2;
            } else {
                cx.warn(
                    &subject,
                    "a station and an AP/mesh on one radio with one channel: the AP must use the channel of the network the station joins",
                );
            }
        }
        if let Some(c) = &rp.channel
            && c.dfs
        {
            req.radar_widths.push(width_enum(c.width_mhz));
            req.region = caps.regulatory.as_ref().map(|r| r.dfs_region);
        }
        req.freq_mhz = rp.channel.as_ref().map(|c| c.freq_mhz);
        let verdict = combo::check(phy, &req);
        if let ComboVerdict::DoesNotFit { reasons } = &verdict {
            cx.err(&subject, format!("{} cannot run these interfaces together: {}", phy.name, reasons.join("; ")));
        }
        rp.combination = Some(verdict);
        // own addresses for the second and further helper-made interfaces
        if let Some(base) = phy.mac.as_deref().and_then(|m| m.parse::<crate::net::Mac>().ok()) {
            let mut k = 0u8;
            for i in plan.interfaces.iter_mut().filter(|i| i.phy == phy.index && i.created_by == CreatedBy::Helper) {
                if k > 0 {
                    let mut m = base.0;
                    m[0] |= 0x02;
                    m[5] = m[5].wrapping_add(k.wrapping_mul(16));
                    i.mac = Some(crate::net::Mac(m).to_string());
                }
                k = k.wrapping_add(1);
            }
        }
        plan.radios.push(rp);
    }

    // bridged networks, then the others' addresses
    plan_bridges(&mut cx, &mut plan);
    plan_addresses(&mut cx, &mut plan);
    if !cx.diags.iter().any(|d| d.level == Level::Error) || secrets.is_none() {
        generate::units(&mut cx_view(&mut cx), &mut plan);
    }
    plan_zones(&mut cx, &mut plan);
    plan_forwarding_and_routes(&mut cx, &mut plan);
    plan.nft = firewall::ruleset(profile, &plan, host);
    plan.runtime_files.extend(generate::runtime_files(profile, &plan));
    for f in &host.foreign_forward_drop {
        cx.warn(
            "firewall",
            format!(
                "the base chain {f} drops forwarded traffic: our rules cannot override it (nftables runs every base chain); allow our interfaces (axw*) there yourself"
            ),
        );
    }
    // another firewall's input chain drops DHCP and DNS from our clients:
    // a drop in any base chain is final, so our accept cannot help; say
    // exactly what to run
    let served: Vec<String> = plan
        .networks
        .iter()
        .filter(|np| np.role != Role::Station && !np.v4.is_empty())
        .flat_map(|np| np.ifaces.iter().cloned())
        .collect();
    if !served.is_empty() {
        for f in &host.foreign_input_drop {
            let fix = if f.contains("firewalld") {
                served
                    .iter()
                    .map(|i| format!("firewall-cmd --zone=trusted --change-interface={i}"))
                    .collect::<Vec<_>>()
                    .join("; ")
                    + " (or a zone of your own with the services dhcp, dhcpv6 and dns)"
            } else if f.contains("ufw") {
                served
                    .iter()
                    .map(|i| format!("ufw allow in on {i} to any port 67,53 proto udp && ufw allow in on {i} to any port 53 proto tcp"))
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                format!("allow udp 67, 547 and udp/tcp 53 from {} in that chain", served.join(", "))
            };
            cx.warn(
                "firewall",
                format!(
                    "the base chain {f} drops what our clients send the host (DHCP, DNS): they would get no address. Our rules cannot override another table's drop. Run: {fix}"
                ),
            );
        }
    }
    // what the helper watches after the apply
    if host.br_netfilter {
        plan.host_bridges = host.links.iter().filter(|l| l.bridge).map(|l| l.name.clone()).collect();
    }
    let mut avoid: Vec<V4Net> = Vec::new();
    for a in host.addrs.iter().filter(|a| !crate::net::is_own_ifname(&a.ifname)) {
        if let crate::net::IfAddr::V4 { addr, len } = a.addr
            && !addr.is_loopback()
        {
            avoid.push(V4Net::containing(addr, len));
        }
    }
    for r in &host.routes {
        if r.v6 || r.protocol == RTPROT_AXW || r.dev.as_deref().is_some_and(crate::net::is_own_ifname) {
            continue;
        }
        if let Some(n) = r.dst.as_deref().and_then(|d| d.parse::<V4Net>().ok())
            && n.len > 0
            && !n.addr.is_loopback()
        {
            avoid.push(n);
        }
    }
    avoid.extend(plan.networks.iter().flat_map(|np| np.v4.iter().map(|(_, sn, _)| *sn)));
    avoid.sort();
    avoid.dedup();
    plan.lease_avoid = avoid;
    plan.tunnel_endpoints = host.tunnel_endpoints.clone();
    plan.dns_servers = host.dns_servers.clone();
    plan.internet_uplinks = {
        let mut v: Vec<String> = profile
            .policies
            .iter()
            .filter(|p| p.action == crate::profile::Action::Internet)
            .flat_map(|p| plan.zones.get(&p.to).cloned().unwrap_or_default())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    plan.dhcp_uplinks = profile
        .networks
        .iter()
        .filter(|n| n.enabled && n.role == Role::Station && n.bridge.is_none())
        .filter(|n| matches!(n.client, ClientMode::Dhcpcd | ClientMode::Networkd))
        .flat_map(|n| plan.interfaces.iter().filter(|i| i.network == n.id).map(|i| i.name.clone()).collect::<Vec<_>>())
        .collect();
    // the programs come from the distribution, never bundled
    let mut needed: Vec<&str> = plan.units.iter().map(|u| u.kind.program()).collect();
    if !plan.interfaces.is_empty() {
        needed.extend(["nft", "udevadm"]);
    }
    needed.sort();
    needed.dedup();
    for prog in needed {
        if host.missing_programs.iter().any(|m| m == prog) {
            cx.err("host", format!("{prog} is not installed: install the package {}", crate::host::package_hint(prog)));
        }
    }
    // a system dhcpcd manager starts DHCP on every new interface, ours too
    // (it receives DHCP before nft sees it: a Wi-Fi guest could become the
    // host's DHCP server, DNS and router), and our own dhcpcd would only
    // hand its interface over to it (dhcpcd's paths are compiled in)
    if host.dhcpcd_manager && !plan.interfaces.is_empty() {
        if !host.dhcpcd_denies_axw {
            cx.err(
                "host",
                "dhcpcd runs as the system's manager and would also run DHCP on our interfaces (a Wi-Fi client could become this host's DHCP server, DNS and router): add `denyinterfaces axw*` to /etc/dhcpcd.conf and run `systemctl restart dhcpcd`",
            );
        }
        for n in
            profile.networks.iter().filter(|n| n.enabled && n.role == Role::Station && n.client == ClientMode::Dhcpcd)
        {
            cx.err(
                format!("network:{}", n.id),
                "dhcpcd runs as the system's manager: our hardened dhcpcd would hand this uplink over to it (and its hooks, routes and gateway); use client = \"networkd\" or \"static\"",
            );
        }
    }
    let Ctx { diags, .. } = cx;
    plan.diags = diags;
    plan.diags.sort_by(|a, b| (a.level, &a.subject).cmp(&(b.level, &b.subject)));
    plan
}

/// The part of the context the generators read.
pub(crate) struct GenCtx<'a> {
    pub profile: &'a Profile,
    pub secrets: Option<&'a Secrets>,
    pub caps: &'a SystemCaps,
    pub diags: &'a mut Vec<Diag>,
}

fn cx_view<'a>(cx: &'a mut Ctx<'_>) -> GenCtx<'a> {
    GenCtx { profile: cx.profile, secrets: cx.secrets, caps: cx.caps, diags: &mut cx.diags }
}

fn check_structure(cx: &mut Ctx<'_>) {
    let p = cx.profile;
    if !valid_profile_name(&p.name) {
        cx.err("profile", format!("name {:?}: lower-case letters, digits and '-', at most 31", p.name));
    }
    let mut seen = BTreeSet::new();
    for (kind, id) in p
        .radios
        .iter()
        .map(|r| ("radio", &r.id))
        .chain(p.networks.iter().map(|n| ("network", &n.id)))
        .chain(p.zones.iter().map(|z| ("zone", &z.id)))
    {
        if !valid_id(id) {
            cx.err(format!("{kind}:{id}"), "ids are lower-case letters, digits and '-', at most 31");
        }
        if !seen.insert((kind, id.clone())) {
            cx.err(format!("{kind}:{id}"), format!("two {kind}s with this id"));
        }
    }
    if p.radios.len() > 10 {
        cx.err("profile", "at most 10 radios");
    }
    for n in &p.networks {
        let s = format!("network:{}", n.id);
        if p.radio(&n.radio).is_none() {
            cx.err(&s, format!("no radio {:?}", n.radio));
        }
        if p.zone(&n.zone).is_none() {
            cx.err(&s, format!("no zone {:?}", n.zone));
        }
        let len = n.ssid.len();
        if !(1..=32).contains(&len) {
            cx.err(&s, format!("the SSID has {len} bytes: 1 to 32"));
        }
        if n.security.mode == SecMode::OweTransition {
            let owe = n.security.owe_ssid.clone().unwrap_or_else(|| format!("{}-owe", n.ssid));
            if !(1..=32).contains(&owe.len()) {
                cx.err(&s, format!("the OWE SSID {owe:?} has {} bytes: 1 to 32 (set security.owe_ssid)", owe.len()));
            }
        }
        if let SubnetSel::Fixed(f) = n.ipv4
            && let Some(e) = subnet_problem(&f)
        {
            cx.err(&s, format!("{f}: {e}"));
        }
        if let Some(e) = &n.security.eap
            && e.server_domain.is_none()
            && n.role == Role::Station
            && n.security.mode.enterprise()
        {
            cx.warn(&s, "no eap.server_domain: any certificate of the CA is accepted (an impostor with a certificate from the same CA could collect the password)");
        }
        if let Some(e) = &n.security.eap
            && let Some(d) = &e.server_domain
            && !valid_domain(d)
        {
            cx.err(&s, format!("eap.server_domain {d:?} is not a domain name"));
        }
        if n.ssid.chars().any(char::is_control) {
            cx.warn(&s, "the SSID contains control characters; it is written as hex, but clients may show it oddly");
        }
        if let Some(b) = n.beacon_interval
            && !(15..=65535).contains(&b)
        {
            cx.err(&s, "beacon_interval: 15 to 65535 TU");
        }
        if let Some(m) = n.max_stations
            && !(1..=2007).contains(&m)
        {
            cx.err(&s, "max_stations: 1 to 2007");
        }
        if n.role == Role::Station {
            if let Some(z) = p.zone(&n.zone)
                && z.kind != ZoneKind::Uplink
            {
                cx.warn(&s, "a station is an uplink: put it in a zone of kind \"uplink\"");
            }
            if n.client == ClientMode::Static && n.static_ipv4.is_none() {
                cx.err(&s, "client = \"static\" needs static_ipv4");
            }
            if let Some(st) = &n.static_ipv4 {
                let ok = st
                    .address
                    .split_once('/')
                    .and_then(|(a, l)| Some((a.parse::<Ipv4Addr>().ok()?, l.parse::<u8>().ok()?)))
                    .is_some_and(|(_, l)| (1..=32).contains(&l));
                if !ok {
                    cx.err(&s, format!("static_ipv4.address {:?}: ADDRESS/LENGTH", st.address));
                }
            }
        } else if n.default_route {
            cx.err(&s, "default_route is for stations");
        }
    }
    for z in &p.zones {
        let s = format!("zone:{}", z.id);
        for i in &z.interfaces {
            if !crate::net::valid_system_ifname(i) {
                cx.err(&s, format!("{i:?} is not a system interface name (not all, default, lo, nor one of ours)"));
            } else if !cx.host.links.is_empty() && cx.host.link(i).is_none() {
                cx.err(&s, format!("there is no interface {i} on this host"));
            }
        }
        let has_net = p.networks.iter().any(|n| n.enabled && n.zone == z.id);
        if !has_net && z.interfaces.is_empty() {
            cx.info(&s, "the zone is empty");
        }
    }
    let mut pairs = BTreeSet::new();
    for pol in &p.policies {
        let s = format!("policy:{}->{}", pol.from, pol.to);
        let (Some(from), Some(to)) = (p.zone(&pol.from), p.zone(&pol.to)) else {
            cx.err(&s, "both ends must be zones of the profile");
            continue;
        };
        if pol.from == pol.to {
            cx.err(&s, "a policy joins two different zones (networks in one zone reach each other anyway)");
        }
        if !pairs.insert((pol.from.clone(), pol.to.clone())) {
            cx.err(&s, "two policies for the same direction");
        }
        if matches!(pol.action, Action::Internet | Action::Nat) && to.kind != ZoneKind::Uplink {
            cx.err(&s, format!("{} (NAT) only goes to an uplink zone", pol.action.label()));
        }
        if from.kind == ZoneKind::Uplink && matches!(pol.action, Action::Allow | Action::Nat | Action::Internet) {
            cx.warn(&s, "this opens an internal zone to connections from the uplink");
        }
    }
    let c = p.settings.confirm_seconds;
    if !(10..=300).contains(&c) {
        cx.warn("profile", format!("confirm_seconds {c}: used as {}", c.clamp(10, 300)));
    }
    if !(8..=30).contains(&p.settings.ipv4_subnet_len) {
        cx.err("profile", "ipv4_subnet_len: 8 to 30");
    }
    if let Some(e) = subnet_problem(&p.settings.ipv4_pool) {
        cx.err("profile", format!("ipv4_pool {}: {e}", p.settings.ipv4_pool));
    }
}

/// Subnets for our networks come from private space only (RFC 1918,
/// RFC 6598), 8 to 30 bits long: a public or special range would hijack it
/// for the host.
pub fn subnet_problem(n: &V4Net) -> Option<String> {
    let private: [V4Net; 4] =
        [crate::net::PRIVATE_V4[0], crate::net::PRIVATE_V4[1], crate::net::PRIVATE_V4[2], crate::net::PRIVATE_V4[3]];
    if !(8..=30).contains(&n.len) {
        return Some("the prefix length must be 8 to 30".into());
    }
    if !private.iter().any(|p| p.len <= n.len && p.contains(n.addr)) {
        return Some("not private address space (10/8, 172.16/12, 192.168/16, 100.64/10)".into());
    }
    None
}

/// A DNS name: labels of letters, digits and '-', dots between.
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
        })
}

fn check_security(cx: &mut Ctx<'_>, n: &Network, a: &crate::caps::Assessment, radio: &Radio) {
    let s = format!("network:{}", n.id);
    let sec = &n.security;
    let need = |cx: &mut Ctx<'_>, what: &Support, label: &str| {
        if let Support::No(why) = what {
            cx.err(&s, format!("the radio cannot do {label}: {why}"));
        }
    };
    match sec.mode {
        SecMode::Open => cx.warn(&s, "unencrypted: anyone nearby can read the traffic"),
        SecMode::Owe | SecMode::OweTransition => need(cx, &a.owe, "OWE"),
        SecMode::Wpa2 => need(cx, &a.wpa2_psk, "WPA2"),
        SecMode::Wpa3 | SecMode::Wpa2Wpa3 => need(cx, &a.wpa3_sae, "WPA3-SAE"),
        SecMode::Wpa2Enterprise | SecMode::Wpa3Enterprise => need(cx, &a.enterprise, "802.1X"),
        SecMode::Wep => {
            need(cx, &a.wep, "WEP");
            if !sec.accept_broken_wep {
                cx.err(&s, "WEP is broken (keys are recovered in minutes): set accept_broken_wep = true only if a legacy device needs it");
            } else {
                cx.warn(&s, "WEP is broken: treat this network as open; hostapd must be built with CONFIG_WEP");
            }
        }
    }
    let allowed = match n.role {
        Role::Ap => true,
        Role::Station => sec.mode != SecMode::OweTransition,
        Role::Mesh => matches!(sec.mode, SecMode::Open | SecMode::Wpa3),
        Role::Ibss => matches!(sec.mode, SecMode::Open | SecMode::Wpa2),
    };
    if !allowed {
        cx.err(&s, format!("a {} cannot use {}", n.role.label(), sec.mode.label()));
    }
    if n.role == Role::Ap
        && radio.band == Band::G6
        && !matches!(sec.mode, SecMode::Wpa3 | SecMode::Owe | SecMode::Wpa3Enterprise)
    {
        cx.err(&s, "6 GHz allows only WPA3, OWE and WPA3-Enterprise");
    }
    if sec.mode.enterprise() {
        match n.role {
            Role::Ap => match &sec.eap_server {
                None => cx.err(&s, "Enterprise needs eap_server (users and certificates, or radius)"),
                Some(e) if e.radius.is_none() => {
                    if e.server_cert.is_none() || e.private_key.is_none() {
                        cx.err(&s, "the internal EAP server needs server_cert and private_key");
                    }
                    if e.users.is_empty() {
                        cx.err(&s, "the internal EAP server needs at least one user");
                    }
                    if e.users.iter().any(|u| u.method == crate::profile::EapMethod::Tls) && e.ca_cert.is_none() {
                        cx.err(&s, "TLS users need ca_cert (the CA of their certificates)");
                    }
                }
                Some(_) => {}
            },
            Role::Station if sec.eap.is_none() => {
                cx.err(&s, "Enterprise needs eap (method, identity, CA)");
            }
            _ => {}
        }
    }
    if let Some(secrets) = cx.secrets {
        for problem in secrets_check::check_network(n, secrets) {
            cx.err(&s, problem);
        }
    } else if sec.mode.needs_passphrase() && sec.secret.is_none() {
        cx.err(&s, format!("{} needs a secret", sec.mode.label()));
    }
}

/// Networks bridged into a wired LAN (docs/DESIGN.md § 4.1): into an
/// existing Linux bridge, or into a bridge of our own around an unaddressed
/// wired port. They get no subnet, no DHCP and no zone policies: they are
/// part of that LAN.
fn plan_bridges(cx: &mut Ctx<'_>, plan: &mut Plan) {
    let p = cx.profile;
    let mut own_n = 0;
    for n in p.networks.iter().filter(|n| n.enabled) {
        let Some(target) = n.bridge.clone() else { continue };
        let s = format!("network:{}", n.id);
        if !matches!(n.role, Role::Ap | Role::Station) {
            cx.err(&s, "only an access point or a station can be bridged");
            continue;
        }
        if !crate::net::valid_system_ifname(&target) {
            cx.err(&s, format!("bridge {target:?}: a system interface name (a bridge such as br0, or a wired port)"));
            continue;
        }
        if p.zone(&n.zone).is_some_and(|z| z.kind != ZoneKind::Uplink) {
            cx.err(&s, "a bridged network belongs to the LAN it is bridged into: put it in an uplink zone (zone policies do not apply to it)");
        }
        if matches!(n.ipv4, SubnetSel::Fixed(_)) || n.dhcp == DhcpServer::Networkd {
            cx.info(&s, "bridged: the LAN's own DHCP serves it; ipv4, ipv6 and dhcp are not used");
        }
        let members: Vec<String> =
            plan.interfaces.iter().filter(|i| i.network == n.id).map(|i| i.name.clone()).collect();
        if n.role == Role::Station {
            cx.warn(
                &s,
                "a client bridge needs an access point that accepts 4-address frames (WDS); most home routers do not",
            );
        }
        let links_known = !cx.host.links.is_empty();
        let link = cx.host.link(&target).cloned();
        let (name, create, port) = match link {
            Some(l) if l.bridge => (target.clone(), false, None),
            Some(l) => {
                if l.phy.is_some() {
                    cx.err(&s, format!("{target} is a wireless interface: bridge into a wired port or a bridge"));
                    continue;
                }
                if let Some(m) = &l.master {
                    cx.err(&s, format!("{target} is already in the bridge {m}: name that bridge"));
                    continue;
                }
                // (link-local addresses do not count: an up port always has
                // fe80::/64, and nothing routes through it)
                let addressed = cx.host.addrs.iter().any(|a| {
                    a.ifname == target
                        && match a.addr {
                            crate::net::IfAddr::V4 { addr, .. } => !addr.is_link_local(),
                            crate::net::IfAddr::V6 { addr, .. } => (addr.segments()[0] & 0xffc0) != 0xfe80,
                        }
                });
                if addressed || cx.host.session_ifaces.contains(&target) {
                    cx.err(
                        &s,
                        format!(
                            "{target} has addresses: putting it into a bridge would move its network (and could cut your connection). Make a bridge with it yourself (e.g. br0) and name the bridge"
                        ),
                    );
                    continue;
                }
                let mut refused = false;
                for m in cx.host.manager_of(&target) {
                    if let Manager::Process(pr) = m {
                        cx.err(&s, format!("{target} is used by {pr}; stop it first"));
                        refused = true;
                    }
                }
                if refused {
                    continue;
                }
                match plan.bridges.iter().find(|b| b.port.as_deref() == Some(target.as_str())) {
                    Some(b) => (b.name.clone(), true, Some(target.clone())),
                    None => {
                        let nm = format!("axwbr{own_n}");
                        own_n += 1;
                        (nm, true, Some(target.clone()))
                    }
                }
            }
            None if links_known => {
                cx.err(&s, format!("there is no interface {target} on this host"));
                continue;
            }
            None => (target.clone(), false, None),
        };
        // a port of ours is taken from its manager (NetworkManager,
        // networkd) like a card, and handed back after
        let takeovers: Vec<Takeover> = port
            .as_ref()
            .map(|p| {
                cx.host
                    .manager_of(p)
                    .into_iter()
                    .filter(|m| matches!(m, Manager::NetworkManager | Manager::Networkd))
                    .map(|m| Takeover { ifname: p.clone(), manager: m.clone(), phy: None })
                    .collect()
            })
            .unwrap_or_default();
        match plan.bridges.iter_mut().find(|b| b.name == name) {
            Some(b) => b.members.extend(members),
            None => plan.bridges.push(BridgePlan { name, create, port, members, takeovers }),
        }
    }
    if !plan.bridges.is_empty() && cx.host.br_netfilter {
        cx.warn(
            "host",
            "br_netfilter is loaded: bridged IPv4 also passes the IP firewall hooks of every table (ours leaves bridged ports alone; another firewall's drop rules may block the bridged clients)",
        );
    }
}

/// The bridge an interface is in, if any.
pub fn bridge_of<'a>(plan: &'a Plan, ifname: &str) -> Option<&'a BridgePlan> {
    plan.bridges.iter().find(|b| b.members.iter().any(|m| m == ifname))
}

fn plan_addresses(cx: &mut Ctx<'_>, plan: &mut Plan) {
    let p = cx.profile;
    let mut taken: Vec<V4Net> = cx.host.used_v4();
    let pool = p.settings.ipv4_pool;
    let len = p.settings.ipv4_subnet_len.max(pool.len);
    // fixed subnets first, so that "auto" goes around them
    let fixed: Vec<V4Net> = p
        .networks
        .iter()
        .filter(|n| n.enabled && n.serves())
        .filter_map(|n| if let SubnetSel::Fixed(f) = n.ipv4 { Some(f) } else { None })
        .collect();
    let ula = p.ula_prefix;
    let mut v6_index: u128 = 1;
    let mut next_auto: u64 = 0;
    for n in p.networks.iter().filter(|n| n.enabled) {
        let ifaces: Vec<String> =
            plan.interfaces.iter().filter(|i| i.network == n.id).map(|i| i.name.clone()).collect();
        if ifaces.is_empty() {
            continue;
        }
        if n.bridge.is_some() {
            plan.networks.push(NetPlan {
                id: n.id.clone(),
                role: n.role,
                zone: n.zone.clone(),
                ifaces,
                v4: Vec::new(),
                v6: Vec::new(),
            });
            continue;
        }
        let s = format!("network:{}", n.id);
        let mut np = NetPlan {
            id: n.id.clone(),
            role: n.role,
            zone: n.zone.clone(),
            ifaces: ifaces.clone(),
            v4: Vec::new(),
            v6: Vec::new(),
        };
        if n.serves() {
            for (j, ifname) in ifaces.iter().enumerate() {
                let subnet = match n.ipv4 {
                    SubnetSel::None => None,
                    SubnetSel::Fixed(f) if j == 0 => {
                        if let Some(clash) = taken.iter().find(|t| t.overlaps(&f)) {
                            cx.err(&s, format!("{f} overlaps {clash}, which is already in use"));
                        }
                        Some(f)
                    }
                    // (a length or pool check_structure refused: nothing to
                    // count with, and its error is said already)
                    _ if !(8..=30).contains(&len) || pool.len > len => None,
                    _ => {
                        let count = 1u64 << (len - pool.len);
                        let mut found = None;
                        while next_auto < count {
                            let base = u32::from(pool.addr) + (next_auto as u32) * (1u32 << (32 - len));
                            next_auto += 1;
                            let cand = V4Net::containing(Ipv4Addr::from(base), len);
                            if !taken.iter().chain(fixed.iter()).any(|t| t.overlaps(&cand)) {
                                found = Some(cand);
                                break;
                            }
                        }
                        if found.is_none() {
                            cx.err(&s, format!("no free /{len} left in {pool}"));
                        }
                        found
                    }
                };
                if let Some(sn) = subnet {
                    taken.push(sn);
                    if let Some(gw) = sn.nth(1) {
                        np.v4.push((ifname.clone(), sn, gw));
                        plan.addresses
                            .push(AddrPlan { ifname: ifname.clone(), addr: IfAddr::V4 { addr: gw, len: sn.len } });
                    }
                }
                if n.ipv6 != crate::profile::Ipv6Mode::Off {
                    match ula {
                        Some(u) => {
                            if let Some(sn) = u.subnet(64, v6_index) {
                                v6_index += 1;
                                np.v6.push((ifname.clone(), sn));
                                plan.addresses.push(AddrPlan {
                                    ifname: ifname.clone(),
                                    addr: IfAddr::V6 { addr: sn.host(1), len: 64 },
                                });
                            }
                        }
                        None => cx.warn(
                            &s,
                            "no ula_prefix in the profile yet (it is set when the profile is saved): IPv6 is skipped",
                        ),
                    }
                }
            }
        } else if n.client == ClientMode::Static
            && let Some(st) = &n.static_ipv4
            && let Some((a, l)) = st.address.split_once('/')
            && let (Ok(a), Ok(l)) = (a.parse::<Ipv4Addr>(), l.parse::<u8>())
            && (1..=32).contains(&l)
        {
            let sn = V4Net::containing(a, l);
            np.v4.push((ifaces[0].clone(), sn, a));
            plan.addresses.push(AddrPlan { ifname: ifaces[0].clone(), addr: IfAddr::V4 { addr: a, len: l } });
        }
        if n.serves() && np.v4.is_empty() && n.dhcp != DhcpServer::None && n.ipv4 != SubnetSel::None {
            cx.err(&s, "a DHCP server needs an IPv4 subnet");
        }
        if n.serves() && n.ipv4 == SubnetSel::None && n.dhcp != DhcpServer::None {
            cx.err(&s, "ipv4 = \"none\" with a DHCP server: set dhcp = \"none\" too");
        }
        plan.networks.push(np);
    }
}

fn plan_zones(cx: &mut Ctx<'_>, plan: &mut Plan) {
    let p = cx.profile;
    for z in &p.zones {
        // (a refused name never reaches a rule or a sysctl, not even in a
        // plan that is not applied)
        let mut ifs: Vec<String> =
            z.interfaces.iter().filter(|i| crate::net::valid_system_ifname(i)).cloned().collect();
        let bridged = |id: &str| p.network(id).is_some_and(|n| n.bridge.is_some());
        for np in plan.networks.iter().filter(|n| n.zone == z.id && !bridged(&n.id)) {
            ifs.extend(np.ifaces.iter().cloned());
        }
        ifs.sort();
        ifs.dedup();
        plan.zones.insert(z.id.clone(), ifs);
    }
    for z in p.zones.iter().filter(|z| z.kind == ZoneKind::Uplink) {
        if plan.zones.get(&z.id).is_none_or(|v| v.is_empty()) && p.policies.iter().any(|pol| pol.to == z.id) {
            cx.warn(format!("zone:{}", z.id), "this uplink zone has no interface: nothing gets out");
        }
    }
}

fn plan_forwarding_and_routes(cx: &mut Ctx<'_>, plan: &mut Plan) {
    let p = cx.profile;
    let host = cx.host;
    let mut fwd4: BTreeSet<String> = BTreeSet::new();
    let mut fwd6: BTreeSet<String> = BTreeSet::new();
    let mut next_table = TABLE_BASE;
    let best_default: Option<String> = host.default_uplinks().iter().find(|r| !r.v6).and_then(|r| r.dev.clone());
    let mut uplink_tables: BTreeMap<String, u32> = BTreeMap::new();
    let mut prio = TABLE_BASE;
    for pol in &p.policies {
        if pol.action == Action::Deny {
            continue;
        }
        let from = plan.zones.get(&pol.from).cloned().unwrap_or_default();
        let to = plan.zones.get(&pol.to).cloned().unwrap_or_default();
        if from.is_empty() || to.is_empty() {
            continue;
        }
        for i in from.iter().chain(to.iter()) {
            fwd4.insert(i.clone());
            let v6_in_from = plan.networks.iter().any(|n| n.zone == pol.from && !n.v6.is_empty());
            let v6_ok = match pol.action {
                Action::Allow => v6_in_from,
                Action::Nat | Action::Internet => v6_in_from && p.settings.nat66,
                Action::Deny => false,
            };
            if v6_ok {
                fwd6.insert(i.clone());
            }
        }
        // policy routing when the uplink is not the host's default: none
        // when the zone holds the host's default interface; else its first
        // system interface, else its first station
        let Some(zto) = p.zone(&pol.to) else { continue };
        if zto.kind != ZoneKind::Uplink || !matches!(pol.action, Action::Nat | Action::Internet) {
            continue;
        }
        if best_default.as_ref().is_some_and(|d| to.contains(d)) {
            continue;
        }
        let uplink_dev = to.iter().find(|i| !crate::net::is_own_ifname(i)).unwrap_or(&to[0]).clone();
        let table = match uplink_tables.get(&uplink_dev) {
            Some(t) => *t,
            None => {
                if next_table > TABLE_LAST {
                    cx.err("routing", "too many uplinks for policy routing");
                    continue;
                }
                let t = next_table;
                next_table += 1;
                uplink_tables.insert(uplink_dev.clone(), t);
                let station = p.networks.iter().find(|n| {
                    n.role == Role::Station
                        && plan.networks.iter().any(|np| np.id == n.id && np.ifaces.contains(&uplink_dev))
                });
                let gateway = match station {
                    Some(n) if n.client == ClientMode::Static => n
                        .static_ipv4
                        .as_ref()
                        .and_then(|s| s.gateway)
                        .map(|g| Gateway::Fixed(IpAddr::V4(g)))
                        .unwrap_or(Gateway::OnLink),
                    // dhcpcd installs no default route (nogateway): the
                    // router comes from its lease
                    Some(n) if matches!(n.client, ClientMode::Dhcpcd | ClientMode::Networkd) && !n.default_route => {
                        Gateway::FromLease
                    }
                    _ => Gateway::FromMain,
                };
                plan.routes.push(RoutePlan {
                    table: t,
                    dst: None,
                    dev: uplink_dev.clone(),
                    gateway,
                    v6: false,
                    metric: 0,
                });
                t
            }
        };
        for np in plan.networks.iter().filter(|n| n.zone == pol.from) {
            for (_, sn, _) in &np.v4 {
                if plan.rules.iter().any(|r| r.src == sn.to_string()) {
                    cx.warn(
                        format!("network:{}", np.id),
                        "policies send this network to two uplinks: the first one is used",
                    );
                    continue;
                }
                plan.rules.push(RulePlan {
                    priority: prio,
                    src: sn.to_string(),
                    table: crate::host::RT_TABLE_MAIN,
                    suppress_prefixlen: Some(0),
                    v6: false,
                });
                plan.rules.push(RulePlan {
                    priority: prio + 1,
                    src: sn.to_string(),
                    table,
                    suppress_prefixlen: None,
                    v6: false,
                });
                prio += 2;
            }
        }
        cx.info(
            format!("policy:{}->{}", pol.from, pol.to),
            format!(
                "{} is not the host's default uplink: {} leaves through it by policy routing (table {table})",
                uplink_dev, pol.from
            ),
        );
    }
    // networks in one zone reach each other: their interfaces forward too
    for (zid, ifs) in plan.zones.clone() {
        let own: Vec<&String> = ifs.iter().filter(|i| crate::net::is_own_ifname(i)).collect();
        if own.len() >= 2 {
            for i in own {
                fwd4.insert(i.clone());
                if plan.networks.iter().any(|n| n.zone == zid && n.v6.iter().any(|(f, _)| f == i)) {
                    fwd6.insert(i.clone());
                }
            }
        }
    }
    for i in &fwd4 {
        plan.sysctls.push(Sysctl { key: format!("net/ipv4/conf/{i}/forwarding"), value: "1".into() });
    }
    // IPv6 forwards only with net.ipv6.conf.all.forwarding (per-interface
    // forwarding only changes host/router behaviour): the helper sets it,
    // keeps router advertisements working where they were accepted
    // (accept_ra 1 -> 2) and drops IPv6 between interfaces that are not
    // ours when it was off before
    plan.ipv6_forwarding = !fwd6.is_empty();
}

/// The frequency of a band's channel (for tests and the GUI).
pub fn channel_freq(band: Band, number: u32) -> u32 {
    freq_of(band, number)
}

/// The caps band id of a profile band.
pub fn band_id(b: Band) -> BandId {
    b.caps_band()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::caps::IfaceLimit;
    pub(crate) use crate::fixtures::{PROFILE, caps3, host, secrets};
    use crate::host::{HostRoute, Managed};

    #[test]
    fn full_plan() {
        let p = Profile::from_toml(PROFILE).unwrap();
        let mut s = secrets();
        // a '|' in an SAE password is refused
        let plan = plan(&p, Some(&s), &caps3(), &host(), &[]);
        assert!(plan.errors().any(|d| d.subject == "network:lab" && d.message.contains('|')), "{:#?}", plan.diags);
        s.0.insert("lab-sae".into(), "lab sae password".into());
        let plan = super::plan(&p, Some(&s), &caps3(), &host(), &[]);
        assert!(!plan.has_errors(), "{:#?}", plan.diags);
        // interfaces: two APs on r1 (index 0), one station on r2 (index 1)
        let names: Vec<&str> = plan.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["axw0a0", "axw0a1", "axw1s0"]);
        assert_eq!(plan.interfaces[1].created_by, CreatedBy::Hostapd);
        // subnets: 10.42.0.0/24 is taken by eth0, so 10.42.1.0 and 10.42.2.0
        let guest = plan.networks.iter().find(|n| n.id == "guest").unwrap();
        assert_eq!(guest.v4[0].1.to_string(), "10.42.1.0/24");
        assert_eq!(guest.v6[0].1.to_string(), "fd5e:9c1a:77b2:1::/64");
        let lab = plan.networks.iter().find(|n| n.id == "lab").unwrap();
        assert_eq!(lab.v4[0].1.to_string(), "10.42.2.0/24");
        // r1 takes wlan1 over from NetworkManager and parks it
        let r1 = &plan.radios[0];
        assert_eq!(r1.park, vec!["wlan1"]);
        assert_eq!(r1.takeovers[0].manager, Manager::NetworkManager);
        assert_eq!(r1.channel.as_ref().unwrap().freq_mhz, 2437);
        // units: one hostapd, one wpa_supplicant, two dnsmasq, one dhcpcd
        let kinds: Vec<UnitKind> = plan.units.iter().map(|u| u.kind).collect();
        assert_eq!(kinds.iter().filter(|k| **k == UnitKind::Hostapd).count(), 1);
        assert_eq!(kinds.iter().filter(|k| **k == UnitKind::Dnsmasq).count(), 2);
        assert_eq!(kinds.iter().filter(|k| **k == UnitKind::WpaSupplicant).count(), 1);
        assert_eq!(kinds.iter().filter(|k| **k == UnitKind::Dhcpcd).count(), 1);
        // lab -> wan2 (the station, not the default uplink): policy routing
        assert_eq!(plan.routes.len(), 1);
        assert_eq!(plan.routes[0].dev, "axw1s0");
        assert_eq!(plan.rules.len(), 2);
        assert_eq!(plan.rules[0].suppress_prefixlen, Some(0));
        // forwarding only on the interfaces in use
        assert!(plan.sysctls.iter().any(|s| s.key == "net/ipv4/conf/axw0a0/forwarding"));
        assert!(plan.sysctls.iter().any(|s| s.key == "net/ipv4/conf/eth0/forwarding"));
        assert!(!plan.sysctls.iter().any(|s| s.key.contains("ipv6")), "no NAT66: no IPv6 forwarding");
        // secrets: in the files, not in the redacted plan
        let all = serde_json::to_string(&plan).unwrap();
        assert!(all.contains("lab sae password"), "the real plan has them");
        let red = serde_json::to_string(&plan.redacted()).unwrap();
        for v in ["guest passphrase 1", "lab sae password", "home network key"] {
            assert!(!red.contains(v), "{v} leaked into the redacted plan");
        }
        assert!(!red.contains(&crate::crypto::wpa_psk_hex("home network key", b"Home")));
    }

    #[test]
    fn hardware_limits_and_refusals() {
        let p = Profile::from_toml(PROFILE).unwrap();
        let s = secrets();
        // the uplink card stays with the system
        let mut h = host();
        h.routes.push(HostRoute {
            dst: None,
            gateway: None,
            dev: Some("wlan1".into()),
            table: 254,
            metric: 50,
            protocol: 16,
            v6: false,
        });
        let pl = plan(&p, Some(&s), &caps3(), &h, &[]);
        assert!(pl.errors().any(|d| d.subject == "radio:r1" && d.message.contains("default route")));
        // iwd cannot release a card
        let mut h = host();
        h.managed.push(Managed { ifname: "wlan1".into(), manager: Manager::Iwd });
        let pl = plan(&p, Some(&s), &caps3(), &h, &[]);
        assert!(pl.errors().any(|d| d.message.contains("iwd")));
        // three APs on a stick with room for two
        let mut caps = caps3();
        caps.phys[1].combinations[0].limits[1] = IfaceLimit { max: 2, types: vec![IfType::Station, IfType::Ap] };
        caps.phys[1].combinations[0].max_interfaces = 2;
        let mut p3 = p.clone();
        let mut extra = p3.networks[0].clone();
        extra.id = "extra".into();
        extra.ssid = "Extra".into();
        p3.networks.push(extra);
        let pl = plan(&p3, Some(&s), &caps, &host(), &[]);
        assert!(pl.errors().any(|d| d.message.contains("cannot run these interfaces together")), "{:#?}", pl.diags);
        // no SAE without a BIP cipher
        let mut caps = caps3();
        caps.phys[1].ciphers.retain(|c| !c.is_bip());
        let pl = plan(&p, Some(&s), &caps, &host(), &[]);
        assert!(pl.errors().any(|d| d.subject == "network:lab" && d.message.contains("WPA3")));
    }

    #[test]
    fn channels() {
        let phy = crate::fixtures::hwsim(1);
        let mut r = Profile::from_toml(PROFILE).unwrap().radios[0].clone();
        r.channel = ChannelSel::Fixed(6);
        r.width = 40;
        let c = plan_channel(&phy, &r, &[]).unwrap();
        assert!(c.ht40_plus);
        assert_eq!(c.center_mhz, 2447);
        r.channel = ChannelSel::Fixed(11);
        assert!(!plan_channel(&phy, &r, &[]).unwrap().ht40_plus);
        r.band = Band::G5;
        r.channel = ChannelSel::Fixed(36);
        r.width = 80;
        let c = plan_channel(&phy, &r, &[]).unwrap();
        assert_eq!((c.center_index, c.center_mhz), (42, 5210));
        r.channel = ChannelSel::Fixed(52);
        let e = plan_channel(&phy, &r, &[]).unwrap_err();
        assert!(e.contains("DFS"), "{e}");
        r.dfs = true;
        assert!(plan_channel(&phy, &r, &[]).unwrap().dfs);
        r.channel = ChannelSel::Fixed(149);
        r.dfs = false;
        r.width = 80;
        assert_eq!(plan_channel(&phy, &r, &[]).unwrap().center_index, 155);
        r.width = 160;
        r.channel = ChannelSel::Fixed(36);
        assert!(plan_channel(&phy, &r, &[]).is_err(), "52-64 are radar without dfs");
        // auto: the least busy, 1/6/11 preferred on 2.4 GHz
        r.band = Band::G2;
        r.width = 20;
        r.channel = ChannelSel::Auto;
        let survey = vec![
            ChannelLoad { freq_mhz: 2412, networks: 9, busy: Some(0.8), ..Default::default() },
            ChannelLoad { freq_mhz: 2437, networks: 2, busy: Some(0.2), ..Default::default() },
            ChannelLoad { freq_mhz: 2462, networks: 1, busy: Some(0.3), ..Default::default() },
            ChannelLoad { freq_mhz: 2422, networks: 0, busy: Some(0.0), ..Default::default() },
        ];
        assert_eq!(plan_channel(&phy, &r, &survey).unwrap().number, 6);
        assert_eq!(plan_channel(&phy, &r, &[]).unwrap().number, 1);
    }

    #[test]
    fn structural_errors() {
        let text =
            PROFILE.replace("zone = \"lab\"\n", "zone = \"nowhere\"\n").replace("ssid = \"Home\"", "ssid = \"\"");
        let p = Profile::from_toml(&text).unwrap();
        let pl = plan(&p, Some(&secrets()), &caps3(), &host(), &[]);
        assert!(pl.errors().any(|d| d.message.contains("no zone")));
        assert!(pl.errors().any(|d| d.message.contains("1 to 32")));
        let text = PROFILE.replace("to = \"wan2\"\naction = \"nat\"", "to = \"guest\"\naction = \"nat\"");
        let p = Profile::from_toml(&text).unwrap();
        let pl = plan(&p, Some(&secrets()), &caps3(), &host(), &[]);
        assert!(pl.errors().any(|d| d.message.contains("only goes to an uplink")));
        // a fixed subnet clashing with the host
        let text = PROFILE.replace(
            "security = { mode = \"wpa3\", secret = \"lab-sae\" }",
            "security = { mode = \"wpa3\", secret = \"lab-sae\" }\nipv4 = \"10.42.0.0/24\"",
        );
        let p = Profile::from_toml(&text).unwrap();
        let mut s = secrets();
        s.0.insert("lab-sae".into(), "fine password".into());
        let pl = plan(&p, Some(&s), &caps3(), &host(), &[]);
        assert!(pl.errors().any(|d| d.message.contains("overlaps")), "{:#?}", pl.diags);
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::fixtures::{PROFILE, caps3, host, secrets};

    fn s() -> Secrets {
        let mut s = secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        s
    }

    #[test]
    fn reserved_and_own_names_are_not_zone_interfaces() {
        for bad in ["all", "default", "lo", "axw0a0", "nosuch0"] {
            let text = PROFILE.replace("interfaces = [\"eth0\"]", &format!("interfaces = [\"{bad}\"]"));
            let p = Profile::from_toml(&text).unwrap();
            let pl = plan(&p, Some(&s()), &caps3(), &host(), &[]);
            assert!(pl.errors().any(|d| d.subject == "zone:wan"), "{bad}: {:#?}", pl.diags);
            assert!(!pl.sysctls.iter().any(|x| x.key.contains("/all/") || x.key.contains("/default/")));
        }
    }

    #[test]
    fn the_session_card_is_refused_unless_forced() {
        let p = Profile::from_toml(PROFILE).unwrap();
        let mut h = host();
        h.session_ifaces = vec!["wlan1".into()];
        let pl = plan(&p, Some(&s()), &caps3(), &h, &[]);
        assert!(pl.errors().any(|d| d.subject == "radio:r1" && d.message.contains("SSH")), "{:#?}", pl.diags);
        let mut p2 = p.clone();
        p2.radios[0].force_session_takeover = true;
        let pl = plan(&p2, Some(&s()), &caps3(), &h, &[]);
        assert!(!pl.has_errors(), "{:#?}", pl.diags);
        assert_eq!(pl.session_risk, vec!["wlan1"]);
        // the uplink card with its flag: allowed, but a risk too
        let mut h2 = host();
        h2.routes.push(crate::host::HostRoute {
            dst: None,
            gateway: None,
            dev: Some("wlan1".into()),
            table: 254,
            metric: 50,
            protocol: 16,
            v6: false,
        });
        let mut p3 = p.clone();
        p3.radios[0].allow_uplink_takeover = true;
        let pl = plan(&p3, Some(&s()), &caps3(), &h2, &[]);
        assert!(!pl.has_errors() && pl.session_risk == vec!["wlan1"], "{:#?}", pl.diags);
    }

    #[test]
    fn iwd_release_only_on_request() {
        let p = Profile::from_toml(PROFILE).unwrap();
        let mut h = host();
        h.managed = vec![crate::host::Managed { ifname: "wlan1".into(), manager: Manager::Iwd }];
        assert!(plan(&p, Some(&s()), &caps3(), &h, &[]).errors().any(|d| d.message.contains("iwd")));
        let mut p2 = p.clone();
        p2.radios[0].release_from_iwd = true;
        let pl = plan(&p2, Some(&s()), &caps3(), &h, &[]);
        assert!(!pl.has_errors(), "{:#?}", pl.diags);
        assert_eq!(
            pl.radios[0].takeovers[0],
            Takeover { ifname: "wlan1".into(), manager: Manager::Iwd, phy: Some("phy1".into()) }
        );
    }

    #[test]
    fn subnets_and_owe_ssids_are_checked() {
        for bad in ["8.8.8.0/24", "127.0.0.0/8", "10.42.9.0/31", "224.0.0.0/24"] {
            let text = PROFILE.replace(
                "security = { mode = \"wpa3\", secret = \"lab-sae\" }",
                &format!("security = {{ mode = \"wpa3\", secret = \"lab-sae\" }}\nipv4 = \"{bad}\""),
            );
            let p = Profile::from_toml(&text).unwrap();
            assert!(plan(&p, Some(&s()), &caps3(), &host(), &[]).errors().any(|d| d.subject == "network:lab"), "{bad}");
        }
        let text = PROFILE.replace(
            "ssid = \"Guest\"\nsecurity = { mode = \"wpa2-wpa3\", secret = \"guest-psk\" }",
            "ssid = \"A-very-long-guest-network-name\"\nsecurity = { mode = \"owe-transition\" }",
        );
        let p = Profile::from_toml(&text).unwrap();
        assert!(plan(&p, Some(&s()), &caps3(), &host(), &[]).errors().any(|d| d.message.contains("OWE SSID")));
        // 6 GHz channel 2 does not underflow
        let mut phy = crate::fixtures::hwsim(1);
        let mut b6 = crate::caps::Band::new(crate::caps::BandId::Ghz6);
        b6.channels = vec![crate::caps::Channel { freq_mhz: 5935, number: Some(2), ..Default::default() }];
        phy.bands.push(b6);
        let mut r = Profile::from_toml(PROFILE).unwrap().radios[0].clone();
        r.band = Band::G6;
        r.channel = ChannelSel::Fixed(2);
        assert_eq!(plan_channel(&phy, &r, &[]).unwrap().center_index, 2);
    }

    #[test]
    fn ipv6_forwarding_is_global_and_zone_forwarding() {
        let mut p = Profile::from_toml(PROFILE).unwrap();
        p.policies.push(crate::profile::Policy {
            from: "guest".into(),
            to: "lab".into(),
            action: crate::profile::Action::Allow,
        });
        let pl = plan(&p, Some(&s()), &caps3(), &host(), &[]);
        assert!(pl.ipv6_forwarding);
        assert!(!pl.sysctls.iter().any(|x| x.key.starts_with("net/ipv6")), "no per-interface IPv6 forwarding");
        // policy routing: the zone holding the host's default needs none
        let mut p2 = Profile::from_toml(PROFILE).unwrap();
        p2.zones.iter_mut().find(|z| z.id == "wan2").unwrap().interfaces.push("eth0".into());
        let pl2 = plan(&p2, Some(&s()), &caps3(), &host(), &[]);
        assert!(pl2.routes.is_empty() && pl2.rules.is_empty(), "{:?}", pl2.routes);
        // a dhcpcd uplink's router comes from its lease
        let pl3 = plan(&Profile::from_toml(PROFILE).unwrap(), Some(&s()), &caps3(), &host(), &[]);
        assert_eq!(pl3.routes[0].gateway, Gateway::FromLease);
    }

    /// Fable review (L10): a subnet length past 32 was subtracted from 32
    /// (a panic in a debug build, nonsense in a release build).
    #[test]
    fn an_absurd_subnet_length_is_an_error_not_a_panic() {
        for len in [0u8, 7, 31, 32, 33, 200, 255] {
            let mut p = Profile::from_toml(PROFILE).unwrap();
            p.settings.ipv4_subnet_len = len;
            let pl = plan(&p, Some(&s()), &caps3(), &host(), &[]);
            assert!(pl.has_errors(), "/{len}");
            assert!(pl.addresses.iter().all(|a| !matches!(a.addr, IfAddr::V4 { .. })), "/{len}: {:?}", pl.addresses);
        }
        let mut p = Profile::from_toml(PROFILE).unwrap();
        p.settings.ipv4_pool = "10.42.0.0/30".parse().unwrap();
        p.settings.ipv4_subnet_len = 24;
        assert!(plan(&p, Some(&s()), &caps3(), &host(), &[]).has_errors());
    }

    #[test]
    fn bridges() {
        let text = format!(
            "{}\n[[network]]\nid = \"lan-ap\"\nrole = \"ap\"\nradio = \"r1\"\nssid = \"Office\"\nzone = \"wan\"\nbridge = \"br0\"\nisolate_clients = true\n\n[[network]]\nid = \"port-ap\"\nrole = \"ap\"\nradio = \"r1\"\nssid = \"Port\"\nzone = \"wan\"\nbridge = \"eth1\"\n",
            PROFILE
        );
        let p = Profile::from_toml(&text).unwrap();
        let pl = plan(&p, Some(&s()), &caps3(), &host(), &[]);
        assert!(!pl.has_errors(), "{:#?}", pl.diags);
        let br0 = pl.bridges.iter().find(|b| b.name == "br0").unwrap();
        assert!(!br0.create && br0.members.len() == 1);
        let own = pl.bridges.iter().find(|b| b.create).unwrap();
        assert_eq!((own.name.as_str(), own.port.as_deref()), ("axwbr0", Some("eth1")));
        // no subnet, no dnsmasq, not in a zone, not in our drops
        let lan = pl.networks.iter().find(|n| n.id == "lan-ap").unwrap();
        assert!(lan.v4.is_empty() && lan.v6.is_empty());
        assert!(!pl.units.iter().any(|u| u.kind == UnitKind::Dnsmasq && u.networks.contains(&"lan-ap".to_string())));
        assert!(!pl.zones["wan"].contains(&lan.ifaces[0]));
        assert!(!crate::firewall::ours(&pl).contains(&lan.ifaces[0]));
        let h = &pl.units.iter().find(|u| u.kind == UnitKind::Hostapd).unwrap().files[0].content;
        assert!(h.contains("\nbridge=br0\n") && h.contains("\nbridge=axwbr0\n"), "{h}");
        // isolation inside the bridge: the bridge-family table
        assert!(crate::firewall::has_bridge_table(&pl.nft));
        // a port with addresses is refused (it would move its network)
        let bad = text.replace("bridge = \"eth1\"", "bridge = \"eth0\"");
        let p = Profile::from_toml(&bad).unwrap();
        assert!(plan(&p, Some(&s()), &caps3(), &host(), &[]).errors().any(|d| d.message.contains("has addresses")));
        // into an internal zone: refused
        let bad = text.replace("zone = \"wan\"\nbridge = \"br0\"", "zone = \"guest\"\nbridge = \"br0\"");
        let p = Profile::from_toml(&bad).unwrap();
        assert!(plan(&p, Some(&s()), &caps3(), &host(), &[]).errors().any(|d| d.message.contains("uplink zone")));
    }
}
