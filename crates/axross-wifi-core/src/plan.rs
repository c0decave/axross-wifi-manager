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
    /// The gateway of the default route the main table has on the device
    /// (an uplink's DHCP lease): looked up when applying, and followed.
    FromMain,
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

/// Channel quality from a survey, for `channel = "auto"`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChannelLoad {
    pub freq_mhz: u32,
    pub networks: u32,
    /// Share of time the channel was busy (0..1), when the driver reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<f32>,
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
        Band::G6 => (center_mhz - 5950) / 5,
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
        // the phy's current netdevs: parked, taken over, never the uplink
        let defaults: Vec<String> = host.default_uplinks().iter().filter_map(|r| r.dev.clone()).collect();
        for i in &phy.interfaces {
            if crate::net::is_own_ifname(&i.name) {
                continue;
            }
            if defaults.contains(&i.name) {
                if radio.allow_uplink_takeover {
                    cx.warn(
                        &subject,
                        format!("{} carries the host's default route; taking it over cuts that connection", i.name),
                    );
                } else {
                    cx.err(
                        &subject,
                        format!(
                            "{} carries the host's default route: the uplink card stays with the system (set allow_uplink_takeover = true to take it anyway)",
                            i.name
                        ),
                    );
                }
            }
            for m in host.manager_of(&i.name) {
                match m {
                    Manager::Iwd => cx.err(
                        &subject,
                        format!(
                            "iwd manages {} and cannot release it while running: add `-P {}` to iwd's command line (an iwd.service drop-in) and restart iwd",
                            i.name, phy.name
                        ),
                    ),
                    Manager::Process(p) => cx.err(
                        &subject,
                        format!("{} is used by {p}; stop it first", i.name),
                    ),
                    Manager::NetworkManager | Manager::Networkd => {
                        rp.takeovers.push(Takeover { ifname: i.name.clone(), manager: m.clone() })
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
        let verdict = combo::check(phy, &req);
        if let ComboVerdict::DoesNotFit { reasons } = &verdict {
            cx.err(&subject, format!("{} cannot run these interfaces together: {}", phy.name, reasons.join("; ")));
        }
        rp.combination = Some(verdict);
        plan.radios.push(rp);
    }

    // networks with interfaces: addresses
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
    if host.dhcpcd_manager && plan.interfaces.iter().any(|i| i.iftype != IfType::Station) {
        cx.warn(
            "host",
            "a system dhcpcd runs in manager mode and will also try DHCP on our interfaces: add `denyinterfaces axw*` to /etc/dhcpcd.conf",
        );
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
            if !valid_ifname(i) || crate::net::is_own_ifname(i) {
                cx.err(&s, format!("{i:?} is not a system interface name"));
            } else if !cx.host.links.is_empty() && cx.host.link(i).is_none() {
                cx.warn(&s, format!("there is no interface {i} on this host now"));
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
        let mut ifs: Vec<String> = z.interfaces.clone();
        for np in plan.networks.iter().filter(|n| n.zone == z.id) {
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
        // policy routing when the uplink is not the host's default
        let Some(zto) = p.zone(&pol.to) else { continue };
        if zto.kind != ZoneKind::Uplink || !matches!(pol.action, Action::Nat | Action::Internet) {
            continue;
        }
        let uplink_dev = to[0].clone();
        if best_default.as_deref() == Some(uplink_dev.as_str()) {
            continue;
        }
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
                let gateway = p
                    .networks
                    .iter()
                    .find(|n| {
                        n.role == Role::Station
                            && plan.networks.iter().any(|np| np.id == n.id && np.ifaces.contains(&uplink_dev))
                    })
                    .and_then(|n| n.static_ipv4.as_ref().and_then(|s| s.gateway))
                    .map(|g| Gateway::Fixed(IpAddr::V4(g)))
                    .unwrap_or(Gateway::FromMain);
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
    for i in &fwd4 {
        plan.sysctls.push(Sysctl { key: format!("net/ipv4/conf/{i}/forwarding"), value: "1".into() });
    }
    for i in &fwd6 {
        plan.sysctls.push(Sysctl { key: format!("net/ipv6/conf/{i}/forwarding"), value: "1".into() });
        // an uplink with forwarding on would ignore router advertisements
        // unless accept_ra is 2
        if !crate::net::is_own_ifname(i)
            || plan.networks.iter().any(|n| n.role == Role::Station && n.ifaces.contains(i))
        {
            plan.sysctls.push(Sysctl { key: format!("net/ipv6/conf/{i}/accept_ra"), value: "2".into() });
        }
    }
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
    use crate::caps::{Band as CapsBand, HtCaps, IfaceCombination, IfaceLimit, NetIf, VhtCaps};
    use crate::host::{HostAddr, HostLink, HostRoute, Managed};

    /// A mac80211_hwsim-like radio (see the netlink crate's tests/hwsim.rs
    /// for the sources), with a given index.
    pub(crate) fn hwsim(index: u32) -> Phy {
        let mut p = Phy::new(index);
        p.mac = Some(format!("02:00:00:00:{index:02x}:00"));
        p.supported_iftypes = vec![
            IfType::Adhoc,
            IfType::Station,
            IfType::Ap,
            IfType::ApVlan,
            IfType::Monitor,
            IfType::MeshPoint,
            IfType::P2pClient,
            IfType::P2pGo,
        ];
        p.software_iftypes = vec![IfType::ApVlan, IfType::Monitor];
        p.combinations = vec![IfaceCombination {
            limits: vec![
                IfaceLimit { max: 1, types: vec![IfType::Adhoc] },
                IfaceLimit {
                    max: 2048,
                    types: vec![IfType::Station, IfType::Ap, IfType::MeshPoint, IfType::P2pClient, IfType::P2pGo],
                },
            ],
            max_interfaces: 2049,
            num_channels: 1,
            sta_ap_bi_match: false,
            radar_detect_widths: vec![ChanWidth::W20, ChanWidth::W40, ChanWidth::W80],
            radar_detect_regions: vec![],
            beacon_int_min_gcd: None,
        }];
        let ch = |band: BandId, f: u32| Channel {
            freq_mhz: f,
            number: crate::caps::channel_number(band, f),
            max_tx_power_mbm: Some(2000),
            ..Channel::default()
        };
        let mut b2 = CapsBand::new(BandId::Ghz2);
        b2.channels = [2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472]
            .iter()
            .map(|f| ch(BandId::Ghz2, *f))
            .collect();
        b2.ht = Some(HtCaps::new(0x107e, Some(&[0xff, 0xff, 0, 0])));
        let mut b5 = CapsBand::new(BandId::Ghz5);
        b5.channels = [5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5745, 5765, 5785, 5805]
            .iter()
            .map(|f| {
                let mut c = ch(BandId::Ghz5, *f);
                if (5260..=5320).contains(f) {
                    c.radar = true;
                    c.no_ir = true;
                }
                c
            })
            .collect();
        b5.ht = Some(HtCaps::new(0x107e, Some(&[0xff, 0xff, 0, 0])));
        b5.vht = Some(VhtCaps::new(0x038004fa, Some(&[0xaa, 0xaa, 0, 0, 0xaa, 0xaa, 0, 0])));
        p.bands = vec![b2, b5];
        p.ciphers = vec![
            crate::caps::Cipher::WEP40,
            crate::caps::Cipher::WEP104,
            crate::caps::Cipher::TKIP,
            crate::caps::Cipher::CCMP,
            crate::caps::Cipher::BIP_CMAC_128,
        ];
        p.features.flags = vec!["sae".into()];
        p.interfaces = vec![NetIf {
            ifindex: 10 + index,
            name: format!("wlan{index}"),
            iftype: IfType::Station,
            mac: p.mac.clone(),
            freq_mhz: None,
            width: None,
            ssid: None,
        }];
        p
    }

    pub(crate) fn caps3() -> SystemCaps {
        SystemCaps { phys: vec![hwsim(0), hwsim(1), hwsim(2)], regulatory: None, notes: vec![] }
    }

    pub(crate) fn host() -> HostState {
        HostState {
            links: vec![
                HostLink { ifindex: 2, name: "eth0".into(), up: true, phy: None },
                HostLink { ifindex: 10, name: "wlan0".into(), up: true, phy: Some(0) },
            ],
            addrs: vec![HostAddr {
                ifname: "eth0".into(),
                addr: IfAddr::V4 { addr: Ipv4Addr::new(10, 42, 0, 5), len: 24 },
            }],
            routes: vec![HostRoute {
                dst: None,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1))),
                dev: Some("eth0".into()),
                table: 254,
                metric: 100,
                protocol: 4,
                v6: false,
            }],
            managed: vec![Managed { ifname: "wlan1".into(), manager: Manager::NetworkManager }],
            foreign_forward_drop: vec![],
            dhcpcd_manager: false,
            notes: vec![],
        }
    }

    pub(crate) const PROFILE: &str = r##"
format = 1
name = "lab"
ula_prefix = "fd5e:9c1a:77b2::/48"

[[radio]]
id = "r1"
match = { phy = "phy1" }
channel = 6
country = "DE"

[[radio]]
id = "r2"
match = { mac = "02:00:00:00:02:00" }

[[network]]
id = "guest"
role = "ap"
radio = "r1"
ssid = "Guest"
security = { mode = "wpa2-wpa3", secret = "guest-psk" }
isolate_clients = true
zone = "guest"

[[network]]
id = "lab"
role = "ap"
radio = "r1"
ssid = "Lab \"#1\"\nx"
security = { mode = "wpa3", secret = "lab-sae" }
zone = "lab"

[[network]]
id = "uplink"
role = "station"
radio = "r2"
ssid = "Home"
security = { mode = "wpa2", secret = "home-psk" }
zone = "wan2"

[[zone]]
id = "guest"

[[zone]]
id = "lab"
host_access = "ssh"

[[zone]]
id = "wan"
kind = "uplink"
interfaces = ["eth0"]

[[zone]]
id = "wan2"
kind = "uplink"

[[policy]]
from = "guest"
to = "wan"
action = "internet"

[[policy]]
from = "lab"
to = "wan2"
action = "nat"
"##;

    pub(crate) fn secrets() -> Secrets {
        Secrets::from_toml(
            "guest-psk = \"guest passphrase 1\"\nlab-sae = \"lab|sae password\"\nhome-psk = \"home network key\"\n",
        )
        .unwrap()
    }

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
        let phy = hwsim(1);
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
            ChannelLoad { freq_mhz: 2412, networks: 9, busy: Some(0.8) },
            ChannelLoad { freq_mhz: 2437, networks: 2, busy: Some(0.2) },
            ChannelLoad { freq_mhz: 2462, networks: 1, busy: Some(0.3) },
            ChannelLoad { freq_mhz: 2422, networks: 0, busy: Some(0.0) },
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
