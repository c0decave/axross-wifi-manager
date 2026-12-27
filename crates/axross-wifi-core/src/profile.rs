//! Profiles: the TOML files a user keeps (docs/DESIGN.md § 7). A profile
//! holds no secrets, only their names; [`Secrets`] holds the values.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::net::{Mac, V4Net, V6Net};
use crate::text::{arg, tr};

/// The format version this program writes and reads.
pub const FORMAT: u32 = 1;

/// The largest profile or secrets file accepted (the helper gets both over
/// D-Bus).
pub const MAX_FILE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub format: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The profile's unique local IPv6 prefix (RFC 4193), set on first save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ula_prefix: Option<V6Net>,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default, rename = "radio", skip_serializing_if = "Vec::is_empty")]
    pub radios: Vec<Radio>,
    #[serde(default, rename = "network", skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Network>,
    #[serde(default, rename = "zone", skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<Zone>,
    #[serde(default, rename = "policy", skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<Policy>,
    /// Canvas positions by node (`radio:ID`, `network:ID`, `zone:ID`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub layout: BTreeMap<String, [f32; 2]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Where automatic IPv4 subnets come from.
    #[serde(default = "default_pool")]
    pub ipv4_pool: V4Net,
    /// The prefix length of automatic subnets.
    #[serde(default = "default_subnet_len")]
    pub ipv4_subnet_len: u8,
    /// Seconds to confirm a firewall or routing change before it is
    /// reverted (10-300).
    #[serde(default = "default_confirm")]
    pub confirm_seconds: u32,
    /// Allow IPv6 masquerading (NAT66) to uplinks (docs/QUESTIONS.md Q5).
    #[serde(default)]
    pub nat66: bool,
}

fn default_pool() -> V4Net {
    V4Net { addr: std::net::Ipv4Addr::new(10, 42, 0, 0), len: 16 }
}

fn default_subnet_len() -> u8 {
    24
}

fn default_confirm() -> u32 {
    30
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            ipv4_pool: default_pool(),
            ipv4_subnet_len: default_subnet_len(),
            confirm_seconds: default_confirm(),
            nat66: false,
        }
    }
}

/// Which card a radio entry means.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadioMatch {
    /// The phy's permanent MAC address (the most stable choice).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    /// The phy's name (changes when a stick is plugged again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phy: Option<String>,
    /// USB `vendor:product` (the first such stick).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb: Option<String>,
    /// PCI address, e.g. `0000:02:00.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Band {
    #[serde(rename = "2.4")]
    G2,
    #[serde(rename = "5")]
    G5,
    #[serde(rename = "6")]
    G6,
}

impl Band {
    pub fn label(self) -> &'static str {
        match self {
            Band::G2 => "2.4 GHz",
            Band::G5 => "5 GHz",
            Band::G6 => "6 GHz",
        }
    }

    pub fn caps_band(self) -> crate::caps::BandId {
        match self {
            Band::G2 => crate::caps::BandId::Ghz2,
            Band::G5 => crate::caps::BandId::Ghz5,
            Band::G6 => crate::caps::BandId::Ghz6,
        }
    }
}

/// A channel number, or `"auto"`: the least busy allowed non-DFS channel
/// from a survey at apply time (channel 1/36 without a survey).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelSel {
    Auto,
    Fixed(u32),
}

impl Serialize for ChannelSel {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ChannelSel::Auto => s.serialize_str("auto"),
            ChannelSel::Fixed(n) => s.serialize_u32(*n),
        }
    }
}

impl<'de> Deserialize<'de> for ChannelSel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            N(u32),
            S(String),
        }
        match Raw::deserialize(d)? {
            Raw::N(n) => Ok(ChannelSel::Fixed(n)),
            Raw::S(s) if s == "auto" => Ok(ChannelSel::Auto),
            Raw::S(s) => Err(serde::de::Error::custom(format!("channel {s:?}: a number or \"auto\""))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Radio {
    pub id: String,
    #[serde(rename = "match")]
    pub matcher: RadioMatch,
    #[serde(default = "default_band")]
    pub band: Band,
    #[serde(default = "default_channel")]
    pub channel: ChannelSel,
    /// MHz: 20, 40, 80 or 160.
    #[serde(default = "default_width")]
    pub width: u32,
    /// ISO 3166 alpha-2: hostapd's `country_code` (and 802.11d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Allow DFS (radar) channels: the AP waits for the channel
    /// availability check before it starts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dfs: bool,
    /// Take this card even though it carries the host's default route
    /// (docs/QUESTIONS.md Q3): the connection through it may drop.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_uplink_takeover: bool,
    /// Take this card even though a connection from another machine (an
    /// SSH session) runs through it right now. Only with the
    /// keep-or-revert confirmation: unconfirmed, it is handed back.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_session_takeover: bool,
    /// iwd manages this card: let the helper restart iwd without it (a
    /// runtime drop-in with `-P PHY`), undone on stop and revert.
    #[serde(default, skip_serializing_if = "is_false")]
    pub release_from_iwd: bool,
}

fn default_band() -> Band {
    Band::G2
}

fn default_channel() -> ChannelSel {
    ChannelSel::Auto
}

fn default_width() -> u32 {
    20
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_true(b: &bool) -> bool {
    *b
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Ap,
    Station,
    Mesh,
    Ibss,
}

impl Role {
    pub fn label(self) -> String {
        match self {
            Role::Ap => tr("label.role.ap", &[]).text,
            Role::Station => tr("label.role.station", &[]).text,
            Role::Mesh => tr("label.role.mesh", &[]).text,
            Role::Ibss => tr("label.role.ibss", &[]).text,
        }
    }

    pub fn letter(self) -> char {
        match self {
            Role::Ap => 'a',
            Role::Station => 's',
            Role::Mesh => 'm',
            Role::Ibss => 'i',
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecMode {
    Open,
    Owe,
    /// An open BSS and a hidden OWE BSS that point at each other.
    OweTransition,
    Wpa2,
    Wpa3,
    /// WPA2-PSK and SAE on one BSS, PMF optional, required for SAE.
    Wpa2Wpa3,
    Wpa2Enterprise,
    Wpa3Enterprise,
    /// Broken; only after the warning was acknowledged.
    Wep,
}

impl SecMode {
    pub fn label(self) -> String {
        match self {
            SecMode::Open => tr("label.sec.open", &[]).text,
            SecMode::Owe => tr("label.sec.owe", &[]).text,
            SecMode::OweTransition => tr("label.sec.owe_transition", &[]).text,
            SecMode::Wpa2 => tr("label.sec.wpa2", &[]).text,
            SecMode::Wpa3 => tr("label.sec.wpa3", &[]).text,
            SecMode::Wpa2Wpa3 => tr("label.sec.wpa2_wpa3", &[]).text,
            SecMode::Wpa2Enterprise => tr("label.sec.wpa2_enterprise", &[]).text,
            SecMode::Wpa3Enterprise => tr("label.sec.wpa3_enterprise", &[]).text,
            SecMode::Wep => tr("label.sec.wep", &[]).text,
        }
    }

    pub fn needs_passphrase(self) -> bool {
        matches!(self, SecMode::Wpa2 | SecMode::Wpa3 | SecMode::Wpa2Wpa3 | SecMode::Wep)
    }

    pub fn enterprise(self) -> bool {
        matches!(self, SecMode::Wpa2Enterprise | SecMode::Wpa3Enterprise)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pmf {
    Off,
    Optional,
    Required,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EapMethod {
    /// PEAP with MSCHAPv2 inside.
    Peap,
    /// TTLS with MSCHAPv2 inside.
    Ttls,
    /// Client certificates.
    Tls,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EapUser {
    pub identity: String,
    pub method: EapMethod,
    /// The password's secret name (PEAP, TTLS); none for TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Radius {
    pub address: IpAddr,
    #[serde(default = "default_radius_port")]
    pub port: u16,
    /// The shared secret's name.
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_port: Option<u16>,
}

fn default_radius_port() -> u16 {
    1812
}

/// 802.1X for an access point: hostapd's own EAP server, or a RADIUS
/// server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EapServer {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<EapUser>,
    /// Secret names of PEM texts: the CA, the server's certificate and key
    /// (internal server only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius: Option<Radius>,
}

/// 802.1X for a station.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EapClient {
    pub method: EapMethod,
    pub identity: String,
    /// The password's secret name (PEAP, TTLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Secret name of the CA certificate (PEM) the server must chain to.
    pub ca_cert: String,
    /// The server's name must end in this (wpa_supplicant
    /// `domain_suffix_match`): without it any certificate of the CA passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_domain: Option<String>,
    /// TLS: the client certificate and key (secret names of PEM texts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_password: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    pub mode: SecMode,
    /// The passphrase's (or WEP key's) secret name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmf: Option<Pmf>,
    /// The SSID of the hidden OWE BSS (OWE transition; default: SSID + "-owe").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owe_ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap_server: Option<EapServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap: Option<EapClient>,
    /// WEP only: the user acknowledged that WEP is broken.
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_broken_wep: bool,
}

impl Security {
    pub fn open() -> Security {
        Security {
            mode: SecMode::Open,
            secret: None,
            pmf: None,
            owe_ssid: None,
            eap_server: None,
            eap: None,
            accept_broken_wep: false,
        }
    }
}

/// How a network gets its IPv4 subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubnetSel {
    Auto,
    None,
    Fixed(V4Net),
}

impl Serialize for SubnetSel {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            SubnetSel::Auto => s.serialize_str("auto"),
            SubnetSel::None => s.serialize_str("none"),
            SubnetSel::Fixed(n) => s.collect_str(n),
        }
    }
}

impl<'de> Deserialize<'de> for SubnetSel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "auto" => Ok(SubnetSel::Auto),
            "none" => Ok(SubnetSel::None),
            other => other.parse().map(SubnetSel::Fixed).map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Mode {
    Off,
    /// Router advertisements only (SLAAC).
    Slaac,
    /// SLAAC plus stateless DHCPv6 (DNS).
    SlaacDhcp,
    /// Stateful DHCPv6.
    Dhcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpServer {
    Dnsmasq,
    Networkd,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientMode {
    Dhcpcd,
    Networkd,
    Static,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticAddr {
    /// `192.168.5.20/24`
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<std::net::Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub id: String,
    pub role: Role,
    pub radio: String,
    /// The SSID (AP, station, IBSS) or mesh ID (mesh): 1-32 bytes.
    pub ssid: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    #[serde(default = "Security::open")]
    pub security: Security,
    /// AP: clients of this network cannot talk to each other (hostapd
    /// `ap_isolate`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub isolate_clients: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_interval: Option<u32>,
    pub zone: String,
    #[serde(default = "default_subnet")]
    pub ipv4: SubnetSel,
    #[serde(default = "default_ipv6")]
    pub ipv6: Ipv6Mode,
    #[serde(default = "default_dhcp")]
    pub dhcp: DhcpServer,
    /// Serve DNS (dnsmasq forwards to the host's resolvers).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub dns: bool,
    /// Station: how it gets its address.
    #[serde(default = "default_client")]
    pub client: ClientMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_ipv4: Option<StaticAddr>,
    /// Station: let this uplink become the host's default route.
    #[serde(default, skip_serializing_if = "is_false")]
    pub default_route: bool,
    /// Bridge this network into a wired LAN instead of giving it a subnet
    /// of its own: an existing Linux bridge (`br0`), or an unaddressed
    /// wired port the helper puts into a bridge of its own. AP: the LAN's
    /// DHCP serves the clients. Station: a client bridge (4-address mode;
    /// the AP must accept it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
}

fn default_subnet() -> SubnetSel {
    SubnetSel::Auto
}

fn default_ipv6() -> Ipv6Mode {
    Ipv6Mode::Slaac
}

fn default_dhcp() -> DhcpServer {
    DhcpServer::Dnsmasq
}

fn default_client() -> ClientMode {
    ClientMode::Dhcpcd
}

impl Network {
    /// A new network with the defaults for its role.
    pub fn new(id: &str, role: Role, radio: &str, ssid: &str, zone: &str) -> Network {
        Network {
            id: id.into(),
            role,
            radio: radio.into(),
            ssid: ssid.into(),
            enabled: true,
            hidden: false,
            security: Security::open(),
            isolate_clients: false,
            max_stations: None,
            beacon_interval: None,
            zone: zone.into(),
            ipv4: if role == Role::Station { SubnetSel::None } else { SubnetSel::Auto },
            ipv6: if role == Role::Station { Ipv6Mode::Off } else { Ipv6Mode::Slaac },
            dhcp: if role == Role::Station { DhcpServer::None } else { DhcpServer::Dnsmasq },
            dns: true,
            client: ClientMode::Dhcpcd,
            static_ipv4: None,
            default_route: false,
            bridge: None,
        }
    }

    /// Whether this network serves addresses (AP, mesh, IBSS) or takes one
    /// (station).
    pub fn serves(&self) -> bool {
        self.role != Role::Station
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneKind {
    Internal,
    Uplink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostAccess {
    /// DHCP, DNS and ICMP only.
    None,
    /// Plus SSH (tcp 22).
    Ssh,
    /// Everything.
    All,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub id: String,
    #[serde(default = "default_zone_kind")]
    pub kind: ZoneKind,
    /// System interfaces in this zone (uplinks: e.g. `eth0`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default = "default_host_access")]
    pub host_access: HostAccess,
}

fn default_zone_kind() -> ZoneKind {
    ZoneKind::Internal
}

fn default_host_access() -> HostAccess {
    HostAccess::None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Forward (stateful: replies come back).
    Allow,
    /// Forward and masquerade out of the target (uplinks).
    Nat,
    /// Forward with NAT, but never to private address space (guests).
    Internet,
    /// Nothing passes (the default between zones; explicit for clarity).
    Deny,
}

impl Action {
    pub fn label(self) -> String {
        match self {
            Action::Allow => tr("label.action.allow", &[]).text,
            Action::Nat => tr("label.action.nat", &[]).text,
            Action::Internet => tr("label.action.internet", &[]).text,
            Action::Deny => tr("label.action.deny", &[]).text,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub from: String,
    pub to: String,
    pub action: Action,
}

impl Profile {
    pub fn new(name: &str) -> Profile {
        Profile {
            format: FORMAT,
            name: name.into(),
            description: String::new(),
            ula_prefix: None,
            settings: Settings::default(),
            radios: Vec::new(),
            networks: Vec::new(),
            zones: Vec::new(),
            policies: Vec::new(),
            layout: BTreeMap::new(),
        }
    }

    pub fn from_toml(text: &str) -> Result<Profile, String> {
        if text.len() > MAX_FILE_BYTES {
            return Err(tr("profile.too_large", &[("kib", arg(MAX_FILE_BYTES / 1024))]).text);
        }
        let p: Profile = toml::from_str(text).map_err(|e| tr("profile.parse", &[("detail", arg(e))]).text)?;
        if p.format != FORMAT {
            return Err(tr("profile.format", &[("found", arg(p.format)), ("wanted", arg(FORMAT))]).text);
        }
        Ok(p)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_else(|e| format!("# could not write the profile: {e}\n"))
    }

    pub fn radio(&self, id: &str) -> Option<&Radio> {
        self.radios.iter().find(|r| r.id == id)
    }

    pub fn zone(&self, id: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.id == id)
    }

    pub fn network(&self, id: &str) -> Option<&Network> {
        self.networks.iter().find(|n| n.id == id)
    }

    /// Every secret name the profile refers to, with what it is for.
    pub fn secret_refs(&self) -> Vec<(String, String)> {
        let mut v = Vec::new();
        for n in self.networks.iter().filter(|n| n.enabled) {
            let s = &n.security;
            if let Some(x) = &s.secret {
                v.push((x.clone(), format!("{} passphrase", n.id)));
            }
            if let Some(e) = &s.eap_server {
                for u in &e.users {
                    if let Some(x) = &u.secret {
                        v.push((x.clone(), format!("{} EAP user {}", n.id, u.identity)));
                    }
                }
                for (x, what) in [
                    (&e.ca_cert, "CA certificate"),
                    (&e.server_cert, "server certificate"),
                    (&e.private_key, "server key"),
                    (&e.private_key_password, "server key password"),
                ] {
                    if let Some(x) = x {
                        v.push((x.clone(), format!("{} {what}", n.id)));
                    }
                }
                if let Some(r) = &e.radius {
                    v.push((r.secret.clone(), format!("{} RADIUS secret", n.id)));
                }
            }
            if let Some(e) = &s.eap {
                for (x, what) in [
                    (&e.secret, "EAP password"),
                    (&e.client_cert, "client certificate"),
                    (&e.private_key, "client key"),
                    (&e.private_key_password, "client key password"),
                ] {
                    if let Some(x) = x {
                        v.push((x.clone(), format!("{} {what}", n.id)));
                    }
                }
                v.push((e.ca_cert.clone(), format!("{} CA certificate", n.id)));
            }
        }
        v.sort();
        v.dedup();
        v
    }
}

/// Secret values by name. `Debug` never shows a value.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secrets(pub BTreeMap<String, String>);

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&String> = self.0.keys().collect();
        write!(f, "Secrets({names:?})")
    }
}

impl Secrets {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub fn from_toml(text: &str) -> Result<Secrets, String> {
        if text.len() > MAX_FILE_BYTES {
            return Err(tr("secrets.too_large", &[("kib", arg(MAX_FILE_BYTES / 1024))]).text);
        }
        // the parser's message would quote the offending line: never a value
        toml::from_str(text).map_err(|_| tr("secrets.not_table", &[]).text)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    /// Only the secrets the profile refers to (what the helper is sent).
    pub fn subset_for(&self, p: &Profile) -> Secrets {
        let names: Vec<String> = p.secret_refs().into_iter().map(|(n, _)| n).collect();
        Secrets(self.0.iter().filter(|(k, _)| names.contains(k)).map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// Every value (for the redactor).
    pub fn values(&self) -> impl Iterator<Item = &str> {
        self.0.values().map(String::as_str)
    }
}

/// An id of a radio, network or zone: `[a-z0-9][a-z0-9-]{0,30}`.
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 31
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A profile name: the same as an id (it becomes a file name).
pub fn valid_profile_name(s: &str) -> bool {
    valid_id(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const EXAMPLE: &str = r#"
format = 1
name = "lab"

[[radio]]
id = "r1"
match = { mac = "02:00:00:00:01:00" }
band = "2.4"
channel = 6
country = "DE"

[[radio]]
id = "r2"
match = { phy = "phy2" }
channel = "auto"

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
ssid = "Lab"
security = { mode = "wpa3", secret = "lab-sae" }
zone = "lab"
ipv4 = "10.42.7.0/24"

[[network]]
id = "uplink"
role = "station"
radio = "r2"
ssid = "Home"
security = { mode = "wpa2", secret = "home-psk" }
zone = "wan"

[[zone]]
id = "guest"

[[zone]]
id = "lab"
host_access = "ssh"

[[zone]]
id = "wan"
kind = "uplink"
interfaces = ["eth0"]

[[policy]]
from = "guest"
to = "wan"
action = "internet"

[[policy]]
from = "lab"
to = "wan"
action = "nat"
"#;

    #[test]
    fn parse_example_and_roundtrip() {
        let p = Profile::from_toml(EXAMPLE).unwrap();
        assert_eq!(p.radios.len(), 2);
        assert_eq!(p.radios[0].channel, ChannelSel::Fixed(6));
        assert_eq!(p.radios[1].channel, ChannelSel::Auto);
        assert_eq!(p.networks[1].ipv4, SubnetSel::Fixed("10.42.7.0/24".parse().unwrap()));
        assert_eq!(p.networks[2].ipv4, SubnetSel::Auto, "the default, also for a station in the file");
        assert_eq!(p.zones[2].kind, ZoneKind::Uplink);
        let text = p.to_toml();
        let back = Profile::from_toml(&text).unwrap();
        assert_eq!(back, p);
        let refs = p.secret_refs();
        assert_eq!(refs.len(), 3);
    }

    #[test]
    fn rejects_unknown_keys_and_versions() {
        assert!(Profile::from_toml("format = 1\nname = \"x\"\nbogus = 1\n").is_err());
        assert!(Profile::from_toml("format = 2\nname = \"x\"\n").is_err());
        let bad_net = EXAMPLE.replace("isolate_clients = true", "isolate = true");
        assert!(Profile::from_toml(&bad_net).is_err());
        let bad_channel = EXAMPLE.replace("channel = \"auto\"", "channel = \"best\"");
        assert!(Profile::from_toml(&bad_channel).is_err());
        let bad_subnet = EXAMPLE.replace("10.42.7.0/24", "10.42.7.1/24");
        assert!(Profile::from_toml(&bad_subnet).is_err());
        assert!(Profile::from_toml(&"x".repeat(MAX_FILE_BYTES + 1)).is_err());
    }

    #[test]
    fn secrets_never_shown() {
        let s = Secrets::from_toml("guest-psk = \"correct horse battery\"\n").unwrap();
        assert_eq!(s.get("guest-psk"), Some("correct horse battery"));
        assert!(!format!("{s:?}").contains("horse"));
        let err = Secrets::from_toml("guest-psk = \"unterminated horse\n").unwrap_err();
        assert!(!err.contains("horse"));
        let p = Profile::from_toml(EXAMPLE).unwrap();
        let mut all = s.clone();
        all.0.insert("unrelated".into(), "x".into());
        assert_eq!(all.subset_for(&p).0.len(), 1);
    }

    #[test]
    fn ids() {
        assert!(valid_id("guest") && valid_id("r1") && valid_id("lab-2"));
        assert!(!valid_id("") && !valid_id("Guest") && !valid_id("-x") && !valid_id("a_b"));
        assert!(!valid_id(&"a".repeat(32)));
    }
}
