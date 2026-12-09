//! Example radios, host and profile: the tests of every crate use them, and
//! the GUI's and CLI's demo mode (`--demo`) shows them. The radio is shaped
//! after mac80211_hwsim (see the netlink crate's tests/hwsim.rs for the
//! sources); the profile is a small but complete setup.

use std::net::{IpAddr, Ipv4Addr};

use crate::caps::{
    Band as CapsBand, BandId, ChanWidth, Channel, HtCaps, IfType, IfaceCombination, IfaceLimit, NetIf, Phy, SystemCaps,
    VhtCaps,
};
use crate::host::{HostAddr, HostLink, HostRoute, HostState, Managed, Manager};
use crate::net::IfAddr;
use crate::profile::Secrets;

/// A mac80211_hwsim-like radio (see the netlink crate's tests/hwsim.rs
/// for the sources), with a given index.
pub fn hwsim(index: u32) -> Phy {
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

pub fn caps3() -> SystemCaps {
    SystemCaps { phys: vec![hwsim(0), hwsim(1), hwsim(2)], regulatory: None, notes: vec![] }
}

pub fn host() -> HostState {
    HostState {
        links: vec![
            HostLink { ifindex: 2, name: "eth0".into(), up: true, phy: None, bridge: false, master: None, lower: None },
            HostLink {
                ifindex: 3,
                name: "eth1".into(),
                up: false,
                phy: None,
                bridge: false,
                master: None,
                lower: None,
            },
            HostLink { ifindex: 4, name: "br0".into(), up: true, phy: None, bridge: true, master: None, lower: None },
            HostLink {
                ifindex: 10,
                name: "wlan0".into(),
                up: true,
                phy: Some(0),
                bridge: false,
                master: None,
                lower: None,
            },
            HostLink {
                ifindex: 11,
                name: "wlan1".into(),
                up: true,
                phy: Some(1),
                bridge: false,
                master: None,
                lower: None,
            },
            HostLink {
                ifindex: 12,
                name: "wlan2".into(),
                up: true,
                phy: Some(2),
                bridge: false,
                master: None,
                lower: None,
            },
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
        session_ifaces: vec![],
        br_netfilter: false,
        foreign_input_drop: vec![],
        tunnel_underlays: vec![],
        tunnel_endpoints: vec![],
        dns_servers: vec![],
        dhcpcd_denies_axw: false,
        missing_programs: vec![],
        notes: vec![],
    }
}

pub const PROFILE: &str = r##"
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

pub fn secrets() -> Secrets {
    Secrets::from_toml(
        "guest-psk = \"guest passphrase 1\"\nlab-sae = \"lab|sae password\"\nhome-psk = \"home network key\"\n",
    )
    .unwrap()
}
