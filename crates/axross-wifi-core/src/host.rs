//! What the host looks like right now, as far as planning needs it: links,
//! addresses, routes, other firewalls, who manages which interface. Filled
//! by the netlink layer (client and helper); empty in tests that do not
//! need it.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::net::{IfAddr, V4Net, V6Net};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLink {
    pub ifindex: u32,
    pub name: String,
    pub up: bool,
    /// The wiphy index of a wireless interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phy: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAddr {
    pub ifname: String,
    pub addr: IfAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRoute {
    /// `None` = default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<String>,
    pub table: u32,
    pub metric: u32,
    pub protocol: u8,
    pub v6: bool,
}

/// Who manages an interface (docs/DESIGN.md § 3.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "manager", content = "detail")]
pub enum Manager {
    NetworkManager,
    Networkd,
    Iwd,
    /// A process with the interface on its command line.
    Process(String),
}

impl Manager {
    pub fn label(&self) -> String {
        match self {
            Manager::NetworkManager => "NetworkManager".into(),
            Manager::Networkd => "systemd-networkd".into(),
            Manager::Iwd => "iwd".into(),
            Manager::Process(p) => format!("the process {p}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Managed {
    pub ifname: String,
    pub manager: Manager,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostState {
    pub links: Vec<HostLink>,
    pub addrs: Vec<HostAddr>,
    pub routes: Vec<HostRoute>,
    pub managed: Vec<Managed>,
    /// Base chains of other tables that drop on the forward hook (e.g.
    /// `inet firewalld filter_FORWARD`).
    pub foreign_forward_drop: Vec<String>,
    /// A dhcpcd running in manager mode (it would also act on our
    /// interfaces).
    pub dhcpcd_manager: bool,
    /// What could not be read.
    pub notes: Vec<String>,
}

pub const RT_TABLE_MAIN: u32 = 254;

impl HostState {
    /// Every IPv4 prefix in use on the host (addresses and routes of every
    /// table), except our own interfaces'.
    pub fn used_v4(&self) -> Vec<V4Net> {
        let mut v = Vec::new();
        for a in &self.addrs {
            if crate::net::is_own_ifname(&a.ifname) {
                continue;
            }
            if let IfAddr::V4 { addr, len } = a.addr {
                v.push(V4Net::containing(addr, len));
            }
        }
        for r in &self.routes {
            if r.v6 || r.protocol == crate::plan::RTPROT_AXW {
                continue;
            }
            if let Some(d) = &r.dst
                && let Ok(n) = d.parse::<V4Net>()
                && n.len > 0
            {
                v.push(n);
            }
        }
        v.sort();
        v.dedup();
        v
    }

    pub fn used_v6(&self) -> Vec<V6Net> {
        let mut v = Vec::new();
        for a in &self.addrs {
            if crate::net::is_own_ifname(&a.ifname) {
                continue;
            }
            if let IfAddr::V6 { addr, len } = a.addr {
                v.push(V6Net::containing(addr, len));
            }
        }
        v.sort();
        v.dedup();
        v
    }

    /// The interfaces carrying a default route in the main table, best
    /// (lowest metric) first.
    pub fn default_uplinks(&self) -> Vec<&HostRoute> {
        let mut v: Vec<&HostRoute> =
            self.routes.iter().filter(|r| r.dst.is_none() && r.table == RT_TABLE_MAIN && r.dev.is_some()).collect();
        v.sort_by_key(|r| (r.v6, r.metric));
        v
    }

    /// The IPv4 subnets directly on an interface.
    pub fn subnets_on(&self, ifname: &str) -> Vec<V4Net> {
        self.addrs
            .iter()
            .filter(|a| a.ifname == ifname)
            .filter_map(|a| match a.addr {
                IfAddr::V4 { addr, len } => Some(V4Net::containing(addr, len)),
                _ => None,
            })
            .collect()
    }

    pub fn link(&self, name: &str) -> Option<&HostLink> {
        self.links.iter().find(|l| l.name == name)
    }

    pub fn manager_of(&self, ifname: &str) -> Vec<&Manager> {
        self.managed.iter().filter(|m| m.ifname == ifname).map(|m| &m.manager).collect()
    }
}
