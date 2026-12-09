//! rtnetlink: links, addresses, routes and rules (Linux
//! `include/uapi/linux/rtnetlink.h`, `if_addr.h`, `fib_rules.h`). Reading is
//! unprivileged; changing needs `CAP_NET_ADMIN` (the helper).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axross_wifi_core::host::{HostAddr, HostLink, HostRoute, HostState};
use axross_wifi_core::net::IfAddr;

use crate::Error;
use crate::attr::AttrWriter;
use crate::msg::{self, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST};
use crate::transport::Transport;

const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
const FIB_RULE_HDR_LEN: usize = 12;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;

// fib_rules.h (Linux v6.12)
const FRA_SRC: u16 = 2;
const FRA_PRIORITY: u16 = 6;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;
const FR_ACT_TO_TBL: u8 = 1;

/// `RTA_NH_ID`, `RTA_MARK` (Linux `rtnetlink.h`).
const RTA_NH_ID: u16 = 30;
const RTA_MARK: u16 = 16;
/// `RTM_GETNEXTHOP` and its attributes (Linux `nexthop.h`).
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_GETNEXTHOP: u16 = 106;
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_OIF: u16 = 5;

/// A network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub up: bool,
    /// The bridge (or bond) this one is a port of.
    pub master: Option<u32>,
    /// `IFLA_INFO_KIND`: "bridge", "veth", ...
    pub kind: Option<String>,
    /// A tunnel's remote end (ipip, sit, ip6tnl, gre and its kin, vxlan,
    /// geneve: from `IFLA_INFO_DATA`).
    pub remote: Option<IpAddr>,
    /// The device a tunnel or VLAN is bound to (`IFLA_LINK`).
    pub link: Option<u32>,
}

/// A route as the kernel lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub v6: bool,
    pub dst: Option<(IpAddr, u8)>,
    pub gateway: Option<IpAddr>,
    pub oif: Option<u32>,
    /// The devices of a multipath route's next hops (`RTA_MULTIPATH`).
    pub nexthop_oifs: Vec<u32>,
    /// A nexthop object (`RTA_NH_ID`, `ip nexthop`): resolved with
    /// [`nexthops`].
    pub nh_id: Option<u32>,
    pub table: u32,
    pub metric: u32,
    pub protocol: u8,
}

/// The remote end of a tunnel, from its `IFLA_INFO_DATA` (Linux
/// `if_tunnel.h`, `if_link.h`).
fn tunnel_remote(kind: &str, data: &crate::attr::Attr<'_>) -> Option<IpAddr> {
    let want: &[u16] = match kind {
        // IFLA_IPTUN_REMOTE
        "ipip" | "sit" | "ip6tnl" => &[3],
        // IFLA_VTI_REMOTE
        "vti" | "vti6" => &[5],
        // IFLA_GRE_REMOTE
        "gre" | "gretap" | "ip6gre" | "ip6gretap" | "erspan" | "ip6erspan" => &[7],
        // IFLA_VXLAN_GROUP, IFLA_VXLAN_GROUP6
        "vxlan" => &[2, 16],
        // IFLA_GENEVE_REMOTE, IFLA_GENEVE_REMOTE6
        "geneve" => &[2, 7],
        _ => return None,
    };
    for x in data.nested() {
        let Ok(x) = x else { return None };
        if want.contains(&x.kind)
            && let Some(ip) = ip_from(x.payload)
            && !ip.is_unspecified()
            && !ip.is_multicast()
        {
            return Some(ip);
        }
    }
    None
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub v6: bool,
    pub dst: Option<(IpAddr, u8)>,
    pub gateway: Option<IpAddr>,
    pub oif: u32,
    pub table: u32,
    pub metric: u32,
    pub protocol: u8,
}

/// A policy routing rule (`ip rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub v6: bool,
    pub priority: u32,
    pub src: Option<(IpAddr, u8)>,
    pub table: u32,
    pub suppress_prefixlen: Option<u32>,
    pub protocol: u8,
}

fn req(ty: u16, flags: u16, fixed: &[u8], attrs: &[u8]) -> Vec<u8> {
    let mut p = fixed.to_vec();
    p.extend_from_slice(attrs);
    msg::build(ty, NLM_F_REQUEST | flags, 0, 0, &p)
}

fn ip_bytes(a: &IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

fn ip_from(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        16 => {
            let a: [u8; 16] = b.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

pub fn links(t: &mut dyn Transport) -> Result<Vec<Link>, Error> {
    let fixed = [AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut out = Vec::new();
    for m in crate::transport::dump(t, &req(libc::RTM_GETLINK, NLM_F_DUMP, &fixed, &[]))? {
        if m.ty != libc::RTM_NEWLINK {
            continue;
        }
        let (hdr, attrs) = m.after(IFINFOMSG_LEN)?;
        let index = u32::from_ne_bytes(hdr[4..8].try_into().unwrap_or([0; 4]));
        let flags = u32::from_ne_bytes(hdr[8..12].try_into().unwrap_or([0; 4]));
        let mut name = String::new();
        let mut master = None;
        let mut kind: Option<String> = None;
        let mut remote = None;
        let mut link = None;
        for a in attrs {
            let a = a?;
            match a.kind {
                libc::IFLA_IFNAME => name = a.string(),
                libc::IFLA_MASTER => master = Some(a.u32()?).filter(|m| *m != 0),
                libc::IFLA_LINK => link = Some(a.u32()?).filter(|m| *m != 0 && *m != index),
                libc::IFLA_LINKINFO => {
                    // IFLA_INFO_KIND comes before IFLA_INFO_DATA
                    for x in a.nested() {
                        let x = x?;
                        if x.kind == libc::IFLA_INFO_KIND {
                            kind = Some(x.string());
                        } else if x.kind == libc::IFLA_INFO_DATA
                            && let Some(k) = kind.as_deref()
                        {
                            remote = tunnel_remote(k, &x);
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(Link { index, name, up: flags & libc::IFF_UP as u32 != 0, master, kind, remote, link });
    }
    Ok(out)
}

pub fn addrs(t: &mut dyn Transport) -> Result<Vec<(u32, IfAddr)>, Error> {
    let fixed = [AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0];
    let mut out = Vec::new();
    for m in crate::transport::dump(t, &req(libc::RTM_GETADDR, NLM_F_DUMP, &fixed, &[]))? {
        if m.ty != libc::RTM_NEWADDR {
            continue;
        }
        let (hdr, attrs) = m.after(IFADDRMSG_LEN)?;
        let (family, len) = (hdr[0], hdr[1]);
        let index = u32::from_ne_bytes(hdr[4..8].try_into().unwrap_or([0; 4]));
        let mut local = None;
        let mut address = None;
        for a in attrs {
            let a = a?;
            match a.kind {
                libc::IFA_LOCAL => local = ip_from(a.payload),
                libc::IFA_ADDRESS => address = ip_from(a.payload),
                _ => {}
            }
        }
        let ip = if family == AF_INET { local.or(address) } else { address.or(local) };
        match ip {
            Some(IpAddr::V4(a)) => out.push((index, IfAddr::V4 { addr: a, len })),
            Some(IpAddr::V6(a)) => out.push((index, IfAddr::V6 { addr: a, len })),
            None => {}
        }
    }
    Ok(out)
}

fn route_dump(t: &mut dyn Transport, family: u8) -> Result<Vec<Route>, Error> {
    let fixed = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut out = Vec::new();
    for m in crate::transport::dump(t, &req(libc::RTM_GETROUTE, NLM_F_DUMP, &fixed, &[]))? {
        if m.ty != libc::RTM_NEWROUTE {
            continue;
        }
        let (hdr, attrs) = m.after(RTMSG_LEN)?;
        if hdr[7] != libc::RTN_UNICAST {
            continue;
        }
        let mut r = Route {
            v6: hdr[0] == AF_INET6,
            dst: None,
            gateway: None,
            oif: None,
            nexthop_oifs: Vec::new(),
            nh_id: None,
            table: hdr[4] as u32,
            metric: 0,
            protocol: hdr[5],
        };
        let dst_len = hdr[1];
        for a in attrs {
            let a = a?;
            match a.kind {
                libc::RTA_DST => r.dst = ip_from(a.payload).map(|ip| (ip, dst_len)),
                libc::RTA_GATEWAY => r.gateway = ip_from(a.payload),
                libc::RTA_OIF => r.oif = Some(a.u32()?),
                libc::RTA_PRIORITY => r.metric = a.u32()?,
                libc::RTA_TABLE => r.table = a.u32()?,
                RTA_NH_ID => r.nh_id = Some(a.u32()?),
                // struct rtnexthop: len u16, flags u8, hops u8, ifindex i32,
                // then its attributes
                libc::RTA_MULTIPATH => {
                    let mut rest = a.payload;
                    while rest.len() >= 8 {
                        let len = (u16::from_ne_bytes([rest[0], rest[1]]) as usize).max(8);
                        let ifindex = i32::from_ne_bytes([rest[4], rest[5], rest[6], rest[7]]);
                        if ifindex > 0 {
                            r.nexthop_oifs.push(ifindex as u32);
                        }
                        let step = crate::attr::align4(len);
                        if step > rest.len() {
                            break;
                        }
                        rest = &rest[step..];
                    }
                }
                _ => {}
            }
        }
        out.push(r);
    }
    Ok(out)
}

/// Every unicast route of every table, IPv4 and IPv6.
pub fn routes(t: &mut dyn Transport) -> Result<Vec<Route>, Error> {
    let mut v = route_dump(t, AF_INET)?;
    v.extend(route_dump(t, AF_INET6)?);
    Ok(v)
}

pub fn rules(t: &mut dyn Transport, v6: bool) -> Result<Vec<Rule>, Error> {
    let fam = if v6 { AF_INET6 } else { AF_INET };
    let fixed = [fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut out = Vec::new();
    for m in crate::transport::dump(t, &req(libc::RTM_GETRULE, NLM_F_DUMP, &fixed, &[]))? {
        if m.ty != libc::RTM_NEWRULE {
            continue;
        }
        let (hdr, attrs) = m.after(FIB_RULE_HDR_LEN)?;
        let mut r = Rule { v6, priority: 0, src: None, table: hdr[4] as u32, suppress_prefixlen: None, protocol: 0 };
        let src_len = hdr[2];
        for a in attrs {
            let a = a?;
            match a.kind {
                FRA_SRC => r.src = ip_from(a.payload).map(|ip| (ip, src_len)),
                FRA_PRIORITY => r.priority = a.u32()?,
                FRA_TABLE => r.table = a.u32()?,
                FRA_SUPPRESS_PREFIXLEN => {
                    let v = a.u32()?;
                    if v != u32::MAX {
                        r.suppress_prefixlen = Some(v);
                    }
                }
                FRA_PROTOCOL => r.protocol = a.u8()?,
                _ => {}
            }
        }
        out.push(r);
    }
    Ok(out)
}

pub fn set_link_request(index: u32, up: bool) -> Vec<u8> {
    let mut fixed = vec![AF_UNSPEC, 0, 0, 0];
    fixed.extend_from_slice(&(index as i32).to_ne_bytes());
    fixed.extend_from_slice(&(if up { libc::IFF_UP as u32 } else { 0 }).to_ne_bytes());
    fixed.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
    req(libc::RTM_NEWLINK, NLM_F_ACK, &fixed, &[])
}

pub fn set_mac_request(index: u32, mac: &[u8; 6]) -> Vec<u8> {
    let mut fixed = vec![AF_UNSPEC, 0, 0, 0];
    fixed.extend_from_slice(&(index as i32).to_ne_bytes());
    fixed.extend_from_slice(&0u32.to_ne_bytes());
    fixed.extend_from_slice(&0u32.to_ne_bytes());
    let mut w = AttrWriter::new();
    w.bytes(libc::IFLA_ADDRESS, mac);
    req(libc::RTM_NEWLINK, NLM_F_ACK, &fixed, w.as_slice())
}

/// Set an interface's MAC address (it must be down).
pub fn set_mac(t: &mut dyn Transport, index: u32, mac: &[u8; 6]) -> Result<(), Error> {
    t.exchange(&set_mac_request(index, mac)).map(|_| ())
}

/// Make a bridge (`ip link add NAME type bridge`). One that exists already
/// is fine only when it is a bridge.
pub fn new_bridge(t: &mut dyn Transport, name: &str) -> Result<(), Error> {
    let fixed = [AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut w = AttrWriter::new();
    w.string(libc::IFLA_IFNAME, name).nested(libc::IFLA_LINKINFO, |n| {
        n.string(libc::IFLA_INFO_KIND, "bridge");
    });
    match t.exchange(&req(libc::RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &fixed, w.as_slice())) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EEXIST => {
            match links(t)?.into_iter().find(|l| l.name == name) {
                Some(l) if l.kind.as_deref() == Some("bridge") => Ok(()),
                Some(l) => Err(Error::Malformed(format!(
                    "{name} exists and is not a bridge ({})",
                    l.kind.as_deref().unwrap_or("a plain device")
                ))),
                None => Err(Error::Malformed(format!("{name} exists and vanished again"))),
            }
        }
        r => r.map(|_| ()),
    }
}

/// The name of a link a notification (`RTM_NEWLINK`) is about.
pub fn new_link_name(m: &crate::msg::RawMsg) -> Option<String> {
    if m.ty != libc::RTM_NEWLINK {
        return None;
    }
    let (_, attrs) = m.after(IFINFOMSG_LEN).ok()?;
    for a in attrs {
        let a = a.ok()?;
        if a.kind == libc::IFLA_IFNAME {
            return Some(a.string());
        }
    }
    None
}

/// The interface the kernel would send a packet to `dst` through (`ip
/// route get`), with `mark` as the packet's firewall mark (a WireGuard
/// device's own packets carry its fwmark). `None` for no route.
pub fn route_get(t: &mut dyn Transport, dst: IpAddr, mark: Option<u32>) -> Result<Option<u32>, Error> {
    let (family, len) = match dst {
        IpAddr::V4(_) => (AF_INET, 32u8),
        IpAddr::V6(_) => (AF_INET6, 128u8),
    };
    let fixed = [family, len, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut w = AttrWriter::new();
    w.bytes(libc::RTA_DST, &ip_bytes(&dst));
    if let Some(m) = mark.filter(|m| *m != 0) {
        w.u32(RTA_MARK, m);
    }
    let replies = match t.exchange(&req(libc::RTM_GETROUTE, NLM_F_ACK, &fixed, w.as_slice())) {
        Err(Error::Kernel { errno, .. })
            if errno == libc::ENETUNREACH || errno == libc::EHOSTUNREACH || errno == libc::EINVAL =>
        {
            return Ok(None);
        }
        r => r?,
    };
    for m in &replies {
        if m.ty != libc::RTM_NEWROUTE {
            continue;
        }
        let (_, attrs) = m.after(RTMSG_LEN)?;
        for a in attrs {
            let a = a?;
            if a.kind == libc::RTA_OIF {
                return Ok(Some(a.u32()?));
            }
        }
    }
    Ok(None)
}

/// Every nexthop object: its id and the devices it (or its group's
/// members) leave through. Empty on a kernel without nexthop objects.
pub fn nexthops(t: &mut dyn Transport) -> Result<Vec<(u32, Vec<u32>)>, Error> {
    let fixed = [AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0];
    let msgs = match crate::transport::dump(t, &req(RTM_GETNEXTHOP, NLM_F_DUMP, &fixed, &[])) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EOPNOTSUPP || errno == libc::EINVAL => return Ok(vec![]),
        r => r?,
    };
    let mut plain: Vec<(u32, Option<u32>, Vec<u32>)> = Vec::new();
    for m in &msgs {
        if m.ty != RTM_NEWNEXTHOP {
            continue;
        }
        let (_, attrs) = m.after(8)?;
        let (mut id, mut oif, mut group) = (0, None, Vec::new());
        for a in attrs {
            let a = a?;
            match a.kind {
                NHA_ID => id = a.u32()?,
                NHA_OIF => oif = Some(a.u32()?),
                // struct nexthop_grp: id u32, weight u8, resvd1 u8, resvd2 u16
                NHA_GROUP => {
                    group = a
                        .payload
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|g| u32::from_ne_bytes([g[0], g[1], g[2], g[3]]))
                        .collect()
                }
                _ => {}
            }
        }
        plain.push((id, oif, group));
    }
    Ok(plain
        .iter()
        .map(|(id, oif, group)| {
            let mut devs: Vec<u32> = oif.iter().copied().collect();
            for g in group {
                if let Some((_, Some(o), _)) = plain.iter().find(|(i, _, _)| i == g) {
                    devs.push(*o);
                }
            }
            devs.sort_unstable();
            devs.dedup();
            (*id, devs)
        })
        .collect())
}

/// Put an interface into a bridge (`master` 0: out of it).
pub fn set_master(t: &mut dyn Transport, index: u32, master: u32) -> Result<(), Error> {
    let mut fixed = vec![AF_UNSPEC, 0, 0, 0];
    fixed.extend_from_slice(&(index as i32).to_ne_bytes());
    fixed.extend_from_slice(&[0u8; 8]);
    let mut w = AttrWriter::new();
    w.u32(libc::IFLA_MASTER, master);
    t.exchange(&req(libc::RTM_NEWLINK, NLM_F_ACK, &fixed, w.as_slice())).map(|_| ())
}

/// Delete a link (a bridge of ours).
pub fn del_link(t: &mut dyn Transport, index: u32) -> Result<(), Error> {
    let mut fixed = vec![AF_UNSPEC, 0, 0, 0];
    fixed.extend_from_slice(&(index as i32).to_ne_bytes());
    fixed.extend_from_slice(&[0u8; 8]);
    match t.exchange(&req(libc::RTM_DELLINK, NLM_F_ACK, &fixed, &[])) {
        Err(Error::Kernel { errno, .. }) if errno == libc::ENODEV => Ok(()),
        r => r.map(|_| ()),
    }
}

/// Bring an interface up or down.
pub fn set_link(t: &mut dyn Transport, index: u32, up: bool) -> Result<(), Error> {
    t.exchange(&set_link_request(index, up)).map(|_| ())
}

pub fn addr_request(add: bool, index: u32, a: &IfAddr) -> Vec<u8> {
    let (family, len, ip) = match a {
        IfAddr::V4 { addr, len } => (AF_INET, *len, IpAddr::V4(*addr)),
        IfAddr::V6 { addr, len } => (AF_INET6, *len, IpAddr::V6(*addr)),
    };
    // our own IPv6 router address skips duplicate address detection: a
    // tentative address cannot be bound, and dnsmasq binds it right away
    // (IFA_F_NODAD, if_addr.h)
    const IFA_F_NODAD: u8 = 0x02;
    let flags = if family == AF_INET6 { IFA_F_NODAD } else { 0 };
    let mut fixed = vec![family, len, flags, 0];
    fixed.extend_from_slice(&index.to_ne_bytes());
    let mut w = AttrWriter::new();
    w.bytes(libc::IFA_LOCAL, &ip_bytes(&ip)).bytes(libc::IFA_ADDRESS, &ip_bytes(&ip));
    if add {
        req(libc::RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &fixed, w.as_slice())
    } else {
        req(libc::RTM_DELADDR, NLM_F_ACK, &fixed, w.as_slice())
    }
}

/// Add an address (`EEXIST` is fine: it is there already).
pub fn add_addr(t: &mut dyn Transport, index: u32, a: &IfAddr) -> Result<(), Error> {
    match t.exchange(&addr_request(true, index, a)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EEXIST => Ok(()),
        r => r.map(|_| ()),
    }
}

/// Remove an address (`EADDRNOTAVAIL`/`ENODEV` are fine: it is gone).
pub fn del_addr(t: &mut dyn Transport, index: u32, a: &IfAddr) -> Result<(), Error> {
    match t.exchange(&addr_request(false, index, a)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EADDRNOTAVAIL || errno == libc::ENODEV => Ok(()),
        r => r.map(|_| ()),
    }
}

fn table_fixed(table: u32) -> (u8, Option<u32>) {
    if table < 256 { (table as u8, Some(table)) } else { (0, Some(table)) }
}

pub fn route_request(add: bool, r: &RouteSpec) -> Vec<u8> {
    let family = if r.v6 { AF_INET6 } else { AF_INET };
    let (tbl8, tbl32) = table_fixed(r.table);
    let scope = if r.gateway.is_some() { libc::RT_SCOPE_UNIVERSE } else { libc::RT_SCOPE_LINK };
    let dst_len = r.dst.map(|(_, l)| l).unwrap_or(0);
    let fixed = [family, dst_len, 0, 0, tbl8, r.protocol, scope, libc::RTN_UNICAST, 0, 0, 0, 0];
    let mut w = AttrWriter::new();
    if let Some((ip, _)) = &r.dst {
        w.bytes(libc::RTA_DST, &ip_bytes(ip));
    }
    if let Some(g) = &r.gateway {
        w.bytes(libc::RTA_GATEWAY, &ip_bytes(g));
    }
    w.u32(libc::RTA_OIF, r.oif);
    if r.metric > 0 {
        w.u32(libc::RTA_PRIORITY, r.metric);
    }
    if let Some(t) = tbl32 {
        w.u32(libc::RTA_TABLE, t);
    }
    if add {
        // replace: a route of ours with another gateway (a new lease) is
        // updated, never kept stale
        req(libc::RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | crate::msg::NLM_F_REPLACE, &fixed, w.as_slice())
    } else {
        req(libc::RTM_DELROUTE, NLM_F_ACK, &fixed, w.as_slice())
    }
}

pub fn add_route(t: &mut dyn Transport, r: &RouteSpec) -> Result<(), Error> {
    match t.exchange(&route_request(true, r)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EEXIST => Ok(()),
        x => x.map(|_| ()),
    }
}

pub fn del_route(t: &mut dyn Transport, r: &RouteSpec) -> Result<(), Error> {
    match t.exchange(&route_request(false, r)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::ESRCH || errno == libc::ENODEV => Ok(()),
        x => x.map(|_| ()),
    }
}

pub fn rule_request(add: bool, r: &Rule) -> Vec<u8> {
    let family = if r.v6 { AF_INET6 } else { AF_INET };
    let src_len = r.src.map(|(_, l)| l).unwrap_or(0);
    let (tbl8, _) = table_fixed(r.table);
    let fixed = [family, 0, src_len, 0, tbl8, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    let mut w = AttrWriter::new();
    if let Some((ip, _)) = &r.src {
        w.bytes(FRA_SRC, &ip_bytes(ip));
    }
    w.u32(FRA_PRIORITY, r.priority);
    w.u32(FRA_TABLE, r.table);
    if let Some(s) = r.suppress_prefixlen {
        w.u32(FRA_SUPPRESS_PREFIXLEN, s);
    }
    w.u8(FRA_PROTOCOL, r.protocol);
    if add {
        req(libc::RTM_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &fixed, w.as_slice())
    } else {
        req(libc::RTM_DELRULE, NLM_F_ACK, &fixed, w.as_slice())
    }
}

pub fn add_rule(t: &mut dyn Transport, r: &Rule) -> Result<(), Error> {
    match t.exchange(&rule_request(true, r)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::EEXIST => Ok(()),
        x => x.map(|_| ()),
    }
}

pub fn del_rule(t: &mut dyn Transport, r: &Rule) -> Result<(), Error> {
    match t.exchange(&rule_request(false, r)) {
        Err(Error::Kernel { errno, .. }) if errno == libc::ENOENT => Ok(()),
        x => x.map(|_| ()),
    }
}

fn prefix_text(p: &(IpAddr, u8)) -> String {
    format!("{}/{}", p.0, p.1)
}

/// The host's links, addresses and routes for planning (`managed`,
/// `foreign_forward_drop` and `dhcpcd_manager` are filled by the callers
/// that can ask D-Bus and nft).
pub fn host_state(t: &mut dyn Transport, wireless: &[(String, u32)]) -> Result<HostState, Error> {
    let links = links(t)?;
    let name_of = |i: u32| links.iter().find(|l| l.index == i).map(|l| l.name.clone());
    let mut h = HostState::default();
    for l in &links {
        h.links.push(HostLink {
            ifindex: l.index,
            name: l.name.clone(),
            up: l.up,
            phy: wireless.iter().find(|(n, _)| *n == l.name).map(|(_, p)| *p),
            bridge: l.kind.as_deref() == Some("bridge"),
            master: l.master.and_then(name_of),
            // the device a VLAN/macvlan/ipvlan rides on
            lower: l
                .link
                .filter(|_| matches!(l.kind.as_deref(), Some("vlan" | "macvlan" | "macvtap" | "ipvlan" | "ipvtap")))
                .and_then(name_of),
        });
    }
    for (i, a) in addrs(t)? {
        if let Some(ifname) = name_of(i) {
            h.addrs.push(HostAddr { ifname, addr: a });
        }
    }
    let routes = routes(t)?;
    // routes through nexthop objects name no device: ask for the objects
    // (only then, so that a host without them needs no extra dump)
    let nhs = if routes.iter().any(|r| r.nh_id.is_some()) { nexthops(t)? } else { vec![] };
    for r in routes {
        // a multipath route counts once per device of its next hops
        let nh_devs: Vec<u32> =
            r.nh_id.and_then(|id| nhs.iter().find(|(i, _)| *i == id)).map(|(_, d)| d.clone()).unwrap_or_default();
        let devs: Vec<Option<u32>> = if !r.nexthop_oifs.is_empty() {
            r.nexthop_oifs.iter().map(|i| Some(*i)).collect()
        } else if r.oif.is_none() && !nh_devs.is_empty() {
            nh_devs.iter().map(|i| Some(*i)).collect()
        } else {
            vec![r.oif]
        };
        for d in devs {
            h.routes.push(HostRoute {
                dst: r.dst.as_ref().filter(|(_, l)| *l > 0).map(prefix_text),
                gateway: r.gateway,
                dev: d.and_then(name_of),
                table: r.table,
                metric: r.metric,
                protocol: r.protocol,
                v6: r.v6,
            });
        }
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::Attrs;
    use crate::msg::{NLM_F_MULTI, NLMSG_DONE, NLMSG_ERROR, build, to_hex};
    use crate::transport::{Exchange, Recording, Replay};

    fn done() -> String {
        to_hex(&build(NLMSG_DONE, NLM_F_MULTI, 0, 0, &0i32.to_ne_bytes()))
    }

    fn ack() -> String {
        let mut p = 0i32.to_ne_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        to_hex(&build(NLMSG_ERROR, 0, 0, 0, &p))
    }

    fn link_msg(index: u32, name: &str, up: bool) -> String {
        let mut p = vec![AF_UNSPEC, 0, 1, 0];
        p.extend_from_slice(&(index as i32).to_ne_bytes());
        p.extend_from_slice(&(if up { 1u32 } else { 0 }).to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        let mut w = AttrWriter::new();
        w.string(libc::IFLA_IFNAME, name);
        p.extend_from_slice(w.as_slice());
        to_hex(&build(libc::RTM_NEWLINK, NLM_F_MULTI, 0, 0, &p))
    }

    fn addr_msg(index: u32, a: Ipv4Addr, len: u8) -> String {
        let mut p = vec![AF_INET, len, 0, 0];
        p.extend_from_slice(&index.to_ne_bytes());
        let mut w = AttrWriter::new();
        w.bytes(libc::IFA_ADDRESS, &a.octets()).bytes(libc::IFA_LOCAL, &a.octets());
        p.extend_from_slice(w.as_slice());
        to_hex(&build(libc::RTM_NEWADDR, NLM_F_MULTI, 0, 0, &p))
    }

    fn route_msg(v6: bool, gw: Option<Ipv4Addr>, oif: u32, metric: u32) -> String {
        let p = {
            let mut p = vec![if v6 { AF_INET6 } else { AF_INET }, 0, 0, 0, 254, 16, 0, libc::RTN_UNICAST, 0, 0, 0, 0];
            let mut w = AttrWriter::new();
            if let Some(g) = gw {
                w.bytes(libc::RTA_GATEWAY, &g.octets());
            }
            w.u32(libc::RTA_OIF, oif).u32(libc::RTA_PRIORITY, metric).u32(libc::RTA_TABLE, 254);
            p.extend_from_slice(w.as_slice());
            p
        };
        to_hex(&build(libc::RTM_NEWROUTE, NLM_F_MULTI, 0, 0, &p))
    }

    fn gre_link_msg(index: u32, name: &str, remote: Ipv4Addr, bound: u32) -> String {
        let mut p = vec![AF_UNSPEC, 0, 1, 0];
        p.extend_from_slice(&(index as i32).to_ne_bytes());
        p.extend_from_slice(&1u32.to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        let mut w = AttrWriter::new();
        w.string(libc::IFLA_IFNAME, name).u32(libc::IFLA_LINK, bound);
        w.nested(libc::IFLA_LINKINFO, |li| {
            li.string(libc::IFLA_INFO_KIND, "gre");
            li.nested(libc::IFLA_INFO_DATA, |d| {
                d.bytes(6, &[10, 0, 0, 1]).bytes(7, &remote.octets());
            });
        });
        p.extend_from_slice(w.as_slice());
        to_hex(&build(libc::RTM_NEWLINK, NLM_F_MULTI, 0, 0, &p))
    }

    /// Review 3 (B-M3): a VTI's remote is IFLA_VTI_REMOTE (5), not its okey
    /// (3); a link notification names its link.
    #[test]
    fn vti_remote_and_link_notifications() {
        let mut w = AttrWriter::new();
        w.nested(libc::IFLA_INFO_DATA, |d| {
            d.bytes(3, &[0, 0, 0, 42]).bytes(4, &[10, 0, 0, 1]).bytes(5, &[198, 51, 100, 9]);
        });
        let data = crate::attr::Attrs::new(w.as_slice()).next().unwrap().unwrap();
        assert_eq!(tunnel_remote("vti", &data), Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))));
        let m = crate::msg::parse(&crate::msg::from_hex(&link_msg(7, "axw0a1", true)).unwrap()).unwrap();
        assert_eq!(new_link_name(&m[0]).as_deref(), Some("axw0a1"));
    }

    /// Review 2 (N6): a tunnel's remote and bound device, a route lookup,
    /// and default routes through nexthop objects.
    #[test]
    fn tunnels_route_lookups_and_nexthop_objects() {
        // links: a gre tunnel to 198.51.100.7 bound to wlan0
        let links_req = to_hex(&req(libc::RTM_GETLINK, NLM_F_DUMP, &[0; 16], &[]));
        let mut t = Replay::new(&Recording {
            about: String::new(),
            exchanges: vec![Exchange {
                request: links_req.clone(),
                replies: vec![
                    link_msg(3, "wlan0", true),
                    gre_link_msg(9, "gre1", Ipv4Addr::new(198, 51, 100, 7), 3),
                    done(),
                ],
            }],
        })
        .unwrap();
        let l = links(&mut t).unwrap();
        assert_eq!(l[1].kind.as_deref(), Some("gre"));
        assert_eq!(l[1].remote, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))));
        assert_eq!(l[1].link, Some(3));

        // ip route get 198.51.100.7 mark 51820 -> oif 3
        let mut w = AttrWriter::new();
        w.bytes(libc::RTA_DST, &[198, 51, 100, 7]).u32(RTA_MARK, 51820);
        let get =
            to_hex(&req(libc::RTM_GETROUTE, NLM_F_ACK, &[AF_INET, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], w.as_slice()));
        let reply = {
            let mut p = vec![AF_INET, 32, 0, 0, 254, 2, 0, libc::RTN_UNICAST, 0, 0, 0, 0];
            let mut w = AttrWriter::new();
            w.bytes(libc::RTA_DST, &[198, 51, 100, 7]).u32(libc::RTA_OIF, 3);
            p.extend_from_slice(w.as_slice());
            to_hex(&build(libc::RTM_NEWROUTE, 0, 0, 0, &p))
        };
        let mut t = Replay::new(&Recording {
            about: String::new(),
            exchanges: vec![Exchange { request: get, replies: vec![reply, ack()] }],
        })
        .unwrap();
        assert_eq!(route_get(&mut t, "198.51.100.7".parse().unwrap(), Some(51820)).unwrap(), Some(3));

        // a default route through nexthop group 7 = {nh 5 (eth0), nh 6 (wlan0)}
        let nh_route = {
            let mut p = vec![AF_INET, 0, 0, 0, 254, 3, 0, libc::RTN_UNICAST, 0, 0, 0, 0];
            let mut w = AttrWriter::new();
            w.u32(RTA_NH_ID, 7).u32(libc::RTA_TABLE, 254);
            p.extend_from_slice(w.as_slice());
            to_hex(&build(libc::RTM_NEWROUTE, NLM_F_MULTI, 0, 0, &p))
        };
        let nh = |id: u32, oif: Option<u32>, group: &[u32]| {
            let mut p = vec![AF_INET, 0, 0, 0, 0, 0, 0, 0];
            let mut w = AttrWriter::new();
            w.u32(NHA_ID, id);
            if let Some(o) = oif {
                w.u32(NHA_OIF, o);
            }
            if !group.is_empty() {
                let g: Vec<u8> =
                    group.iter().flat_map(|i| [i.to_ne_bytes().to_vec(), vec![1, 0, 0, 0]].concat()).collect();
                w.bytes(NHA_GROUP, &g);
            }
            p.extend_from_slice(w.as_slice());
            to_hex(&build(RTM_NEWNEXTHOP, NLM_F_MULTI, 0, 0, &p))
        };
        let mut t = Replay::new(&Recording {
            about: String::new(),
            exchanges: vec![
                Exchange {
                    request: links_req,
                    replies: vec![link_msg(2, "eth0", true), link_msg(3, "wlan0", true), done()],
                },
                Exchange { request: to_hex(&req(libc::RTM_GETADDR, NLM_F_DUMP, &[0; 8], &[])), replies: vec![done()] },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![nh_route, done()],
                },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![done()],
                },
                Exchange {
                    request: to_hex(&req(RTM_GETNEXTHOP, NLM_F_DUMP, &[0; 8], &[])),
                    replies: vec![nh(5, Some(2), &[]), nh(6, Some(3), &[]), nh(7, None, &[5, 6]), done()],
                },
            ],
        })
        .unwrap();
        let h = host_state(&mut t, &[]).unwrap();
        let mut devs: Vec<String> = h.default_uplinks().iter().filter_map(|r| r.dev.clone()).collect();
        devs.sort();
        assert_eq!(devs, vec!["eth0", "wlan0"], "{:#?}", h.routes);
    }

    #[test]
    fn host_state_from_dumps() {
        let rec = Recording {
            about: String::new(),
            exchanges: vec![
                Exchange {
                    request: to_hex(&req(libc::RTM_GETLINK, NLM_F_DUMP, &[0; 16], &[])),
                    replies: vec![
                        link_msg(1, "lo", true),
                        link_msg(2, "eth0", true),
                        link_msg(3, "wlan0", false),
                        done(),
                    ],
                },
                Exchange {
                    request: to_hex(&req(libc::RTM_GETADDR, NLM_F_DUMP, &[0; 8], &[])),
                    replies: vec![addr_msg(2, Ipv4Addr::new(192, 168, 1, 20), 24), done()],
                },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![route_msg(false, Some(Ipv4Addr::new(192, 168, 1, 1)), 2, 100), done()],
                },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![done()],
                },
            ],
        };
        let mut t = Replay::new(&rec).unwrap();
        let h = host_state(&mut t, &[("wlan0".into(), 0)]).unwrap();
        assert_eq!(h.links.len(), 3);
        assert_eq!(h.link("wlan0").unwrap().phy, Some(0));
        assert!(!h.link("wlan0").unwrap().up);
        assert_eq!(h.subnets_on("eth0")[0].to_string(), "192.168.1.0/24");
        let d = h.default_uplinks();
        assert_eq!(d[0].dev.as_deref(), Some("eth0"));
        assert_eq!(d[0].metric, 100);
        assert_eq!(h.used_v4().len(), 1);
    }

    #[test]
    fn multipath_and_masters() {
        let mut p = vec![AF_INET, 0, 0, 0, 254, 3, 0, libc::RTN_UNICAST, 0, 0, 0, 0];
        let mut nh = Vec::new();
        for ifindex in [2i32, 3] {
            nh.extend_from_slice(&8u16.to_ne_bytes());
            nh.extend_from_slice(&[0, 0]);
            nh.extend_from_slice(&ifindex.to_ne_bytes());
        }
        let mut w = AttrWriter::new();
        w.bytes(libc::RTA_MULTIPATH, &nh).u32(libc::RTA_TABLE, 254);
        p.extend_from_slice(w.as_slice());
        let route = to_hex(&build(libc::RTM_NEWROUTE, NLM_F_MULTI, 0, 0, &p));
        let mut lp = vec![AF_UNSPEC, 0, 1, 0];
        lp.extend_from_slice(&5i32.to_ne_bytes());
        lp.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        let mut lw = AttrWriter::new();
        lw.string(libc::IFLA_IFNAME, "eth1").u32(libc::IFLA_MASTER, 4);
        lp.extend_from_slice(lw.as_slice());
        let mut bp = vec![AF_UNSPEC, 0, 1, 0];
        bp.extend_from_slice(&4i32.to_ne_bytes());
        bp.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        let mut bw = AttrWriter::new();
        bw.string(libc::IFLA_IFNAME, "br0").nested(libc::IFLA_LINKINFO, |n| {
            n.string(libc::IFLA_INFO_KIND, "bridge");
        });
        bp.extend_from_slice(bw.as_slice());
        let rec = Recording {
            about: String::new(),
            exchanges: vec![
                Exchange {
                    request: to_hex(&req(libc::RTM_GETLINK, NLM_F_DUMP, &[0; 16], &[])),
                    replies: vec![
                        link_msg(2, "eth0", true),
                        link_msg(3, "wlan0", true),
                        to_hex(&build(libc::RTM_NEWLINK, NLM_F_MULTI, 0, 0, &bp)),
                        to_hex(&build(libc::RTM_NEWLINK, NLM_F_MULTI, 0, 0, &lp)),
                        done(),
                    ],
                },
                Exchange { request: to_hex(&req(libc::RTM_GETADDR, NLM_F_DUMP, &[0; 8], &[])), replies: vec![done()] },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![route, done()],
                },
                Exchange {
                    request: to_hex(&req(
                        libc::RTM_GETROUTE,
                        NLM_F_DUMP,
                        &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &[],
                    )),
                    replies: vec![done()],
                },
            ],
        };
        let mut t = Replay::new(&rec).unwrap();
        let h = host_state(&mut t, &[]).unwrap();
        let devs: Vec<&str> = h.default_uplinks().iter().filter_map(|r| r.dev.as_deref()).collect();
        assert_eq!(devs, ["eth0", "wlan0"], "both next hops carry the default route");
        assert!(h.link("br0").unwrap().bridge);
        assert_eq!(h.link("eth1").unwrap().master.as_deref(), Some("br0"));
    }

    #[test]
    fn change_requests() {
        // a link up: ifinfomsg with IFF_UP in flags and change
        let m = crate::msg::parse(&set_link_request(7, true)).unwrap().remove(0);
        assert_eq!(m.ty, libc::RTM_NEWLINK);
        assert_eq!(m.flags & NLM_F_ACK, NLM_F_ACK);
        assert_eq!(&m.payload[4..8], &7i32.to_ne_bytes());
        assert_eq!(&m.payload[8..12], &1u32.to_ne_bytes());
        assert_eq!(&m.payload[12..16], &1u32.to_ne_bytes());
        // a route in table 31000 with our protocol: RTA_TABLE carries it
        let r = RouteSpec {
            v6: false,
            dst: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            oif: 5,
            table: 31000,
            metric: 0,
            protocol: 213,
        };
        let m = crate::msg::parse(&route_request(true, &r)).unwrap().remove(0);
        assert_eq!(m.payload[4], 0, "table > 255 goes into RTA_TABLE");
        assert_eq!(m.payload[5], 213);
        let attrs: Vec<_> = Attrs::new(&m.payload[12..]).map(|a| a.unwrap()).collect();
        assert!(attrs.iter().any(|a| a.kind == libc::RTA_TABLE && a.u32().unwrap() == 31000));
        assert!(attrs.iter().any(|a| a.kind == libc::RTA_GATEWAY && a.payload == [10, 0, 0, 1]));
        // a rule with suppress_prefixlength 0
        let rule = Rule {
            v6: false,
            priority: 31000,
            src: Some((IpAddr::V4(Ipv4Addr::new(10, 42, 1, 0)), 24)),
            table: 254,
            suppress_prefixlen: Some(0),
            protocol: 213,
        };
        let m = crate::msg::parse(&rule_request(true, &rule)).unwrap().remove(0);
        assert_eq!(m.payload[2], 24);
        assert_eq!(m.payload[7], FR_ACT_TO_TBL);
        let attrs: Vec<_> = Attrs::new(&m.payload[12..]).map(|a| a.unwrap()).collect();
        assert!(attrs.iter().any(|a| a.kind == FRA_SUPPRESS_PREFIXLEN && a.u32().unwrap() == 0));
        assert!(attrs.iter().any(|a| a.kind == FRA_PROTOCOL && a.u8().unwrap() == 213));
        // an address: both IFA_LOCAL and IFA_ADDRESS, create + exclusive
        let m = crate::msg::parse(&addr_request(true, 3, &IfAddr::V4 { addr: Ipv4Addr::new(10, 42, 1, 1), len: 24 }))
            .unwrap()
            .remove(0);
        assert_eq!(m.flags & (NLM_F_CREATE | NLM_F_EXCL), NLM_F_CREATE | NLM_F_EXCL);
        assert_eq!(m.payload[1], 24);
        assert_eq!(m.payload[2], 0, "IPv4: no flags");
        let v6 = IfAddr::V6 { addr: "fd00::1".parse().unwrap(), len: 64 };
        let m = crate::msg::parse(&addr_request(true, 3, &v6)).unwrap().remove(0);
        assert_eq!(m.payload[2], 0x02, "IPv6: no DAD");
    }

    #[test]
    fn idempotent_changes() {
        // EEXIST on add and EADDRNOTAVAIL on delete count as done
        let a = IfAddr::V4 { addr: Ipv4Addr::new(10, 42, 1, 1), len: 24 };
        let err = |e: i32, req: &[u8]| {
            let mut p = (-e).to_ne_bytes().to_vec();
            p.extend_from_slice(&req[..16]);
            to_hex(&build(NLMSG_ERROR, 0, 0, 0, &p))
        };
        let add = addr_request(true, 3, &a);
        let del = addr_request(false, 3, &a);
        let rec = Recording {
            about: String::new(),
            exchanges: vec![
                Exchange { request: to_hex(&add), replies: vec![err(libc::EEXIST, &add)] },
                Exchange { request: to_hex(&del), replies: vec![err(libc::EADDRNOTAVAIL, &del)] },
                Exchange { request: to_hex(&set_link_request(3, true)), replies: vec![ack()] },
            ],
        };
        let mut t = Replay::new(&rec).unwrap();
        add_addr(&mut t, 3, &a).unwrap();
        del_addr(&mut t, 3, &a).unwrap();
        set_link(&mut t, 3, true).unwrap();
    }
}
