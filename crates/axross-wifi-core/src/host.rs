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
    /// A Linux bridge (`/sys/class/net/NAME/bridge` exists).
    #[serde(default)]
    pub bridge: bool,
    /// The bridge (or bond) this interface is a port of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master: Option<String>,
    /// The device a VLAN, macvlan or ipvlan rides on (`IFLA_LINK`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower: Option<String>,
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
            Manager::Process(p) => crate::text::tr("label.manager.process", &[("name", crate::text::arg(p))]).text,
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
    /// Interfaces that carry a connection from another machine to this one
    /// right now (an SSH session): taking them over would cut it.
    #[serde(default)]
    pub session_ifaces: Vec<String>,
    /// br_netfilter is loaded and bridged IPv4 goes through the IP hooks.
    #[serde(default)]
    pub br_netfilter: bool,
    /// Base chains of other tables that drop or reject on the input hook
    /// (firewalld's `filter_INPUT`, ufw's `INPUT` policy): they also drop
    /// DHCP and DNS from our clients.
    #[serde(default)]
    pub foreign_input_drop: Vec<String>,
    /// Tunnels and the interface their packets really leave through
    /// (WireGuard's peers, ipip/gre/vxlan remotes, routed): taking the
    /// underlay cuts the tunnel.
    #[serde(default)]
    pub tunnel_underlays: Vec<(String, String)>,
    /// The tunnels' remote endpoints (a DHCP lease must never cover one).
    #[serde(default)]
    pub tunnel_endpoints: Vec<IpAddr>,
    /// The host's DNS servers (resolv.conf, systemd-resolved's upstream
    /// list): a lease must never cover one either.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// A system dhcpcd manager is told to leave `axw*` alone
    /// (`denyinterfaces axw*`, or an `allowinterfaces` without them, in
    /// /etc/dhcpcd.conf).
    #[serde(default)]
    pub dhcpcd_denies_axw: bool,
    /// Programs the helper needs that are not installed (only the helper
    /// fills this).
    #[serde(default)]
    pub missing_programs: Vec<String>,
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

    /// Interfaces with everything they ride on (transitively): a tunnel's
    /// underlay, a bond's or bridge's ports, a VLAN's (macvlan's, ipvlan's)
    /// lower device. Taking any of those cuts the interface.
    pub fn with_underlays(&self, names: &[String]) -> Vec<String> {
        let mut out: Vec<String> = names.to_vec();
        let mut i = 0;
        while i < out.len() {
            let n = out[i].clone();
            let mut more: Vec<String> =
                self.tunnel_underlays.iter().filter(|(t, _)| *t == n).map(|(_, u)| u.clone()).collect();
            more.extend(self.links.iter().filter(|l| l.master.as_deref() == Some(n.as_str())).map(|l| l.name.clone()));
            more.extend(self.links.iter().filter(|l| l.name == n).filter_map(|l| l.lower.clone()));
            for u in more {
                if !out.contains(&u) {
                    out.push(u);
                }
            }
            i += 1;
        }
        out.sort();
        out.dedup();
        out
    }

    /// The interfaces the host's internet connection depends on: those of
    /// the main table's default routes, and the underlays of tunnels among
    /// them (a VPN's default route rides on the Wi-Fi card).
    pub fn uplink_ifaces(&self) -> Vec<String> {
        let devs: Vec<String> = self.default_uplinks().iter().filter_map(|r| r.dev.clone()).collect();
        self.with_underlays(&devs)
    }

    /// When the sessions cannot be read: every addressed interface of the
    /// host's (not ours, not lo) counts as carrying one (fail closed).
    pub fn all_addressed(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .addrs
            .iter()
            .map(|a| a.ifname.clone())
            .filter(|n| n != "lo" && !crate::net::is_own_ifname(n))
            .collect();
        v.sort();
        v.dedup();
        self.with_underlays(&v)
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

fn proc_v4(hex: &str) -> Option<IpAddr> {
    // the kernel prints the address in host byte order (little endian)
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(IpAddr::V4(std::net::Ipv4Addr::from(n.swap_bytes())))
}

fn proc_v6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for w in 0..4 {
        let n = u32::from_str_radix(&hex[w * 8..w * 8 + 8], 16).ok()?;
        b[w * 4..w * 4 + 4].copy_from_slice(&n.to_le_bytes());
    }
    let a = std::net::Ipv6Addr::from(b);
    Some(match a.to_ipv4_mapped() {
        Some(m) => IpAddr::V4(m),
        None => IpAddr::V6(a),
    })
}

/// The peers of this host's live connections: established TCP sockets and
/// connected UDP sockets (QUIC, a VPN client's socket, DNS-over-UDP to a
/// fixed server), from `/proc/net/{tcp,tcp6,udp,udp6}`; (local, remote),
/// without loopback and without the host's own addresses as peers.
pub fn connection_peers(tables: &[&str], own: &[IpAddr]) -> Vec<(IpAddr, IpAddr)> {
    let mut out = Vec::new();
    for text in tables {
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            // st 01: TCP_ESTABLISHED (for UDP: connected)
            if f.len() < 4 || f[3] != "01" {
                continue;
            }
            let (Some((la, _)), Some((ra, _))) = (f[1].split_once(':'), f[2].split_once(':')) else { continue };
            let parse = if la.len() == 32 { proc_v6 } else { proc_v4 };
            let (Some(local), Some(remote)) = (parse(la), parse(ra)) else { continue };
            if remote.is_loopback() || remote.is_unspecified() || local.is_loopback() || own.contains(&remote) {
                continue;
            }
            if !out.contains(&(local, remote)) {
                out.push((local, remote));
            }
        }
    }
    out
}

/// The remote addresses of the logins in a utmp file (`/run/utmp`): sshd
/// and mosh-server write them (mosh's UDP socket is not connected, so the
/// socket tables do not show it). glibc's x86-64/aarch64 layout: 384 bytes
/// per record, `ut_type` at 0 (7 = USER_PROCESS), `ut_host` at 76 (256
/// bytes, "1.2.3.4" or "1.2.3.4 via mosh [123]"), `ut_addr_v6` at 348.
pub fn utmp_peers(data: &[u8]) -> Vec<IpAddr> {
    const REC: usize = 384;
    let mut out = Vec::new();
    for r in data.as_chunks::<REC>().0 {
        // ut_type is a short
        if i16::from_ne_bytes([r[0], r[1]]) != 7 {
            continue;
        }
        let host = &r[76..76 + 256];
        let host =
            String::from_utf8_lossy(&host[..host.iter().position(|b| *b == 0).unwrap_or(host.len())]).to_string();
        let first = host.split_whitespace().next().unwrap_or("");
        let ip = first.parse::<IpAddr>().ok().or_else(|| {
            let a = &r[348..364];
            if a.iter().all(|b| *b == 0) {
                None
            } else if a[4..].iter().all(|b| *b == 0) {
                Some(IpAddr::V4(std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3])))
            } else {
                let b: [u8; 16] = a.try_into().ok()?;
                Some(IpAddr::V6(std::net::Ipv6Addr::from(b)))
            }
        });
        if let Some(ip) = ip
            && !ip.is_loopback()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

/// The interfaces that carry a session: for every peer, the interface the
/// route to it leaves through (`route`: the kernel's answer, `RTM_GETROUTE`),
/// else the interface of the local address; then the underlays of tunnels
/// among them.
pub fn session_ifaces_routed(
    peers: &[(Option<IpAddr>, IpAddr)],
    addrs: &[HostAddr],
    mut route: impl FnMut(IpAddr) -> Option<String>,
    host: &HostState,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (local, remote) in peers {
        let by_route = route(*remote);
        let by_local = local.and_then(|l| {
            addrs
                .iter()
                .find(|a| match a.addr {
                    IfAddr::V4 { addr, .. } => IpAddr::V4(addr) == l,
                    IfAddr::V6 { addr, .. } => IpAddr::V6(addr) == l,
                })
                .map(|a| a.ifname.clone())
        });
        for n in [by_route, by_local].into_iter().flatten() {
            if n != "lo" && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    host.with_underlays(&out)
}

/// A DHCP lease of a Wi-Fi uplink, as its client reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub addr: std::net::Ipv4Addr,
    pub len: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<std::net::Ipv4Addr>,
}

impl Lease {
    pub fn net(&self) -> V4Net {
        V4Net::containing(self.addr, self.len)
    }
}

/// What makes a lease from an untrusted network dangerous: its subnet
/// becomes a route in the main table, so a wide mask (LocalNet/TunnelCrack:
/// `128.0.0.0` gives 0.0.0.0/1) or a subnet over the host's other networks,
/// ours, or a VPN's endpoint would steer the host's traffic to the hotspot.
/// `avoid`: the host's other networks and ours; `endpoints`: tunnel
/// endpoints.
/// The rule: no lease may steer traffic for addresses that are not on its
/// own link. A private (or CGNAT) subnet may be up to a /16, public space
/// only up to a /24 (a hotspot handing out `8.8.4.200/16` would pull
/// 8.8.0.0/16, a DNS service, past a VPN); never over the host's other
/// networks or ours, a tunnel endpoint or a DNS server the host uses.
pub fn lease_problem(l: &Lease, avoid: &[V4Net], endpoints: &[IpAddr], dns: &[IpAddr]) -> Option<String> {
    let net = l.net();
    if !(16..=30).contains(&l.len) {
        return Some(format!(
            "the lease's subnet {net} is wider than /16 (or a /31-/32): it would take over other routes"
        ));
    }
    let private = crate::net::PRIVATE_V4.iter().any(|p| p.len <= net.len && p.contains(net.addr));
    if !private && net.len < 24 {
        return Some(format!(
            "the lease's subnet {net} is public address space wider than /24: it would pull other people's addresses onto this network"
        ));
    }
    if let Some(r) = l.router
        && !net.contains(r)
    {
        return Some(format!("the lease's router {r} is outside its subnet {net}"));
    }
    if let Some(o) = avoid.iter().find(|o| o.overlaps(&net)) {
        return Some(format!("the lease's subnet {net} overlaps {o}, which is in use on this host"));
    }
    if let Some(e) = endpoints.iter().find(|e| matches!(e, IpAddr::V4(a) if net.contains(*a))) {
        return Some(format!(
            "the lease's subnet {net} covers the tunnel endpoint {e}: the VPN would leak to this network"
        ));
    }
    if let Some(d) = dns.iter().find(|e| matches!(e, IpAddr::V4(a) if net.contains(*a))) {
        return Some(format!(
            "the lease's subnet {net} covers the DNS server {d}: name lookups would go to this network"
        ));
    }
    None
}

/// The name servers of a resolv.conf (not the local stubs).
pub fn resolv_conf_servers(text: &str) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|r| r.split_whitespace().next())
        .filter_map(|a| a.split('%').next().and_then(|a| a.parse().ok()))
        .filter(|a: &IpAddr| !a.is_loopback() && !a.is_unspecified())
        .collect();
    v.dedup();
    v
}

/// A dhcpcd process, known by its program (`/proc/PID/exe`, `comm`) as
/// much as by its title: dhcpcd 9+ rewrites the title (`dhcpcd: [manager]
/// [ip4] [ip6]`, `dhcpcd: [privileged proxy]`, `dhcpcd: wlan0 [ip4]`), an
/// older one keeps its argv (then a manager has no interface argument).
/// `None` for another program; else the interfaces it runs on, empty for a
/// manager of all of them.
pub fn dhcpcd_process(exe: &str, comm: &str, argv: &[String], interfaces: &[String]) -> Option<Vec<String>> {
    let base = |a: &str| a.rsplit('/').next().unwrap_or("").to_string();
    let title = argv.first().is_some_and(|a| a.starts_with("dhcpcd:"));
    let is_dhcpcd = base(exe) == "dhcpcd"
        || comm.trim() == "dhcpcd"
        || title
        || argv.first().is_some_and(|a| base(a.split_whitespace().next().unwrap_or("")) == "dhcpcd");
    if !is_dhcpcd {
        return None;
    }
    let words: Vec<String> = argv.iter().flat_map(|a| a.split_whitespace().map(str::to_string)).collect();
    if words.iter().any(|w| ["[manager]", "[master]", "-M", "--manager", "--master"].contains(&w.as_str())) {
        return Some(Vec::new());
    }
    let ifs: Vec<String> = words.iter().filter(|w| interfaces.contains(w)).cloned().collect();
    // a privilege-separation helper ("[privileged proxy]", "[network
    // proxy]", "[control proxy]") of some dhcpcd: not a manager by itself
    if title
        && words.iter().any(|w| w.starts_with("proxy]") || w == "[privileged" || w == "[network" || w == "[control")
    {
        return Some(if ifs.is_empty() { vec!["-".into()] } else { ifs });
    }
    // an old-style dhcpcd without an interface argument manages all of them
    Some(ifs)
}

/// Whether a dhcpcd.conf keeps dhcpcd off our interfaces: a
/// `denyinterfaces` pattern that matches every `axw*` name we make, or an
/// `allowinterfaces` list none of whose patterns matches them.
pub fn dhcpcd_conf_denies_axw(text: &str) -> bool {
    // dhcpcd uses fnmatch(3); *, ? and plain characters suffice here
    fn glob(p: &[char], s: &[char]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some('*') => (0..=s.len()).any(|i| glob(&p[1..], &s[i..])),
            Some('?') => !s.is_empty() && glob(&p[1..], &s[1..]),
            Some(c) => s.first() == Some(c) && glob(&p[1..], &s[1..]),
        }
    }
    let m = |p: &str, s: &str| glob(&p.chars().collect::<Vec<_>>(), &s.chars().collect::<Vec<_>>());
    let ours = ["axw0a0", "axw1s0", "axw0m0", "axw0i0", "axwbr0", "axwscan0"];
    let mut allow: Option<Vec<String>> = None;
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        let mut w = l.split_whitespace();
        match w.next() {
            Some("denyinterfaces") => {
                let pats: Vec<&str> = w.flat_map(|x| x.split(',')).filter(|x| !x.is_empty()).collect();
                if ours.iter().all(|o| pats.iter().any(|p| m(p, o))) {
                    return true;
                }
            }
            Some("allowinterfaces") => {
                allow.get_or_insert_with(Vec::new).extend(w.flat_map(|x| x.split(',')).map(str::to_string));
            }
            _ => {}
        }
    }
    allow.is_some_and(|a| ours.iter().all(|o| !a.iter().any(|p| m(p, o))))
}

/// The interfaces that carry a TCP connection from another machine to this
/// one right now (an SSH session, a remote desktop), from the text of
/// `/proc/net/tcp` and `/proc/net/tcp6`: an established socket whose local
/// address is on one of the host's interfaces and whose peer is not the
/// host itself.
pub fn session_ifaces(tcp: &str, tcp6: &str, addrs: &[HostAddr]) -> Vec<String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    fn v4(hex: &str) -> Option<IpAddr> {
        // the kernel prints the address in host byte order (little endian)
        let n = u32::from_str_radix(hex, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(n.swap_bytes())))
    }
    fn v6(hex: &str) -> Option<IpAddr> {
        if hex.len() != 32 {
            return None;
        }
        let mut b = [0u8; 16];
        for w in 0..4 {
            let n = u32::from_str_radix(&hex[w * 8..w * 8 + 8], 16).ok()?;
            b[w * 4..w * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        let a = Ipv6Addr::from(b);
        Some(match a.to_ipv4_mapped() {
            Some(m) => IpAddr::V4(m),
            None => IpAddr::V6(a),
        })
    }
    let own: Vec<IpAddr> = addrs
        .iter()
        .map(|a| match a.addr {
            IfAddr::V4 { addr, .. } => IpAddr::V4(addr),
            IfAddr::V6 { addr, .. } => IpAddr::V6(addr),
        })
        .collect();
    let mut out = Vec::new();
    for (text, parse) in [(tcp, v4 as fn(&str) -> Option<IpAddr>), (tcp6, v6 as fn(&str) -> Option<IpAddr>)] {
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || f[3] != "01" {
                continue;
            }
            let (Some((la, _)), Some((ra, _))) = (f[1].split_once(':'), f[2].split_once(':')) else { continue };
            let (Some(local), Some(remote)) = (parse(la), parse(ra)) else { continue };
            if remote.is_loopback() || local.is_loopback() || own.contains(&remote) {
                continue;
            }
            for a in addrs {
                let ip = match a.addr {
                    IfAddr::V4 { addr, .. } => IpAddr::V4(addr),
                    IfAddr::V6 { addr, .. } => IpAddr::V6(addr),
                };
                if ip == local && !out.contains(&a.ifname) {
                    out.push(a.ifname.clone());
                }
            }
        }
    }
    out.sort();
    out
}

/// The package that brings a program, by distribution family.
pub fn package_hint(program: &str) -> String {
    use crate::text::{arg, tr};
    let either = |deb: &str, rpm: &str| tr("host.package.either", &[("deb", arg(deb)), ("rpm", arg(rpm))]).text;
    match program {
        "hostapd" => "hostapd".into(),
        "wpa_supplicant" => either("wpasupplicant", "wpa_supplicant"),
        "dnsmasq" => either("dnsmasq-base", "dnsmasq"),
        "dhcpcd" => either("dhcpcd-base", "dhcpcd"),
        "nft" => "nftables".into(),
        "iw" => "iw".into(),
        "udevadm" => "udev (systemd)".into(),
        _ => tr("host.package.its_own", &[]).text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_from_proc() {
        // 192.168.1.20:22 <- 192.168.1.50:51000 established on wlan0;
        // 127.0.0.1 and a listening socket are not sessions
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 1401A8C0:0016 3201A8C0:C738 01 00000000:00000000 02:000A7B2E 00000000     0        0 1 1\n   1: 0100007F:1F90 0100007F:D3B4 01 00000000:00000000 00:00000000 00000000  1000        0 2 1\n   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1\n";
        // [2001:db8::5]:22 <- [2001:db8::9] on eth0
        let tcp6 = "  sl  local_address                         remote_address                        st\n   0: B80D0120000000000000000005000000:0016 B80D0120000000000000000009000000:D000 01 0\n";
        let addrs = vec![
            HostAddr { ifname: "wlan0".into(), addr: IfAddr::V4 { addr: "192.168.1.20".parse().unwrap(), len: 24 } },
            HostAddr { ifname: "eth0".into(), addr: IfAddr::V6 { addr: "2001:db8::5".parse().unwrap(), len: 64 } },
            HostAddr { ifname: "lo".into(), addr: IfAddr::V4 { addr: "127.0.0.1".parse().unwrap(), len: 8 } },
        ];
        assert_eq!(session_ifaces(tcp, tcp6, &addrs), vec!["eth0", "wlan0"]);
        assert!(session_ifaces("header\n", "", &addrs).is_empty());
    }
}
