//! Which interface a session or a tunnel really depends on
//! (docs/DESIGN.md § 3.6): the route to each peer (`RTM_GETROUTE`), and for
//! every tunnel the route to its remote end (WireGuard's peers over the
//! `wireguard` generic netlink family, the remote of ipip/gre/vxlan/geneve
//! from the link's data, the device a tunnel is bound to).

use std::net::IpAddr;

use axross_wifi_core::host::HostState;

use crate::Error;
use crate::attr::{AttrWriter, Attrs};
use crate::msg::{self, NLM_F_DUMP, NLM_F_REQUEST};
use crate::rtnl;
use crate::transport::Transport;

/// `include/uapi/linux/wireguard.h`.
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_GENL_VERSION: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_ENDPOINT: u16 = 4;

/// A `struct sockaddr_in`/`sockaddr_in6`'s address.
pub fn sockaddr_ip(b: &[u8]) -> Option<IpAddr> {
    let family = u16::from_ne_bytes([*b.first()?, *b.get(1)?]);
    match family as i32 {
        libc::AF_INET if b.len() >= 8 => Some(IpAddr::V4(std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]))),
        libc::AF_INET6 if b.len() >= 24 => {
            let a: [u8; 16] = b[8..24].try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// One `WG_CMD_GET_DEVICE` reply's fwmark and peer endpoints.
pub fn parse_wg_device(attrs: &[u8]) -> Result<(Option<u32>, Vec<IpAddr>), Error> {
    let (mut mark, mut eps) = (None, Vec::new());
    for a in Attrs::new(attrs) {
        let a = a?;
        match a.kind {
            WGDEVICE_A_FWMARK => mark = Some(a.u32()?).filter(|m| *m != 0),
            WGDEVICE_A_PEERS => {
                for peer in a.nested() {
                    for x in peer?.nested() {
                        let x = x?;
                        if x.kind == WGPEER_A_ENDPOINT
                            && let Some(ip) = sockaddr_ip(x.payload)
                            && !ip.is_unspecified()
                        {
                            eps.push(ip);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok((mark, eps))
}

/// A WireGuard device's fwmark and peer endpoints (needs CAP_NET_ADMIN:
/// the helper has it, the unprivileged client gets `Err`).
pub fn wg_endpoints(genl: &mut dyn Transport, family: u16, ifname: &str) -> Result<(Option<u32>, Vec<IpAddr>), Error> {
    let mut w = AttrWriter::new();
    w.string(WGDEVICE_A_IFNAME, ifname);
    let req = msg::build(
        family,
        NLM_F_REQUEST | NLM_F_DUMP,
        0,
        0,
        &msg::genl_payload(WG_CMD_GET_DEVICE, WG_GENL_VERSION, w.as_slice()),
    );
    let (mut mark, mut eps) = (None, Vec::new());
    for m in crate::transport::dump(genl, &req)? {
        let (_, attrs) = m.genl()?;
        let (mk, e) = parse_wg_device(attrs)?;
        mark = mark.or(mk);
        eps.extend(e);
    }
    Ok((mark, eps))
}

/// Fill `tunnel_underlays`, `tunnel_endpoints` and `session_ifaces` of a
/// host state: `peers` are the live connections' (local, remote) addresses
/// (`axross_wifi_core::host::connection_peers`, utmp logins without a
/// local address). `genl`: for WireGuard (optional).
pub fn sessions_and_tunnels(
    route: &mut dyn Transport,
    mut genl: Option<&mut dyn Transport>,
    h: &mut HostState,
    peers: &[(Option<IpAddr>, IpAddr)],
) -> Result<(), Error> {
    let links = rtnl::links(route)?;
    let name_of = |i: u32| links.iter().find(|l| l.index == i).map(|l| l.name.clone());
    let wg_family = genl.as_deref_mut().and_then(|g| crate::genl::family_id(g, "wireguard").ok());
    let mut underlays: Vec<(String, String)> = Vec::new();
    let mut endpoints: Vec<IpAddr> = Vec::new();
    for l in &links {
        let mut remotes: Vec<(IpAddr, Option<u32>)> = Vec::new();
        if l.kind.as_deref() == Some("wireguard")
            && let (Some(g), Some(fam)) = (genl.as_deref_mut(), wg_family)
            && let Ok((mark, eps)) = wg_endpoints(g, fam, &l.name)
        {
            remotes.extend(eps.into_iter().map(|e| (e, mark)));
        }
        if let Some(r) = l.remote {
            remotes.push((r, None));
        }
        for (r, mark) in remotes {
            endpoints.push(r);
            if let Ok(Some(oif)) = rtnl::route_get(route, r, mark)
                && oif != l.index
                && let Some(u) = name_of(oif)
            {
                underlays.push((l.name.clone(), u));
            }
        }
        if l.remote.is_some()
            && let Some(u) = l.link.and_then(name_of)
        {
            underlays.push((l.name.clone(), u));
        }
    }
    underlays.sort();
    underlays.dedup();
    endpoints.sort();
    endpoints.dedup();
    h.tunnel_underlays = underlays;
    h.tunnel_endpoints = endpoints;
    let addrs = h.addrs.clone();
    let snapshot = h.clone();
    h.session_ifaces = axross_wifi_core::host::session_ifaces_routed(
        peers,
        &addrs,
        |ip| rtnl::route_get(route, ip, None).ok().flatten().and_then(name_of),
        &snapshot,
    );
    Ok(())
}

/// The live connections' and logins' peers (/proc/net, utmp).
pub fn session_peers(h: &HostState) -> Vec<(Option<std::net::IpAddr>, std::net::IpAddr)> {
    use axross_wifi_core::net::IfAddr;
    let own: Vec<std::net::IpAddr> = h
        .addrs
        .iter()
        .map(|a| match a.addr {
            IfAddr::V4 { addr, .. } => std::net::IpAddr::V4(addr),
            IfAddr::V6 { addr, .. } => std::net::IpAddr::V6(addr),
        })
        .collect();
    let t: Vec<String> = ["tcp", "tcp6", "udp", "udp6"]
        .iter()
        .map(|f| std::fs::read_to_string(format!("/proc/net/{f}")).unwrap_or_default())
        .collect();
    let refs: Vec<&str> = t.iter().map(String::as_str).collect();
    let mut peers: Vec<(Option<std::net::IpAddr>, std::net::IpAddr)> =
        axross_wifi_core::host::connection_peers(&refs, &own).into_iter().map(|(l, r)| (Some(l), r)).collect();
    for f in ["/run/utmp", "/var/run/utmp"] {
        if let Ok(b) = std::fs::read(f) {
            for ip in axross_wifi_core::host::utmp_peers(&b) {
                if !own.contains(&ip) && !peers.iter().any(|(_, r)| *r == ip) {
                    peers.push((None, ip));
                }
            }
            break;
        }
    }
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_device_replies() {
        let mut w = AttrWriter::new();
        w.string(WGDEVICE_A_IFNAME, "wg0").u32(WGDEVICE_A_FWMARK, 51820);
        w.nested(WGDEVICE_A_PEERS, |ps| {
            ps.nested(0, |p| {
                let mut sa = vec![0u8; 16];
                sa[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                sa[2..4].copy_from_slice(&51820u16.to_be_bytes());
                sa[4..8].copy_from_slice(&[198, 51, 100, 7]);
                p.bytes(WGPEER_A_ENDPOINT, &sa);
            });
            ps.nested(1, |p| {
                let mut sa = vec![0u8; 28];
                sa[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                sa[8..24].copy_from_slice(&"2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
                p.bytes(WGPEER_A_ENDPOINT, &sa);
            });
            // a peer without an endpoint yet
            ps.nested(2, |p| {
                p.bytes(1, &[0u8; 32]);
            });
        });
        let (mark, eps) = parse_wg_device(w.as_slice()).unwrap();
        assert_eq!(mark, Some(51820));
        assert_eq!(eps, vec!["198.51.100.7".parse::<IpAddr>().unwrap(), "2001:db8::7".parse().unwrap()]);
        // truncated input fails cleanly
        let b = w.finish();
        for cut in 0..b.len() {
            let _ = parse_wg_device(&b[..cut]);
        }
    }
}
