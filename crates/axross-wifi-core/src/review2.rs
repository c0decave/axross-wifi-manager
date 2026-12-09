//! Regression tests for review 2's findings (the reviewer's repros, turned
//! around so that they hold the fix).

use std::net::IpAddr;

use serde_json::Value;

use crate::firewall::eval::{Packet, verdict};
use crate::firewall::{self, only_our_table};
use crate::fixtures::{PROFILE, caps3, host};
use crate::host::{HostAddr, HostRoute, HostState, Lease, connection_peers, lease_problem, utmp_peers};
use crate::net::{IfAddr, V4Net};
use crate::plan::{Level, Plan, plan};
use crate::profile::{Profile, Secrets};

fn secrets() -> Secrets {
    Secrets::from_toml(
        "guest-psk = \"guest passphrase 1\"\nlab-sae = \"lab sae password\"\nhome-psk = \"home network key\"\n",
    )
    .unwrap()
}

fn plan_of(p: &Profile, h: &HostState) -> Plan {
    plan(p, Some(&secrets()), &caps3(), h, &[])
}

fn file<'a>(pl: &'a Plan, unit: &str) -> &'a str {
    &pl.units.iter().find(|u| u.id == unit).unwrap_or_else(|| panic!("no {unit}")).files[0].content
}

/// R4 (N3a): a networkd client takes nothing from the untrusted network
/// but an address: no routes from options, no RAs, no gateway into main.
#[test]
fn r4_networkd_client_takes_no_routes() {
    let text = PROFILE.replace("zone = \"wan2\"\n", "zone = \"wan2\"\nclient = \"networkd\"\n");
    let p = Profile::from_toml(&text).unwrap();
    let pl = plan_of(&p, &host());
    let f = &pl.runtime_files.iter().find(|f| f.path.contains("00-axross-wifi-axw1s0")).expect("networkd file").content;
    for line in [
        "DHCP=ipv4\n",
        "IPv6AcceptRA=no\n",
        "LinkLocalAddressing=no\n",
        "UseRoutes=no\n",
        "UseGateway=no\n",
        "UseDNS=no\n",
        "UseNTP=no\n",
        "UseDomains=no\n",
    ] {
        assert!(f.contains(line), "{line:?} missing:\n{f}");
    }
    assert!(!f.contains("DHCP=yes"), "{f}");
    // the router comes from the lease into the policy table
    assert!(pl.routes.iter().any(|r| r.gateway == crate::plan::Gateway::FromLease), "{:#?}", pl.routes);
    assert_eq!(pl.dhcp_uplinks, vec!["axw1s0"]);
}

/// R5 (N5): every dnsmasq stays off loopback, so several start together.
#[test]
fn r5_dnsmasq_never_binds_loopback() {
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &host());
    let ds: Vec<&str> =
        pl.units.iter().filter(|u| u.id.starts_with("dnsmasq-")).map(|u| u.files[0].content.as_str()).collect();
    assert!(ds.len() >= 2, "two networks with DNS in the example");
    for d in ds {
        assert!(d.contains("except-interface=lo\n") && d.contains("bind-interfaces\n"), "{d}");
        assert!(d.contains("listen-address="), "{d}");
    }
}

/// N1: no router advertisement or redirect from our networks reaches the
/// host; neighbour discovery, router solicitations, echo and errors do.
#[test]
fn n1_no_router_advertisements_from_clients() {
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &host());
    let rs = &pl.nft;
    for i in ["axw0a0", "axw1s0"] {
        assert_eq!(verdict(rs, &Packet::icmp(i, "ff02::1", "nd-router-advert")), "drop", "{i}: RA");
        assert_eq!(verdict(rs, &Packet::icmp(i, "fe80::1", "nd-redirect")), "drop", "{i}: redirect");
        assert_eq!(verdict(rs, &Packet::icmp(i, "10.42.1.1", "redirect")), "drop", "{i}: v4 redirect");
        for ok in ["nd-neighbor-solicit", "nd-neighbor-advert", "echo-request", "packet-too-big"] {
            assert_eq!(verdict(rs, &Packet::icmp(i, "fe80::1", ok)), "accept", "{i}: {ok}");
        }
        assert_eq!(verdict(rs, &Packet::icmp(i, "10.42.1.1", "echo-request")), "accept");
    }
    assert_eq!(verdict(rs, &Packet::icmp("axw0a0", "ff02::2", "nd-router-solicit")), "accept", "dnsmasq answers RS");
    // the host's own interfaces are not ours to filter
    assert_eq!(verdict(rs, &Packet::icmp("eth0", "ff02::1", "nd-router-advert")), "accept");
}

/// N3b: a hostile lease (wide mask, router outside, over the host's
/// networks or a VPN endpoint) is refused; a normal one passes.
#[test]
fn n3b_hostile_leases() {
    let avoid: Vec<V4Net> = vec!["10.42.0.0/24".parse().unwrap(), "10.42.1.0/24".parse().unwrap()];
    let ep: Vec<IpAddr> = vec!["198.51.100.7".parse().unwrap()];
    let l = |a: &str, len: u8, r: Option<&str>| Lease {
        addr: a.parse().unwrap(),
        len,
        router: r.map(|r| r.parse().unwrap()),
    };
    assert_eq!(lease_problem(&l("192.168.77.50", 24, Some("192.168.77.1")), &avoid, &ep, &[]), None);
    assert_eq!(lease_problem(&l("172.20.4.9", 16, Some("172.20.0.1")), &avoid, &ep, &[]), None);
    let p = lease_problem(&l("1.2.3.4", 1, Some("1.2.3.1")), &avoid, &ep, &[]).expect("mask 128.0.0.0");
    assert!(p.contains("wider than /16"), "{p}");
    assert!(lease_problem(&l("172.16.0.9", 12, None), &avoid, &ep, &[]).is_some());
    assert!(
        lease_problem(&l("192.168.77.50", 24, Some("192.168.78.1")), &avoid, &ep, &[]).unwrap().contains("outside")
    );
    assert!(lease_problem(&l("10.42.1.77", 24, None), &avoid, &ep, &[]).unwrap().contains("overlaps"));
    assert!(lease_problem(&l("198.51.100.20", 24, None), &avoid, &ep, &[]).unwrap().contains("tunnel endpoint"));
    // the plan lists what to avoid: the host's eth0 LAN and our subnets,
    // not the uplink's own (a re-plan with a lease in must not refuse it)
    let mut h = host();
    h.addrs.push(HostAddr {
        ifname: "axw1s0".into(),
        addr: IfAddr::V4 { addr: "192.168.50.9".parse().unwrap(), len: 24 },
    });
    h.routes.push(HostRoute {
        dst: Some("192.168.50.0/24".into()),
        gateway: None,
        dev: Some("axw1s0".into()),
        table: 254,
        metric: 3000,
        protocol: 16,
        v6: false,
    });
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert!(pl.lease_avoid.contains(&"10.42.0.0/24".parse().unwrap()), "{:?}", pl.lease_avoid);
    assert!(pl.networks.iter().flat_map(|n| &n.v4).all(|(_, sn, _)| pl.lease_avoid.contains(sn)));
    assert!(!pl.lease_avoid.iter().any(|n| n.to_string() == "192.168.50.0/24"));
}

/// N6: sessions are found by the route to the peer (also a VPN's peer, a
/// connected UDP socket, a mosh login from utmp), and tunnels count with
/// their underlay, for sessions and for the uplink.
#[test]
fn n6_sessions_and_uplinks_follow_tunnels() {
    // 10.9.0.2:22 <- 10.9.0.1 over wg0; a QUIC socket to 203.0.113.9
    let tcp = "  sl local rem st\n   0: 0200090A:0016 0100090A:C738 01 0\n";
    let udp = "  sl local rem st\n   0: 0501A8C0:D431 097100CB:01BB 01 0\n   1: 00000000:0044 00000000:0000 07 0\n";
    let peers = connection_peers(&[tcp, "", udp, ""], &[]);
    assert_eq!(peers.len(), 2, "{peers:?}");
    let mut h = host();
    h.tunnel_underlays = vec![("wg0".into(), "wlan1".into())];
    let route = |ip: IpAddr| -> Option<String> {
        if ip.to_string().starts_with("10.9.") { Some("wg0".into()) } else { Some("eth0".into()) }
    };
    let peers: Vec<(Option<IpAddr>, IpAddr)> = peers.iter().map(|(l, r)| (Some(*l), *r)).collect();
    let s = crate::host::session_ifaces_routed(&peers, &h.addrs, route, &h);
    assert_eq!(s, vec!["eth0", "wg0", "wlan1"], "the SSH session over wg0 rides on wlan1");
    // the host's default route through the VPN: its underlay is the uplink
    h.routes = vec![HostRoute {
        dst: None,
        gateway: None,
        dev: Some("wg0".into()),
        table: 254,
        metric: 0,
        protocol: 3,
        v6: false,
    }];
    assert_eq!(h.uplink_ifaces(), vec!["wg0", "wlan1"]);
    let p = Profile::from_toml(PROFILE).unwrap();
    let pl = plan_of(&p, &h);
    assert!(
        pl.diags
            .iter()
            .any(|d| d.level == Level::Error && d.message.contains("wlan1 carries the host's default route")),
        "{:#?}",
        pl.diags
    );
}

/// N6: mosh (and sshd) logins from utmp.
#[test]
fn n6_utmp_logins() {
    let mut rec = vec![0u8; 384];
    rec[0..4].copy_from_slice(&7i32.to_ne_bytes());
    let host = b"192.0.2.44 via mosh [4242]";
    rec[76..76 + host.len()].copy_from_slice(host);
    let mut ssh = vec![0u8; 384];
    ssh[0..4].copy_from_slice(&7i32.to_ne_bytes());
    ssh[348..352].copy_from_slice(&[198, 51, 100, 3]);
    let mut dead = vec![0u8; 384];
    dead[0..4].copy_from_slice(&8i32.to_ne_bytes());
    dead[76..86].copy_from_slice(b"192.0.2.99");
    let all = [rec, ssh, dead].concat();
    assert_eq!(utmp_peers(&all), vec!["192.0.2.44".parse::<IpAddr>().unwrap(), "198.51.100.3".parse().unwrap()]);
}

/// N7: internet-only also keeps out of a Wi-Fi uplink's LAN, once the
/// helper puts the lease's subnet into the uplink set.
#[test]
fn n7_internet_only_excludes_the_station_uplinks_lan() {
    let mut p = Profile::from_toml(PROFILE).unwrap();
    // lab -> wan2 (the station) internet only
    for pol in p.policies.iter_mut().filter(|x| x.to == "wan2") {
        pol.action = crate::profile::Action::Internet;
    }
    let pl = plan_of(&p, &host());
    assert_eq!(pl.internet_uplinks, vec!["axw1s0", "eth0"]);
    let mut rs: Value = pl.nft.clone();
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "100.200.0.9")), "accept", "a public LAN, not known yet");
    // the lease came in: 100.200.0.0/16 (a public hotel LAN)
    let upd = firewall::uplink_sets_update(&["100.200.0.0/16".parse().unwrap()], &[], false);
    assert!(only_our_table(&upd), "{upd}");
    // (the evaluator has no flush: add the elements as the update does)
    rs["nftables"]
        .as_array_mut()
        .unwrap()
        .extend(upd["nftables"].as_array().unwrap().iter().filter(|c| c.get("add").is_some()).cloned());
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "100.200.0.9")), "drop");
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "198.51.100.7")), "accept");
    assert_eq!(firewall::has_uplink_sets(&rs), (true, false));
}

/// N8: another firewall's input chain is named with the exact fix.
#[test]
fn n8_foreign_input_drop_is_explained() {
    let mut h = host();
    h.foreign_input_drop = vec!["inet firewalld filter_INPUT".into(), "ip filter INPUT (ufw)".into()];
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    let w: Vec<&str> = pl.diags.iter().filter(|d| d.subject == "firewall").map(|d| d.message.as_str()).collect();
    assert!(w.iter().any(|m| m.contains("firewall-cmd --zone=trusted --change-interface=axw0a0")), "{w:#?}");
    assert!(w.iter().any(|m| m.contains("ufw allow in on axw0a0")), "{w:#?}");
}

/// Mutation (review 2): a NAT edge forwards IPv6 only with nat66.
#[test]
fn nat_edges_forward_ipv6_only_with_nat66() {
    let p = Profile::from_toml(PROFILE).unwrap();
    assert!(p.policies.iter().any(|x| x.to == "wan2" && x.action == crate::profile::Action::Nat));
    let rs = plan_of(&p, &host()).nft;
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "198.51.100.7")), "accept");
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "2001:db8:99::1")), "drop");
    let mut p = p;
    p.settings.nat66 = true;
    let rs = plan_of(&p, &host()).nft;
    assert_eq!(verdict(&rs, &Packet::fwd("axw0a1", "axw1s0", "2001:db8:99::1")), "accept");
}

/// Mutation (review 2): a wired port that is already in a bridge (or a
/// bond) is refused.
#[test]
fn a_port_in_another_bridge_is_refused() {
    let text = PROFILE.replace("zone = \"guest\"\n", "zone = \"wan\"\nbridge = \"eth1\"\n");
    let p = Profile::from_toml(&text).unwrap();
    let ok = plan_of(&p, &host());
    assert!(ok.bridges.iter().any(|b| b.port.as_deref() == Some("eth1")), "{:#?}", ok.diags);
    let mut h = host();
    h.links.iter_mut().find(|l| l.name == "eth1").unwrap().master = Some("bond0".into());
    let pl = plan_of(&p, &h);
    assert!(
        pl.diags.iter().any(|d| d.level == Level::Error && d.message.contains("already in the bridge bond0")),
        "{:#?}",
        pl.diags
    );
}

/// L-a: Wi-Fi clients of a bridged network cannot be the LAN's router or
/// DHCP server.
#[test]
fn bridged_clients_send_no_ra_and_no_dhcp_offers() {
    let text = PROFILE.replace("zone = \"guest\"\n", "zone = \"wan\"\nbridge = \"br0\"\n");
    let pl = plan_of(&Profile::from_toml(&text).unwrap(), &host());
    let t = pl.nft.to_string();
    assert!(firewall::has_bridge_table(&pl.nft));
    assert!(t.contains("nd-router-advert") && t.contains("\"sport\""), "{t}");
    let rules: Vec<&Value> = pl.nft["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c.pointer("/add/rule"))
        .filter(|r| r["family"] == "bridge")
        .collect();
    assert!(rules.iter().any(|r| r["chain"] == "input") && rules.iter().any(|r| r["chain"] == "forward"));
    assert!(only_our_table(&pl.nft));
}

/// L-b: with br_netfilter, the guards let frames bridged inside one of the
/// host's bridges pass.
#[test]
fn guards_spare_bridged_frames_with_br_netfilter() {
    let mut h = host();
    h.br_netfilter = true;
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert_eq!(pl.host_bridges, vec!["br0"]);
    let mut rs = pl.nft.clone();
    let ours = firewall::ours(&pl);
    rs["nftables"].as_array_mut().unwrap().extend(firewall::guard_rules(&[], true, &ours, &pl.host_bridges));
    assert_eq!(verdict(&rs, &Packet::fwd("br0", "br0", "fd00::7")), "accept", "a VM on br0");
    assert_eq!(verdict(&rs, &Packet::fwd("br0", "wg0", "fd00::7")), "drop", "routed: still guarded");
}

/// L-i: dhcpcd runs no hook script at all.
#[test]
fn dhcpcd_runs_no_hooks() {
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &host());
    let d = file(&pl, "dhcpcd-uplink");
    assert!(d.contains("script \"\"\n"), "{d}");
}
