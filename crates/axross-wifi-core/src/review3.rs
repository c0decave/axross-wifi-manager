//! Regression tests for review 3's findings (the reviewer's repros in
//! `rev3_core.rs`, turned around so that they hold the fix).

use std::net::IpAddr;

use crate::fixtures::{self, PROFILE, caps3, host};
use crate::host::{
    HostAddr, HostLink, HostRoute, HostState, Lease, dhcpcd_conf_denies_axw, dhcpcd_process, lease_problem,
    resolv_conf_servers,
};
use crate::net::IfAddr;
use crate::plan::{Level, Plan, plan};
use crate::profile::{Profile, Secrets};

fn secrets() -> Secrets {
    let mut s = fixtures::secrets();
    s.0.insert("lab-sae".into(), "lab sae password".into());
    s
}

fn plan_of(p: &Profile, h: &HostState) -> Plan {
    plan(p, Some(&secrets()), &caps3(), h, &[])
}

/// F5: an up wired port has a link-local address; that does not count as
/// "has addresses" (a global or private one still does).
#[test]
fn f5_a_port_with_only_link_local_can_be_bridged() {
    let text = PROFILE.replace("zone = \"guest\"\n", "zone = \"wan\"\nbridge = \"eth1\"\n");
    let p = Profile::from_toml(&text).unwrap();
    let mut h = host();
    h.links.iter_mut().find(|l| l.name == "eth1").unwrap().up = true;
    h.addrs.push(HostAddr { ifname: "eth1".into(), addr: IfAddr::V6 { addr: "fe80::1".parse().unwrap(), len: 64 } });
    h.addrs
        .push(HostAddr { ifname: "eth1".into(), addr: IfAddr::V4 { addr: "169.254.3.4".parse().unwrap(), len: 16 } });
    let pl = plan_of(&p, &h);
    let e: Vec<String> = pl.errors().map(|d| d.message.clone()).collect();
    assert!(!e.iter().any(|m| m.contains("eth1 has addresses")), "{e:?}");
    assert!(pl.bridges.iter().any(|b| b.port.as_deref() == Some("eth1")));
    h.addrs
        .push(HostAddr { ifname: "eth1".into(), addr: IfAddr::V6 { addr: "2001:db8::4".parse().unwrap(), len: 64 } });
    let pl = plan_of(&p, &h);
    assert!(pl.errors().any(|d| d.message.contains("eth1 has addresses")));
}

/// F3: public space wider than /24 and leases over the host's DNS servers
/// are refused; private /16s and public /24s still pass.
#[test]
fn f3_public_wide_leases_and_dns_servers_are_refused() {
    let l = |a: &str, len: u8, r: &str| Lease { addr: a.parse().unwrap(), len, router: Some(r.parse().unwrap()) };
    let p = lease_problem(&l("8.8.4.200", 16, "8.8.0.1"), &[], &[], &[]).expect("public /16");
    assert!(p.contains("public address space"), "{p}");
    assert!(lease_problem(&l("1.1.200.9", 16, "1.1.0.1"), &[], &[], &[]).is_some());
    assert!(lease_problem(&l("203.0.113.9", 23, "203.0.112.1"), &[], &[], &[]).is_some());
    assert_eq!(lease_problem(&l("203.0.113.9", 24, "203.0.113.1"), &[], &[], &[]), None, "a hotel's public /24");
    assert_eq!(lease_problem(&l("172.20.4.9", 16, "172.20.0.1"), &[], &[], &[]), None);
    let dns: Vec<IpAddr> = vec!["192.168.77.53".parse().unwrap()];
    let p = lease_problem(&l("192.168.77.9", 24, "192.168.77.1"), &[], &[], &dns).expect("covers the DNS server");
    assert!(p.contains("DNS server"), "{p}");
    assert_eq!(
        resolv_conf_servers("# x\nnameserver 127.0.0.53\nnameserver 9.9.9.9\nnameserver fe80::1%eth0\noptions edns0\n"),
        vec!["9.9.9.9".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]
    );
    // the plan hands the DNS servers on to the helper's lease check
    let mut h = host();
    h.dns_servers = dns.clone();
    assert_eq!(plan_of(&Profile::from_toml(PROFILE).unwrap(), &h).dns_servers, dns);
}

/// F1: a system dhcpcd manager is found by its program and its rewritten
/// title, and refuses the plan unless it is told to leave `axw*` alone; a
/// station never uses dhcpcd beside a manager.
#[test]
fn f1_a_dhcpcd_manager_refuses_the_plan() {
    let ifs: Vec<String> = vec!["eth0".into(), "wlan0".into()];
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(
        dhcpcd_process("/usr/sbin/dhcpcd", "dhcpcd", &v(&["dhcpcd: [manager] [ip4] [ip6]"]), &ifs),
        Some(vec![])
    );
    assert_eq!(dhcpcd_process("", "dhcpcd", &v(&["dhcpcd: [manager] [ip4] [ip6]"]), &ifs), Some(vec![]));
    assert_eq!(dhcpcd_process("", "", &v(&["dhcpcd: wlan0 [ip4]"]), &ifs), Some(vec!["wlan0".to_string()]));
    assert_eq!(dhcpcd_process("/usr/sbin/dhcpcd", "", &v(&["/usr/sbin/dhcpcd", "-q", "-b"]), &ifs), Some(vec![]));
    assert_ne!(dhcpcd_process("", "dhcpcd", &v(&["dhcpcd: [privileged proxy]"]), &ifs), Some(vec![]));
    assert_eq!(dhcpcd_process("/usr/bin/hostapd", "hostapd", &v(&["hostapd", "x.conf"]), &ifs), None);
    assert!(dhcpcd_conf_denies_axw("hostname\ndenyinterfaces axw*\n"));
    assert!(dhcpcd_conf_denies_axw("denyinterfaces veth*,axw* # ours\n"));
    assert!(dhcpcd_conf_denies_axw("allowinterfaces eth0 wlan*\n"));
    assert!(!dhcpcd_conf_denies_axw("allowinterfaces *\n"));
    assert!(!dhcpcd_conf_denies_axw("# denyinterfaces axw*\noption classless_static_routes\n"));
    assert!(!dhcpcd_conf_denies_axw("denyinterfaces axw0a*\n"), "only some of ours");

    let station_only = r##"
format = 1
name = "up"
[[radio]]
id = "r2"
match = { mac = "02:00:00:00:02:00" }
[[network]]
id = "uplink"
role = "station"
radio = "r2"
ssid = "Home"
security = { mode = "wpa2", secret = "home-psk" }
zone = "wan2"
[[zone]]
id = "wan2"
kind = "uplink"
"##;
    let mut h = host();
    h.dhcpcd_manager = true;
    let err = |pl: &Plan, what: &str| pl.diags.iter().any(|d| d.level == Level::Error && d.message.contains(what));
    let pl = plan_of(&Profile::from_toml(station_only).unwrap(), &h);
    assert!(err(&pl, "dhcpcd runs as the system's manager"), "{:#?}", pl.diags);
    assert!(err(&pl, "client = \"networkd\""), "{:#?}", pl.diags);
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert!(err(&pl, "denyinterfaces axw*"), "{:#?}", pl.diags);
    // told to leave ours alone: only the station's dhcpcd is refused
    h.dhcpcd_denies_axw = true;
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert!(!err(&pl, "denyinterfaces axw*"));
    assert!(err(&pl, "client = \"networkd\""));
    let networkd = PROFILE.replace("zone = \"wan2\"\n", "zone = \"wan2\"\nclient = \"networkd\"\n");
    assert!(!plan_of(&Profile::from_toml(&networkd).unwrap(), &h).has_errors());
}

/// F8: RAs and redirects are dropped before the established/related
/// accept (an ICMP redirect quoting a tracked flow is RELATED).
#[test]
fn f8_redirects_are_dropped_before_related() {
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &host());
    let input: Vec<String> = pl.nft["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c.pointer("/add/rule"))
        .filter(|r| r["chain"] == "input" && r["family"] == "inet")
        .map(|r| r.to_string())
        .collect();
    let rel = input.iter().position(|r| r.contains("related")).unwrap();
    let redirect = input.iter().position(|r| r.contains("\"redirect\"") && r.contains("drop")).unwrap();
    let ra = input.iter().position(|r| r.contains("nd-router-advert") && r.contains("drop")).unwrap();
    assert!(redirect < rel && ra < rel, "{input:#?}");
}

/// F6: a client bridge (a bridged station) passes the upstream's DHCP and
/// RAs; the guard rules hold only for access points' ports.
#[test]
fn f6_a_client_bridge_passes_the_upstreams_dhcp() {
    let text = PROFILE.replace("zone = \"wan2\"\n", "zone = \"wan\"\nbridge = \"br0\"\n");
    let p = Profile::from_toml(&text).unwrap();
    let pl = plan_of(&p, &host());
    let sta = pl.interfaces.iter().find(|i| i.network == "uplink").unwrap().name.clone();
    let bridge_rules: Vec<String> = pl.nft["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c.pointer("/add/rule"))
        .filter(|r| r["family"] == "bridge")
        .map(|r| r.to_string())
        .collect();
    assert!(!bridge_rules.iter().any(|r| r.contains(&sta) && r.contains("sport")), "{bridge_rules:#?}");
    // an AP bridged beside it keeps the guards
    let both = text.replace("zone = \"guest\"\n", "zone = \"wan\"\nbridge = \"br0\"\n");
    let pl = plan_of(&Profile::from_toml(&both).unwrap(), &host());
    let ap = pl.interfaces.iter().find(|i| i.network == "guest").unwrap().name.clone();
    let t = pl.nft.to_string();
    assert!(t.contains("sport") && t.contains(&ap), "{t}");
}

/// Sub-review B-M2: a bond's or bridge's ports and a VLAN's lower device
/// count as the uplink or the session card.
#[test]
fn ports_and_lower_devices_count() {
    let mut h = host();
    h.links.push(HostLink {
        ifindex: 20,
        name: "bond0".into(),
        up: true,
        phy: None,
        bridge: false,
        master: None,
        lower: None,
    });
    h.links.iter_mut().find(|l| l.name == "wlan1").unwrap().master = Some("bond0".into());
    h.links.push(HostLink {
        ifindex: 21,
        name: "vlan7".into(),
        up: true,
        phy: None,
        bridge: false,
        master: None,
        lower: Some("wlan2".into()),
    });
    h.routes = vec![HostRoute {
        dst: None,
        gateway: None,
        dev: Some("bond0".into()),
        table: 254,
        metric: 0,
        protocol: 3,
        v6: false,
    }];
    assert_eq!(h.uplink_ifaces(), vec!["bond0", "wlan1"]);
    assert_eq!(h.with_underlays(&["vlan7".into()]), vec!["vlan7", "wlan2"]);
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert!(
        pl.diags
            .iter()
            .any(|d| d.level == Level::Error && d.message.contains("wlan1 carries the host's default route")),
        "{:#?}",
        pl.diags
    );
    // fail closed: every addressed interface (with its lower devices)
    h.addrs.push(HostAddr { ifname: "vlan7".into(), addr: IfAddr::V4 { addr: "10.7.0.2".parse().unwrap(), len: 24 } });
    let all = h.all_addressed();
    assert!(all.contains(&"eth0".to_string()) && all.contains(&"wlan2".to_string()), "{all:?}");
}

/// F13: internet-only keeps out of DS-Lite's and the benchmarking range.
#[test]
fn f13_internet_only_excludes_more_special_ranges() {
    use crate::firewall::eval::{Packet, verdict};
    let mut h = host();
    h.addrs =
        vec![HostAddr { ifname: "eth0".into(), addr: IfAddr::V4 { addr: "203.0.113.5".parse().unwrap(), len: 24 } }];
    let pl = plan_of(&Profile::from_toml(PROFILE).unwrap(), &h);
    assert_eq!(verdict(&pl.nft, &Packet::fwd("axw0a0", "eth0", "192.0.0.1")), "drop");
    assert_eq!(verdict(&pl.nft, &Packet::fwd("axw0a0", "eth0", "198.19.1.1")), "drop");
    assert_eq!(verdict(&pl.nft, &Packet::fwd("axw0a0", "eth0", "198.51.100.7")), "accept");
}
