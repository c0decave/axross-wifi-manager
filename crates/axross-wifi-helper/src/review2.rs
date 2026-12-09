//! Regression tests for review 2's findings in the helper (the reviewer's
//! repros R1 and R2, turned around so that they hold the fix).

use std::sync::{Arc, Mutex};

use axross_wifi_core::fixtures;
use axross_wifi_core::host::Lease;
use axross_wifi_core::plan::Plan;
use axross_wifi_core::profile::{Action, Policy, Profile, Secrets};

use crate::exec::{Executor, JOURNAL, RISK_CONFIRM_AFTER_MS};
use crate::fake::FakeSystem;
use crate::log::Log;
use crate::system::System;

fn secrets() -> Secrets {
    let mut s = fixtures::secrets();
    s.0.insert("lab-sae".into(), "lab sae password".into());
    s
}

fn executor() -> Executor<FakeSystem> {
    let mut fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
    fake.links.insert("wlan1".into(), true);
    fake.links.insert("wlan2".into(), true);
    fake.leases.insert(
        "axw1s0".into(),
        Lease { addr: "192.168.50.9".parse().unwrap(), len: 24, router: Some("192.168.50.1".parse().unwrap()) },
    );
    Executor::new(fake, Arc::new(Mutex::new(Log::new(false))))
}

fn plan_with(p: &Profile, h: &axross_wifi_core::host::HostState) -> Plan {
    axross_wifi_core::plan::plan(p, Some(&secrets()), &fixtures::caps3(), h, &[])
}

fn profile() -> Profile {
    Profile::from_toml(fixtures::PROFILE).unwrap()
}

/// R1 (N1): our interfaces take no router advertisements or redirects; the
/// IPv6-forwarding fix keeps RAs only on the host's own interfaces.
#[test]
fn r1_our_interfaces_take_no_router_advertisements() {
    let mut ex = executor();
    ex.sys.accept_ra = vec![("eth0".into(), "1".into()), ("axw0a0".into(), "1".into()), ("axw1s0".into(), "1".into())];
    let mut p = profile();
    p.policies.push(Policy { from: "guest".into(), to: "lab".into(), action: Action::Allow });
    let pl = plan_with(&p, &fixtures::host());
    let made: Vec<String> = pl.interfaces.iter().map(|i| i.name.clone()).collect();
    assert!(pl.interfaces.iter().any(|i| i.created_by == axross_wifi_core::plan::CreatedBy::Hostapd));
    ex.apply(pl, 1000, false).unwrap();
    assert!(ex.sys.has("sysctl net/ipv6/conf/eth0/accept_ra=2"), "the host's uplink keeps its RAs");
    for i in &made {
        assert!(!ex.sys.has(&format!("sysctl net/ipv6/conf/{i}/accept_ra=2")), "{i} must not take RAs");
        // made by us, or by hostapd (a further BSS): switched off after
        let made_at = ex.sys.index(&format!("new_interface {i} ")).or_else(|| ex.sys.index("spawn hostapd")).unwrap();
        let off = ex.sys.index(&format!("sysctl net/ipv6/conf/{i}/accept_ra=0")).expect("accept_ra=0");
        assert!(made_at < off);
        assert!(ex.sys.has(&format!("sysctl net/ipv6/conf/{i}/accept_redirects=0")));
        assert!(ex.sys.has(&format!("sysctl net/ipv4/conf/{i}/accept_redirects=0")));
    }
    let t = ex.sys.nft_table.as_ref().unwrap().to_string();
    assert!(t.contains("nd-neighbor-solicit") && !t.contains("\"ipv6-icmp\""), "only the ICMPv6 types we need");
}

/// R2 (N4): while a change that took the session card is pending, a
/// second apply without the confirmation is refused (the card no longer
/// shows the session); with it, the risk stays and the timer reverts.
#[test]
fn r2_the_session_card_stays_protected_across_applies() {
    let mut h = fixtures::host();
    h.session_ifaces = vec!["wlan1".into()];
    let mut p = profile();
    p.radios[0].force_session_takeover = true;
    let pl = plan_with(&p, &h);
    assert_eq!(pl.session_risk, vec!["wlan1"]);
    let mut ex = executor();
    let id = ex.apply(pl, 1000, true).unwrap().unwrap();
    // the card is taken: the session (and so the detection) is gone
    let pl2 = plan_with(&p, &fixtures::host());
    assert!(pl2.session_risk.is_empty());
    let e = ex.apply(pl2.clone(), 1000, false).unwrap_err();
    assert!(e.contains("wlan1") && e.contains("keep-or-revert"), "{e}");
    // with confirmation: still pending, still at risk, reverted in time
    let id2 = ex.apply(pl2, 1000, true).unwrap().unwrap();
    assert_ne!(id, id2);
    let st = ex.status_value();
    assert_eq!(st["pending_confirmation"]["session_risk"], serde_json::json!(["wlan1"]));
    ex.sys.now += 400_000;
    ex.tick();
    assert!(!ex.sys.released.contains("wlan1"), "handed back to NetworkManager");
}

/// N2: a change that takes the session card cannot be kept at once (an
/// `up --yes` would keep it before anyone could tell the session died).
#[test]
fn n2_a_risky_change_is_not_kept_at_once() {
    let mut h = fixtures::host();
    h.session_ifaces = vec!["wlan1".into()];
    let mut p = profile();
    p.radios[0].force_session_takeover = true;
    let mut ex = executor();
    let id = ex.apply(plan_with(&p, &h), 1000, true).unwrap().unwrap();
    let e = ex.confirm(&id, 1000).unwrap_err();
    assert!(e.contains("too early"), "{e}");
    ex.sys.now += RISK_CONFIRM_AFTER_MS;
    ex.confirm(&id, 1000).unwrap();
    // a change without risk is kept at once, as before
    let mut ex = executor();
    let id = ex.apply(plan_with(&profile(), &fixtures::host()), 1000, true).unwrap().unwrap();
    ex.confirm(&id, 1000).unwrap();
}

/// L-h: the autostart takes what the stored profile explicitly allows.
#[test]
fn autostart_takes_what_the_profile_allows() {
    let mut h = fixtures::host();
    h.session_ifaces = vec!["wlan1".into()];
    let mut p = profile();
    p.radios[0].force_session_takeover = true;
    let mut ex = executor();
    assert!(ex.apply(plan_with(&p, &h), 0, false).is_err());
    ex.apply_unattended(plan_with(&p, &h)).unwrap();
    assert!(ex.sys.released.contains("wlan1"));
}

/// N3b: a hostile lease (mask 128.0.0.0) takes the uplink down: its DHCP
/// client stops, its address goes, no route to its router.
#[test]
fn n3b_a_hostile_lease_takes_the_uplink_down() {
    let mut ex = executor();
    ex.sys.leases.insert(
        "axw1s0".into(),
        Lease { addr: "1.2.3.4".parse().unwrap(), len: 1, router: Some("1.2.3.1".parse().unwrap()) },
    );
    ex.apply(plan_with(&profile(), &fixtures::host()), 1000, false).unwrap();
    ex.sys.now += 2_500;
    ex.tick();
    let st = ex.status_value();
    assert!(st["refused_uplinks"]["axw1s0"].as_str().unwrap().contains("wider than /16"), "{st}");
    assert!(ex.sys.has("del_addr axw1s0 1.2.3.4/1"), "{:#?}", ex.sys.ops);
    assert!(!ex.units().iter().any(|u| u.id.starts_with("dhcpcd-")), "its DHCP client stopped");
    assert!(!ex.sys.routes.iter().any(|r| r.contains("1.2.3.1")), "{:?}", ex.sys.routes);
    // a fair lease stays
    let mut ex = executor();
    ex.apply(plan_with(&profile(), &fixtures::host()), 1000, false).unwrap();
    ex.sys.now += 2_500;
    ex.tick();
    assert!(ex.status_value()["refused_uplinks"].as_object().unwrap().is_empty());
    assert!(ex.sys.routes.iter().any(|r| r.contains("192.168.50.1")), "{:?}", ex.sys.routes);
}

/// N7: the station uplink's LAN goes into the uplink set once its lease
/// is in.
#[test]
fn n7_the_uplink_set_follows_the_lease() {
    let mut p = profile();
    for pol in p.policies.iter_mut().filter(|x| x.to == "wan2") {
        pol.action = Action::Internet;
    }
    let mut ex = executor();
    ex.apply(plan_with(&p, &fixtures::host()), 1000, false).unwrap();
    let before = ex.sys.ops.len();
    ex.sys.now += 2_500;
    ex.tick();
    let upd: Vec<&String> = ex.sys.ops[before..].iter().filter(|o| o.starts_with("nft apply")).collect();
    assert_eq!(upd.len(), 1, "{:#?}", &ex.sys.ops[before..]);
    let t = ex.sys.nft_set_updates.last().unwrap().to_string();
    assert!(t.contains("192.168.50.0") && t.contains("uplink_nets4") && t.contains("10.42.0.0"), "{t}");
    // nothing changed: no second update
    let before = ex.sys.ops.len();
    ex.sys.now += 2_500;
    ex.tick();
    assert!(!ex.sys.ops[before..].iter().any(|o| o.starts_with("nft apply")));
}

/// L-c: the old value of a sysctl is in the journal before it changes.
#[test]
fn sysctls_are_journaled_before_they_change() {
    let mut ex = executor();
    ex.apply(plan_with(&profile(), &fixtures::host()), 1000, false).unwrap();
    let key = "net/ipv4/conf/eth0/forwarding";
    let at = ex.sys.index(&format!("sysctl {key}=1")).expect("eth0 forwards");
    assert!(ex.sys.journal_at.iter().any(|(n, j)| *n <= at && j.contains(key)), "the journal knew the old value first");
}

/// L-e: a stop during a long wait (hostapd on a DFS channel) ends it.
#[test]
fn an_abort_ends_the_wait() {
    let mut ex = executor();
    ex.abort.store(true, std::sync::atomic::Ordering::Relaxed);
    let e = ex.apply(plan_with(&profile(), &fixtures::host()), 1000, false).unwrap_err();
    assert!(e.contains("stopping"), "{e}");
}

fn bridged() -> Profile {
    let text = fixtures::PROFILE.replace("zone = \"guest\"\n", "zone = \"wan\"\nbridge = \"eth1\"\n");
    Profile::from_toml(&text).unwrap()
}

/// L-f and a mutation: a wired port leaves our bridge when it goes (only if
/// it is still in it), and goes back down.
#[test]
fn a_wired_port_comes_back_as_it_was() {
    let mut ex = executor();
    ex.sys.links.insert("eth1".into(), false);
    ex.apply(plan_with(&bridged(), &fixtures::host()), 1000, false).unwrap();
    assert!(ex.sys.has("set_master eth1 axwbr0"));
    // the bridge goes with the next apply
    ex.apply(plan_with(&profile(), &fixtures::host()), 1000, false).unwrap();
    assert!(ex.sys.has("set_master eth1 -"), "released when the bridge goes");
    assert_eq!(ex.sys.links.get("eth1"), Some(&false), "down again, as it was");
    // in someone else's bridge by now: not touched
    let mut ex = executor();
    ex.apply(plan_with(&bridged(), &fixtures::host()), 1000, false).unwrap();
    ex.sys.set_master("eth1", Some("br9")).unwrap();
    let before = ex.sys.ops.len();
    ex.stop_all();
    assert!(!ex.sys.ops[before..].iter().any(|o| o == "set_master eth1 -"), "{:#?}", &ex.sys.ops[before..]);
}

/// Mutation: the executor itself refuses a bridge that is not ours.
#[test]
fn the_executor_makes_only_our_bridges() {
    let mut ex = executor();
    let mut pl = plan_with(&bridged(), &fixtures::host());
    pl.bridges[0].name = "br9".into();
    let e = ex.apply(pl, 1000, false).unwrap_err();
    assert!(e.contains("not one of ours"), "{e}");
    assert!(!ex.sys.has("new_bridge"));
}

/// L-g: without a journal, everything of ours is found by name.
#[test]
fn cleanup_without_a_journal_finds_ours_by_name() {
    let mut ex = executor();
    ex.sys.links.insert("axwbr0".into(), true);
    ex.sys.links.insert("axw0a0".into(), true);
    ex.sys.files.insert("/run/systemd/network/00-axross-wifi-axw1s0.network".into(), (String::new(), 0o644));
    ex.sys.files.insert("/run/systemd/network/10-mine.network".into(), (String::new(), 0o644));
    ex.sys.files.insert("/run/udev/rules.d/00-axross-wifi.rules".into(), (String::new(), 0o644));
    ex.sys.files.insert(crate::managers::IWD_DROPIN.into(), (String::new(), 0o644));
    assert!(ex.sys.read_file(JOURNAL).unwrap().is_none());
    ex.cleanup_from_journal();
    for op in [
        "del_interface axw0a0",
        "del_bridge axwbr0",
        "flush_ours",
        "remove /run/systemd/network/00-axross-wifi-axw1s0.network",
        "remove /run/udev/rules.d/00-axross-wifi.rules",
        "reload_networkd",
        "hand_back  iwd",
    ] {
        assert!(ex.sys.has(op), "{op}: {:#?}", ex.sys.ops);
    }
    assert!(!ex.sys.has("remove /run/systemd/network/10-mine.network"), "not ours");
    assert_eq!(ex.sys.ops.iter().filter(|o| o.starts_with("nft apply")).count(), 2, "both tables");
}
