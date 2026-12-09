//! Regression tests for review 3's findings in the helper (the reviewer's
//! repros in `rev3_helper.rs`, turned around so that they hold the fix).

use std::sync::{Arc, Mutex};

use axross_wifi_core::fixtures;
use axross_wifi_core::host::Lease;
use axross_wifi_core::plan::{CreatedBy, Plan};
use axross_wifi_core::profile::Profile;

use crate::exec::{CARDS, Executor, JOURNAL};
use crate::fake::FakeSystem;
use crate::log::Log;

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

fn secrets() -> axross_wifi_core::profile::Secrets {
    let mut s = fixtures::secrets();
    s.0.insert("lab-sae".into(), "lab sae password".into());
    s
}

fn plan_of(p: &Profile) -> Plan {
    axross_wifi_core::plan::plan(p, Some(&secrets()), &fixtures::caps3(), &fixtures::host(), &[])
}

/// F2: a supervised restart of hostapd switches RAs and redirects off again
/// on the further BSS interfaces it makes anew.
#[test]
fn f2_a_hostapd_restart_quiets_its_bss_again() {
    let pl = plan_of(&Profile::from_toml(fixtures::PROFILE).unwrap());
    let bss: Vec<String> =
        pl.interfaces.iter().filter(|i| i.created_by == CreatedBy::Hostapd).map(|i| i.name.clone()).collect();
    assert!(!bss.is_empty());
    let mut ex = executor();
    ex.apply(pl, 1000, false).unwrap();
    let pid = ex.units().iter().find(|u| u.id == "hostapd-r1").and_then(|u| u.pid).unwrap();
    ex.sys.procs.insert(pid, Some(1));
    ex.tick();
    ex.sys.now += 2_000;
    let before = ex.sys.ops.len();
    ex.tick();
    let after = &ex.sys.ops[before..];
    let spawn = after.iter().position(|o| o.starts_with("spawn hostapd-r1")).expect("restarted");
    for i in &bss {
        for k in
            [format!("sysctl net/ipv6/conf/{i}/accept_ra=0"), format!("sysctl net/ipv4/conf/{i}/accept_redirects=0")]
        {
            let at = after.iter().position(|o| *o == k).unwrap_or_else(|| panic!("{k}: {after:#?}"));
            assert!(at > spawn);
        }
    }
}

/// F2: the firewall (which drops RAs and redirects from our interfaces) is
/// there before the first interface of ours is made.
#[test]
fn f2_the_firewall_comes_before_our_interfaces() {
    let mut ex = executor();
    ex.apply(plan_of(&Profile::from_toml(fixtures::PROFILE).unwrap()), 1000, false).unwrap();
    let nft = ex.sys.index("nft apply").unwrap();
    let iface = ex.sys.index("new_interface").unwrap();
    let hostapd = ex.sys.index("spawn hostapd").unwrap();
    assert!(nft < iface && nft < hostapd, "{:#?}", ex.sys.ops);
}

/// F4: an apply that fails part-way puts back the runtime files it
/// rewrote (here a networkd station's, with UseGateway).
#[test]
fn f4_a_failed_apply_puts_its_runtime_files_back() {
    let c_text = fixtures::PROFILE.replace("zone = \"wan2\"\n", "zone = \"wan2\"\nclient = \"networkd\"\n");
    let c = Profile::from_toml(&c_text).unwrap();
    let mut n = c.clone();
    for x in n.networks.iter_mut() {
        if x.id == "uplink" {
            x.default_route = true;
        }
        if x.id == "guest" {
            x.ssid = "Guest2".into();
        }
    }
    let mut ex = executor();
    let pc = plan_of(&c);
    assert!(!pc.has_errors(), "{:#?}", pc.diags);
    ex.apply(pc, 1000, false).unwrap();
    let path = ex
        .sys
        .files
        .keys()
        .find(|k| k.starts_with("/run/systemd/network/00-axross-wifi-axw"))
        .cloned()
        .expect("networkd file");
    assert!(ex.sys.files[&path].0.contains("UseGateway=no"));
    ex.sys.fail_on = Some("spawn hostapd-r1".into());
    assert!(ex.apply(plan_of(&n), 1000, false).is_err());
    assert_eq!(ex.profile(), Some("lab"), "back to the confirmed state");
    let after = ex.sys.files[&path].0.clone();
    assert!(after.contains("UseGateway=no") && !after.contains("UseGateway=yes"), "{after}");
}

/// Mutation M19: a refused uplink's routes are not installed again on
/// later ticks.
#[test]
fn m19_a_refused_uplink_stays_without_routes() {
    let mut ex = executor();
    ex.sys.leases.insert(
        "axw1s0".into(),
        Lease { addr: "1.2.3.4".parse().unwrap(), len: 1, router: Some("1.2.3.1".parse().unwrap()) },
    );
    ex.apply(plan_of(&Profile::from_toml(fixtures::PROFILE).unwrap()), 1000, false).unwrap();
    for _ in 0..4 {
        ex.sys.now += 2_500;
        ex.tick();
    }
    assert!(!ex.sys.routes.iter().any(|r| r.contains("1.2.3.1")), "{:?}", ex.sys.routes);
    let adds = ex.sys.ops.iter().filter(|o| o.starts_with("add_route") && o.contains("1.2.3.1")).count();
    assert!(adds <= 1, "added again after the refusal: {:#?}", ex.sys.ops);
}

/// F12: with a journal that cannot be read, the small cards journal still
/// hands the cards back.
#[test]
fn f12_cards_come_back_without_the_journal() {
    let mut ex = executor();
    ex.apply(plan_of(&Profile::from_toml(fixtures::PROFILE).unwrap()), 1000, false).unwrap();
    assert!(ex.sys.released.contains("wlan1"));
    let cards = ex.sys.files.get(CARDS).cloned().expect("cards journal");
    // a crash; the journal is broken
    let mut fresh = executor();
    fresh.sys.files.insert(JOURNAL.into(), ("{ broken".into(), 0o600));
    fresh.sys.files.insert(CARDS.into(), cards);
    fresh.sys.released.insert("wlan1".into());
    fresh.cleanup_from_journal();
    assert!(fresh.sys.has("hand_back wlan1 NetworkManager"), "{:#?}", fresh.sys.ops);
    assert!(!fresh.sys.files.contains_key(CARDS));
}
