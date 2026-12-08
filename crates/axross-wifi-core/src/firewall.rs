//! The nftables ruleset: one table `inet axross_wifi`, replaced and removed
//! atomically, never touching any other table (docs/DESIGN.md § 5.3). The
//! JSON follows libnftables-json(5); `nft -j -f FILE` applies it as one
//! transaction.
//!
//! Every base chain has policy *accept*: traffic that neither enters nor
//! leaves through one of our interfaces is not ours and passes untouched.
//! What does involve our interfaces is allowed only by a policy edge (or
//! DHCP/DNS/ICMP to the host) and dropped otherwise.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::host::HostState;
use crate::net::{PRIVATE_V4, PRIVATE_V6, V4Net, V6Net, is_own_ifname};
use crate::plan::Plan;
use crate::profile::{Action, DhcpServer, HostAccess, Profile, Role};

pub const FAMILY: &str = "inet";
pub const TABLE: &str = "axross_wifi";

fn table() -> Value {
    json!({"family": FAMILY, "name": TABLE})
}

fn rule(chain: &str, expr: Vec<Value>, comment: &str) -> Value {
    let mut r = json!({"family": FAMILY, "table": TABLE, "chain": chain, "expr": expr});
    if !comment.is_empty() {
        r["comment"] = json!(comment);
    }
    json!({"add": {"rule": r}})
}

/// `iifname`/`oifname` in a list (a single name, or an anonymous set).
fn ifmatch(key: &str, names: &[String]) -> Value {
    let right = if names.len() == 1 { json!(names[0]) } else { json!({"set": names}) };
    json!({"match": {"op": "==", "left": {"meta": {"key": key}}, "right": right}})
}

fn ct_state(states: &[&str]) -> Value {
    json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": states}})
}

fn nfproto(p: &str) -> Value {
    json!({"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": p}})
}

fn l4proto(protos: &[&str]) -> Value {
    let right = if protos.len() == 1 { json!(protos[0]) } else { json!({"set": protos}) };
    json!({"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": right}})
}

fn dport(proto: &str, ports: &[u16]) -> Value {
    let right = if ports.len() == 1 { json!(ports[0]) } else { json!({"set": ports}) };
    json!({"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": "dport"}}, "right": right}})
}

fn prefix(addr: impl std::fmt::Display, len: u8) -> Value {
    json!({"prefix": {"addr": addr.to_string(), "len": len}})
}

/// The prefixes, with those inside another removed (an anonymous interval
/// set must not overlap).
pub fn merge_v4(mut v: Vec<V4Net>) -> Vec<V4Net> {
    v.sort_by_key(|n| (n.len, n.addr));
    let mut out: Vec<V4Net> = Vec::new();
    for n in v {
        if !out.iter().any(|o| o.len <= n.len && o.overlaps(&n)) {
            out.push(n);
        }
    }
    out.sort();
    out
}

pub fn merge_v6(mut v: Vec<V6Net>) -> Vec<V6Net> {
    v.sort_by_key(|n| (n.len, n.addr));
    let mut out: Vec<V6Net> = Vec::new();
    for n in v {
        if !out.iter().any(|o| o.len <= n.len && o.overlaps(&n)) {
            out.push(n);
        }
    }
    out.sort();
    out
}

fn verdict(v: &str) -> Value {
    json!({ v: null })
}

/// The whole ruleset for a plan.
pub fn ruleset(profile: &Profile, plan: &Plan, host: &HostState) -> Value {
    let mut cmds: Vec<Value> = vec![
        json!({"metainfo": {"json_schema_version": 1}}),
        // replace atomically: create (so the delete cannot fail), delete, create
        json!({"add": {"table": table()}}),
        json!({"delete": {"table": table()}}),
        json!({"add": {"table": table()}}),
    ];
    // (bridged ports belong to their LAN: with br_netfilter their frames
    // pass the IP hooks under the port's name, and must not hit our drops)
    let ours: Vec<String> = {
        let mut v: Vec<String> = plan
            .interfaces
            .iter()
            .filter(|i| crate::plan::bridge_of(plan, &i.name).is_none())
            .map(|i| i.name.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    for (name, hook, kind, prio) in [
        ("input", "input", "filter", 0),
        ("forward", "forward", "filter", 0),
        ("postrouting", "postrouting", "nat", 100),
    ] {
        cmds.push(json!({"add": {"chain": {
            "family": FAMILY, "table": TABLE, "name": name,
            "type": kind, "hook": hook, "prio": prio, "policy": "accept"
        }}}));
    }
    if ours.is_empty() {
        return json!({"nftables": cmds});
    }
    let zone_ifs = |z: &str| plan.zones.get(z).cloned().unwrap_or_default();

    // ---- input: what our networks may ask of the host
    cmds.push(rule(
        "input",
        vec![ifmatch("iifname", &ours), ct_state(&["established", "related"]), verdict("accept")],
        "replies",
    ));
    cmds.push(rule("input", vec![ifmatch("iifname", &ours), ct_state(&["invalid"]), verdict("drop")], ""));
    cmds.push(rule(
        "input",
        vec![ifmatch("iifname", &ours), l4proto(&["icmp", "ipv6-icmp"]), verdict("accept")],
        "ICMP and neighbour discovery",
    ));
    let mut dhcp_ifs: BTreeSet<String> = BTreeSet::new();
    let mut dns_ifs: BTreeSet<String> = BTreeSet::new();
    let mut client_ifs: BTreeSet<String> = BTreeSet::new();
    for np in &plan.networks {
        let Some(n) = profile.network(&np.id) else { continue };
        if n.role == Role::Station {
            client_ifs.extend(np.ifaces.iter().cloned());
            continue;
        }
        if n.dhcp != DhcpServer::None {
            dhcp_ifs.extend(np.ifaces.iter().cloned());
        }
        if n.dns && n.dhcp == DhcpServer::Dnsmasq {
            dns_ifs.extend(np.ifaces.iter().cloned());
        }
    }
    if !dhcp_ifs.is_empty() {
        let v: Vec<String> = dhcp_ifs.into_iter().collect();
        cmds.push(rule("input", vec![ifmatch("iifname", &v), dport("udp", &[67, 547]), verdict("accept")], "DHCP"));
    }
    // DNS only to the network's own router address (not to another
    // network's dnsmasq, nor to a resolver of the host's on 0.0.0.0)
    for i in &dns_ifs {
        for np in &plan.networks {
            for (f, _, gw) in np.v4.iter().filter(|(f, _, _)| f == i) {
                cmds.push(rule(
                    "input",
                    vec![
                        ifmatch("iifname", std::slice::from_ref(f)),
                        json!({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": gw.to_string()}}),
                        l4proto(&["tcp", "udp"]),
                        dport("th", &[53]),
                        verdict("accept"),
                    ],
                    "DNS",
                ));
            }
            for (f, sn) in np.v6.iter().filter(|(f, _)| f == i) {
                cmds.push(rule(
                    "input",
                    vec![
                        ifmatch("iifname", std::slice::from_ref(f)),
                        json!({"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "daddr"}}, "right": sn.host(1).to_string()}}),
                        l4proto(&["tcp", "udp"]),
                        dport("th", &[53]),
                        verdict("accept"),
                    ],
                    "DNS",
                ));
            }
        }
    }
    if !client_ifs.is_empty() {
        let v: Vec<String> = client_ifs.into_iter().collect();
        cmds.push(rule(
            "input",
            vec![ifmatch("iifname", &v), dport("udp", &[68, 546]), verdict("accept")],
            "DHCP client",
        ));
    }
    for z in &profile.zones {
        let ifs: Vec<String> = zone_ifs(&z.id).into_iter().filter(|i| is_own_ifname(i)).collect();
        if ifs.is_empty() {
            continue;
        }
        match z.host_access {
            HostAccess::None => {}
            HostAccess::Ssh => cmds.push(rule(
                "input",
                vec![ifmatch("iifname", &ifs), dport("tcp", &[22]), verdict("accept")],
                &format!("zone {} host access: ssh", z.id),
            )),
            HostAccess::All => cmds.push(rule(
                "input",
                vec![ifmatch("iifname", &ifs), verdict("accept")],
                &format!("zone {} host access: all", z.id),
            )),
        }
    }
    cmds.push(rule("input", vec![ifmatch("iifname", &ours), verdict("drop")], "everything else from our networks"));

    // ---- forward: what goes where
    cmds.push(rule(
        "forward",
        vec![ifmatch("iifname", &ours), ct_state(&["established", "related"]), verdict("accept")],
        "replies",
    ));
    cmds.push(rule(
        "forward",
        vec![ifmatch("oifname", &ours), ct_state(&["established", "related"]), verdict("accept")],
        "replies",
    ));
    cmds.push(rule("forward", vec![ifmatch("iifname", &ours), ct_state(&["invalid"]), verdict("drop")], ""));
    // client isolation also through the router: nothing back into the same
    // interface (a hairpin past hostapd's ap_isolate)
    for np in &plan.networks {
        if profile.network(&np.id).is_some_and(|n| n.isolate_clients) {
            for i in np.ifaces.iter().filter(|i| ours.contains(i)) {
                let one = std::slice::from_ref(i);
                cmds.push(rule(
                    "forward",
                    vec![ifmatch("iifname", one), ifmatch("oifname", one), verdict("drop")],
                    &format!("{} isolated", np.id),
                ));
            }
        }
    }
    // networks in one zone reach each other
    for z in &profile.zones {
        let ifs = zone_ifs(&z.id);
        let own: Vec<String> = ifs.iter().filter(|i| is_own_ifname(i)).cloned().collect();
        if own.len() >= 2 {
            cmds.push(rule(
                "forward",
                vec![ifmatch("iifname", &own), ifmatch("oifname", &own), verdict("accept")],
                &format!("inside zone {}", z.id),
            ));
        }
    }
    // deny edges first, so that they win
    let mut edges: Vec<&crate::profile::Policy> = profile.policies.iter().collect();
    edges.sort_by_key(|p| p.action != Action::Deny);
    let mut nat: Vec<Value> = Vec::new();
    for pol in edges {
        let from = zone_ifs(&pol.from);
        let to = zone_ifs(&pol.to);
        if from.is_empty() || to.is_empty() {
            continue;
        }
        let label = format!("{} -> {}: {}", pol.from, pol.to, pol.action.label());
        match pol.action {
            Action::Deny => cmds.push(rule(
                "forward",
                vec![ifmatch("iifname", &from), ifmatch("oifname", &to), verdict("drop")],
                &label,
            )),
            Action::Allow | Action::Nat => {
                if pol.action == Action::Nat && !profile.settings.nat66 {
                    cmds.push(rule(
                        "forward",
                        vec![ifmatch("iifname", &from), ifmatch("oifname", &to), nfproto("ipv4"), verdict("accept")],
                        &label,
                    ));
                } else {
                    cmds.push(rule(
                        "forward",
                        vec![ifmatch("iifname", &from), ifmatch("oifname", &to), verdict("accept")],
                        &label,
                    ));
                }
            }
            Action::Internet => {
                // never to private space, nor to the uplink's own subnets
                let mut p4: Vec<V4Net> = PRIVATE_V4.to_vec();
                for i in &to {
                    p4.extend(host.subnets_on(i));
                }
                let set4: Vec<Value> = merge_v4(p4).iter().map(|n| prefix(n.addr, n.len)).collect();
                cmds.push(rule(
                    "forward",
                    vec![
                        ifmatch("iifname", &from),
                        ifmatch("oifname", &to),
                        nfproto("ipv4"),
                        json!({"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"set": set4}}}),
                        verdict("accept"),
                    ],
                    &label,
                ));
                if profile.settings.nat66 {
                    let mut p6: Vec<V6Net> = PRIVATE_V6.to_vec();
                    for i in &to {
                        p6.extend(host.addrs.iter().filter(|a| &a.ifname == i).filter_map(|a| match a.addr {
                            crate::net::IfAddr::V6 { addr, len } => Some(V6Net::containing(addr, len)),
                            _ => None,
                        }));
                    }
                    let set6: Vec<Value> = merge_v6(p6).iter().map(|n| prefix(n.addr, n.len)).collect();
                    cmds.push(rule(
                        "forward",
                        vec![
                            ifmatch("iifname", &from),
                            ifmatch("oifname", &to),
                            nfproto("ipv6"),
                            json!({"match": {"op": "!=", "left": {"payload": {"protocol": "ip6", "field": "daddr"}}, "right": {"set": set6}}}),
                            verdict("accept"),
                        ],
                        &label,
                    ));
                }
            }
        }
        if matches!(pol.action, Action::Nat | Action::Internet) {
            let mut expr = vec![ifmatch("iifname", &from), ifmatch("oifname", &to)];
            if !profile.settings.nat66 {
                expr.push(nfproto("ipv4"));
            }
            expr.push(json!({"masquerade": null}));
            nat.push(rule("postrouting", expr, &format!("{} -> {}: NAT", pol.from, pol.to)));
        }
    }
    cmds.push(rule("forward", vec![ifmatch("iifname", &ours), verdict("drop")], "no policy: dropped"));
    cmds.push(rule("forward", vec![ifmatch("oifname", &ours), verdict("drop")], "no policy: dropped"));
    cmds.extend(nat);
    cmds.extend(bridge_table(profile, plan));
    json!({"nftables": cmds})
}

/// The bridge-family table: isolated networks bridged into a LAN may not
/// reach our other ports in the same bridge (hostapd's ap_isolate covers
/// one BSS only). Empty when nothing is bridged and isolated.
fn bridge_table(profile: &Profile, plan: &Plan) -> Vec<Value> {
    let mut rules = Vec::new();
    for b in &plan.bridges {
        for np in &plan.networks {
            if !profile.network(&np.id).is_some_and(|n| n.isolate_clients && n.bridge.is_some()) {
                continue;
            }
            for i in np.ifaces.iter().filter(|i| b.members.contains(i)) {
                let others: Vec<String> = b.members.clone();
                rules.push(json!({"add": {"rule": {
                    "family": "bridge", "table": TABLE, "chain": "forward",
                    "expr": [ifmatch("iifname", std::slice::from_ref(i)), ifmatch("oifname", &others), verdict("drop")],
                    "comment": format!("{} isolated in {}", np.id, b.name)
                }}}));
            }
        }
    }
    if rules.is_empty() {
        return rules;
    }
    let t = json!({"family": "bridge", "name": TABLE});
    let mut v = vec![
        json!({"add": {"table": t.clone()}}),
        json!({"delete": {"table": t.clone()}}),
        json!({"add": {"table": t}}),
        json!({"add": {"chain": {"family": "bridge", "table": TABLE, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}}),
    ];
    v.extend(rules);
    v
}

/// Whether a ruleset has the bridge-family table.
pub fn has_bridge_table(v: &Value) -> bool {
    v["nftables"]
        .as_array()
        .is_some_and(|a| a.iter().any(|c| c.pointer("/add/table/family").and_then(Value::as_str) == Some("bridge")))
}

/// Removes our bridge-family table (only run when one was made).
pub fn remove_bridge() -> Value {
    let t = json!({"family": "bridge", "name": TABLE});
    json!({"nftables": [{"add": {"table": t.clone()}}, {"delete": {"table": t}}]})
}

/// Rules the helper adds when it switched forwarding on for interfaces that
/// were not routers before (docs/DESIGN.md § 5.3): they may forward only to
/// and from our networks, never between the host's other networks (a LAN
/// neighbour must not route through this host into a VPN or a container
/// network). `v4_guard`: system interfaces whose IPv4 forwarding was off;
/// `v6_guard`: IPv6 forwarding (all) was off.
pub fn guard_rules(v4_guard: &[String], v6_guard: bool, ours: &[String]) -> Vec<Value> {
    let mut v = Vec::new();
    if ours.is_empty() {
        return v;
    }
    let not_ours = |key: &str| json!({"match": {"op": "!=", "left": {"meta": {"key": key}}, "right": {"set": ours}}});
    if !v4_guard.is_empty() {
        v.push(rule(
            "forward",
            vec![ifmatch("iifname", v4_guard), not_ours("oifname"), nfproto("ipv4"), verdict("drop")],
            "forwarding was off here: only to our networks",
        ));
    }
    if v6_guard {
        v.push(rule(
            "forward",
            vec![not_ours("iifname"), not_ours("oifname"), nfproto("ipv6"), verdict("drop")],
            "IPv6 forwarding was off: only our networks",
        ));
    }
    v
}

/// The interfaces our catch-all rules name (ours, not bridged).
pub fn ours(plan: &Plan) -> Vec<String> {
    let mut v: Vec<String> = plan
        .interfaces
        .iter()
        .filter(|i| crate::plan::bridge_of(plan, &i.name).is_none())
        .map(|i| i.name.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The command that removes our table (and nothing else): create, then
/// delete, so it works whether the table exists or not.
pub fn remove() -> Value {
    json!({"nftables": [
        {"add": {"table": table()}},
        {"delete": {"table": table()}},
    ]})
}

/// Whether a ruleset touches only our table (the helper checks this before
/// it runs `nft`).
pub fn only_our_table(v: &Value) -> bool {
    let Some(cmds) = v.get("nftables").and_then(Value::as_array) else {
        return false;
    };
    for c in cmds {
        let Some(obj) = c.as_object() else { return false };
        for (verb, body) in obj {
            if verb == "metainfo" {
                continue;
            }
            if !["add", "delete", "flush", "create"].contains(&verb.as_str()) {
                return false;
            }
            let Some(body) = body.as_object() else { return false };
            for (kind, item) in body {
                if kind == "ruleset" {
                    return false;
                }
                let (fam, name) = if kind == "table" {
                    (item.get("family"), item.get("name"))
                } else {
                    (item.get("family"), item.get("table"))
                };
                let fam_ok = matches!(fam.and_then(Value::as_str), Some(FAMILY) | Some("bridge"));
                if !fam_ok || name.and_then(Value::as_str) != Some(TABLE) {
                    return false;
                }
            }
        }
    }
    true
}

/// A readable form of the ruleset (`axross-wifi fw show`), close to `nft
/// list table` output.
pub fn render(v: &Value) -> String {
    let mut out = format!("table {FAMILY} {TABLE} {{\n");
    let cmds = v.get("nftables").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut chains: Vec<(String, String, Vec<String>)> = Vec::new();
    for c in &cmds {
        if let Some(ch) = c.pointer("/add/chain") {
            let name = ch["name"].as_str().unwrap_or("").to_string();
            let head = format!(
                "type {} hook {} priority {}; policy {};",
                ch["type"].as_str().unwrap_or(""),
                ch["hook"].as_str().unwrap_or(""),
                ch["prio"],
                ch["policy"].as_str().unwrap_or("")
            );
            chains.push((name, head, Vec::new()));
        }
        if let Some(r) = c.pointer("/add/rule") {
            let chain = r["chain"].as_str().unwrap_or("");
            let mut parts: Vec<String> =
                r["expr"].as_array().map(|e| e.iter().map(expr_text).collect()).unwrap_or_default();
            if let Some(cm) = r.get("comment").and_then(Value::as_str) {
                parts.push(format!("comment {cm:?}"));
            }
            if let Some(ch) = chains.iter_mut().find(|c| c.0 == chain) {
                ch.2.push(parts.join(" "));
            }
        }
    }
    for (name, head, rules) in chains {
        out.push_str(&format!("\tchain {name} {{\n\t\t{head}\n"));
        for r in rules {
            out.push_str(&format!("\t\t{r}\n"));
        }
        out.push_str("\t}\n");
    }
    out.push_str("}\n");
    out
}

fn val_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a.iter().map(val_text).collect::<Vec<_>>().join(","),
        Value::Object(o) => {
            if let Some(set) = o.get("set") {
                format!(
                    "{{ {} }}",
                    set.as_array().map(|a| a.iter().map(val_text).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                )
            } else if let Some(p) = o.get("prefix") {
                format!("{}/{}", p["addr"].as_str().unwrap_or(""), p["len"])
            } else if let Some(m) = o.get("meta") {
                m["key"].as_str().unwrap_or("").to_string()
            } else if let Some(c) = o.get("ct") {
                format!("ct {}", c["key"].as_str().unwrap_or(""))
            } else if let Some(p) = o.get("payload") {
                format!("{} {}", p["protocol"].as_str().unwrap_or(""), p["field"].as_str().unwrap_or(""))
            } else {
                v.to_string()
            }
        }
        _ => v.to_string(),
    }
}

fn expr_text(e: &Value) -> String {
    if let Some(m) = e.get("match") {
        let op = m["op"].as_str().unwrap_or("==");
        let op = if op == "==" || op == "in" { String::new() } else { format!("{op} ") };
        return format!("{} {op}{}", val_text(&m["left"]), val_text(&m["right"]));
    }
    if let Some(o) = e.as_object()
        && let Some((k, _)) = o.iter().next()
    {
        return k.clone();
    }
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{PROFILE, caps3, host, secrets};
    use crate::plan::plan;

    fn fixed_secrets() -> crate::profile::Secrets {
        let mut s = secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        s
    }

    #[test]
    fn our_table_only_and_atomic() {
        let p = Profile::from_toml(PROFILE).unwrap();
        let pl = plan(&p, Some(&fixed_secrets()), &caps3(), &host(), &[]);
        let v = &pl.nft;
        assert!(only_our_table(v));
        let cmds = v["nftables"].as_array().unwrap();
        // add / delete / add of the table first
        assert_eq!(cmds[1], json!({"add": {"table": {"family": "inet", "name": "axross_wifi"}}}));
        assert_eq!(cmds[2], json!({"delete": {"table": {"family": "inet", "name": "axross_wifi"}}}));
        // every base chain accepts by default (foreign traffic untouched)
        for c in cmds.iter().filter_map(|c| c.pointer("/add/chain")) {
            assert_eq!(c["policy"], "accept");
        }
        // the catch-all drops name our interfaces only
        let text = render(v);
        assert!(text.contains("iifname { axw0a0, axw0a1, axw1s0 } drop"), "{text}");
        assert!(!text.contains("eth0 drop"));
        // guest -> wan: internet only, the private ranges and eth0's subnet excluded
        assert!(
            text.contains("ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }"),
            "{text}"
        );
        assert!(text.contains("iifname axw0a0 oifname eth0 nfproto ipv4 masquerade"), "{text}");
        assert!(text.contains("iifname axw0a1 oifname axw1s0 nfproto ipv4 masquerade"), "{text}");
        // lab has host access ssh
        assert!(text.contains("iifname axw0a1 tcp dport 22 accept"), "{text}");
        assert!(text.contains("udp dport { 67, 547 } accept"), "{text}");
    }

    #[test]
    fn foreign_tables_are_refused() {
        assert!(only_our_table(&remove()));
        assert!(!only_our_table(&json!({"nftables": [{"flush": {"ruleset": null}}]})));
        assert!(!only_our_table(&json!({"nftables": [{"delete": {"table": {"family": "inet", "name": "filter"}}}]})));
        assert!(!only_our_table(
            &json!({"nftables": [{"add": {"rule": {"family": "ip", "table": "axross_wifi", "chain": "x", "expr": []}}}]})
        ));
        assert!(!only_our_table(&json!({"nftables": [{"list": {"ruleset": null}}]})));
        assert!(!only_our_table(&json!({"x": []})));
    }

    #[test]
    fn merging() {
        let v = merge_v4(vec![
            "10.0.0.0/8".parse().unwrap(),
            "10.42.0.0/24".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        ]);
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn empty_plan_is_just_the_table() {
        let p = Profile::new("empty");
        let pl = plan(&p, Some(&crate::profile::Secrets::default()), &caps3(), &host(), &[]);
        assert!(only_our_table(&pl.nft));
        assert_eq!(pl.nft["nftables"].as_array().unwrap().len(), 7);
    }
}

/// A small evaluator of the rulesets this module makes, so that the tests
/// check what a packet meets, not how the rules read.
#[cfg(test)]
pub(crate) mod eval {
    use std::net::IpAddr;

    use serde_json::Value;

    #[derive(Clone, Debug)]
    pub struct Packet {
        pub hook: &'static str,
        pub iif: &'static str,
        pub oif: &'static str,
        pub daddr: IpAddr,
        pub l4: &'static str,
        pub dport: u16,
        pub ct: &'static str,
    }

    impl Packet {
        pub fn fwd(iif: &'static str, oif: &'static str, daddr: &str) -> Packet {
            Packet { hook: "forward", iif, oif, daddr: daddr.parse().unwrap(), l4: "tcp", dport: 443, ct: "new" }
        }
        pub fn input(iif: &'static str, daddr: &str, l4: &'static str, dport: u16) -> Packet {
            Packet { hook: "input", iif, oif: "", daddr: daddr.parse().unwrap(), l4, dport, ct: "new" }
        }
    }

    fn str_in(right: &Value, v: &str) -> bool {
        match right {
            Value::String(s) => s == v,
            Value::Object(o) => {
                o.get("set").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some(v)))
            }
            _ => false,
        }
    }

    fn num_in(right: &Value, v: u64) -> bool {
        match right {
            Value::Number(n) => n.as_u64() == Some(v),
            Value::Object(o) => {
                o.get("set").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_u64() == Some(v)))
            }
            _ => false,
        }
    }

    fn addr_in(right: &Value, a: IpAddr) -> bool {
        let one = |x: &Value| -> bool {
            if let Some(s) = x.as_str() {
                return s.parse::<IpAddr>().ok() == Some(a);
            }
            let p = &x["prefix"];
            match (p["addr"].as_str().and_then(|s| s.parse::<IpAddr>().ok()), p["len"].as_u64(), a) {
                (Some(IpAddr::V4(n)), Some(l), IpAddr::V4(x)) => crate::net::V4Net::containing(n, l as u8).contains(x),
                (Some(IpAddr::V6(n)), Some(l), IpAddr::V6(x)) => crate::net::V6Net::containing(n, l as u8).contains(x),
                _ => false,
            }
        };
        match right {
            Value::Object(o) if o.contains_key("set") => o["set"].as_array().is_some_and(|v| v.iter().any(one)),
            other => one(other),
        }
    }

    fn matches(m: &Value, p: &Packet) -> bool {
        let op = m["op"].as_str().unwrap_or("==");
        let left = &m["left"];
        let right = &m["right"];
        let v4 = p.daddr.is_ipv4();
        let hit = if let Some(k) = left.pointer("/meta/key").and_then(Value::as_str) {
            match k {
                "iifname" => str_in(right, p.iif),
                "oifname" => str_in(right, p.oif),
                "nfproto" => str_in(right, if v4 { "ipv4" } else { "ipv6" }),
                "l4proto" => str_in(right, p.l4),
                other => panic!("meta {other}"),
            }
        } else if left.pointer("/ct/key").is_some() {
            str_in(&serde_json::json!({"set": right}), p.ct) || str_in(right, p.ct)
        } else if let Some(pl) = left.get("payload") {
            match (pl["protocol"].as_str().unwrap_or(""), pl["field"].as_str().unwrap_or("")) {
                ("ip", "daddr") => v4 && addr_in(right, p.daddr),
                ("ip6", "daddr") => !v4 && addr_in(right, p.daddr),
                ("udp", "dport") => p.l4 == "udp" && num_in(right, p.dport as u64),
                ("tcp", "dport") => p.l4 == "tcp" && num_in(right, p.dport as u64),
                ("th", "dport") => num_in(right, p.dport as u64),
                other => panic!("payload {other:?}"),
            }
        } else {
            panic!("left {left}")
        };
        // a protocol field of another family never matches, also not with !=
        let family_gate = match left.get("payload").and_then(|pl| pl["protocol"].as_str()) {
            Some("ip") => v4,
            Some("ip6") => !v4,
            _ => true,
        };
        family_gate && if op == "!=" { !hit } else { hit }
    }

    /// The verdict the ruleset gives a packet ("accept" or "drop").
    pub fn verdict(rs: &Value, p: &Packet) -> String {
        let cmds = rs["nftables"].as_array().unwrap();
        let chain = cmds
            .iter()
            .filter_map(|c| c.pointer("/add/chain"))
            .find(|c| c["hook"] == p.hook && c["family"] == "inet")
            .expect("no base chain");
        let name = chain["name"].as_str().unwrap();
        for r in
            cmds.iter().filter_map(|c| c.pointer("/add/rule")).filter(|r| r["chain"] == name && r["family"] == "inet")
        {
            let mut ok = true;
            let mut v = None;
            for e in r["expr"].as_array().unwrap() {
                if let Some(m) = e.get("match") {
                    if !matches(m, p) {
                        ok = false;
                        break;
                    }
                } else if e.get("accept").is_some() {
                    v = Some("accept");
                } else if e.get("drop").is_some() {
                    v = Some("drop");
                }
            }
            if ok && let Some(v) = v {
                return v.into();
            }
        }
        chain["policy"].as_str().unwrap().into()
    }
}

#[cfg(test)]
mod semantics {
    use super::eval::{Packet, verdict};
    use super::*;
    use crate::fixtures::{PROFILE, caps3, host, secrets};
    use crate::host::HostAddr;
    use crate::net::IfAddr;
    use crate::plan::plan;

    /// The example profile with eth0 on a public subnet (so that the
    /// uplink's own LAN is not inside 10/8 already).
    fn setup(edit: impl FnOnce(&mut Profile)) -> (Value, crate::plan::Plan) {
        let mut p = Profile::from_toml(PROFILE).unwrap();
        edit(&mut p);
        let mut s = secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        let mut h = host();
        h.addrs = vec![
            HostAddr { ifname: "eth0".into(), addr: IfAddr::V4 { addr: "203.0.113.5".parse().unwrap(), len: 24 } },
            HostAddr { ifname: "eth0".into(), addr: IfAddr::V6 { addr: "2001:db8:5::5".parse().unwrap(), len: 64 } },
        ];
        h.routes.iter_mut().for_each(|r| r.gateway = Some("203.0.113.1".parse().unwrap()));
        let pl = plan(&p, Some(&s), &caps3(), &h, &[]);
        assert!(!pl.has_errors(), "{:#?}", pl.diags);
        (pl.nft.clone(), pl)
    }

    #[test]
    fn what_goes_where() {
        let (rs, pl) = setup(|_| {});
        let gw = |net: &str| pl.networks.iter().find(|n| n.id == net).unwrap().v4[0].2.to_string();
        // guest -> internet: yes; guest -> the uplink's own LAN, private space: no
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "198.51.100.7")), "accept");
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "203.0.113.9")), "drop", "the uplink's subnet");
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "192.168.1.1")), "drop");
        // no policy guest -> lab, nor to a foreign interface (catch-all)
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "axw0a1", "10.42.2.5")), "drop");
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "docker0", "172.17.0.2")), "drop");
        // foreign traffic is not ours
        assert_eq!(verdict(&rs, &Packet::fwd("eth0", "docker0", "172.17.0.2")), "accept");
        // NAT without nat66: no IPv6 out
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "2001:db8:99::1")), "drop");
        // replies come back
        let mut reply = Packet::fwd("eth0", "axw0a0", "10.42.1.100");
        reply.ct = "established";
        assert_eq!(verdict(&rs, &reply), "accept");
        // isolated clients: no hairpin through the router
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "axw0a0", "10.42.1.101")), "drop");
        // the host: guest only DHCP and DNS at its own router; lab also SSH
        assert_eq!(verdict(&rs, &Packet::input("axw0a0", "255.255.255.255", "udp", 67)), "accept");
        assert_eq!(verdict(&rs, &Packet::input("axw0a0", &gw("guest"), "udp", 53)), "accept");
        assert_eq!(verdict(&rs, &Packet::input("axw0a0", &gw("lab"), "udp", 53)), "drop", "another network's DNS");
        assert_eq!(verdict(&rs, &Packet::input("axw0a0", &gw("guest"), "tcp", 22)), "drop", "host_access none");
        assert_eq!(verdict(&rs, &Packet::input("axw0a1", &gw("lab"), "tcp", 22)), "accept", "host_access ssh");
        assert_eq!(verdict(&rs, &Packet::input("axw0a1", &gw("lab"), "tcp", 80)), "drop");
        // the host's own uplink is not touched
        assert_eq!(verdict(&rs, &Packet::input("eth0", "203.0.113.5", "tcp", 22)), "accept");
    }

    #[test]
    fn deny_wins_and_nat66() {
        // eth0 in two zones: guest -> wan internet, guest -> other deny
        let (rs, _) = setup(|p| {
            p.zones.push(crate::profile::Zone {
                id: "other".into(),
                kind: crate::profile::ZoneKind::Uplink,
                interfaces: vec!["eth0".into()],
                host_access: crate::profile::HostAccess::None,
            });
            p.policies.push(crate::profile::Policy { from: "guest".into(), to: "other".into(), action: Action::Deny });
        });
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "198.51.100.7")), "drop", "deny first");
        let (rs, _) = setup(|p| p.settings.nat66 = true);
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "2001:db8:99::1")), "accept");
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "2001:db8:5::9")), "drop", "the uplink's own IPv6 LAN");
        assert_eq!(verdict(&rs, &Packet::fwd("axw0a0", "eth0", "fd00::1")), "drop");
    }

    #[test]
    fn guards() {
        let (mut rs, pl) = setup(|_| {});
        let ours = ours(&pl);
        let extra = guard_rules(&["eth0".into()], true, &ours);
        rs["nftables"].as_array_mut().unwrap().extend(extra);
        assert_eq!(verdict(&rs, &Packet::fwd("eth0", "wg0", "10.9.0.1")), "drop", "a LAN neighbour into the VPN");
        assert_eq!(verdict(&rs, &Packet::fwd("eth0", "axw0a0", "10.42.1.5")), "drop", "no policy into guest");
        let mut reply = Packet::fwd("eth0", "axw0a0", "10.42.1.100");
        reply.ct = "established";
        assert_eq!(verdict(&rs, &reply), "accept");
        assert_eq!(verdict(&rs, &Packet::fwd("wg0", "docker0", "fd00::1")), "drop", "IPv6 between foreign interfaces");
        assert_eq!(verdict(&rs, &Packet::fwd("wg0", "docker0", "10.1.1.1")), "accept", "foreign IPv4 not guarded here");
        assert!(only_our_table(&rs));
    }
}
