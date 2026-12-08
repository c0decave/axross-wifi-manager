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
    let ours: Vec<String> = {
        let mut v: Vec<String> = plan.interfaces.iter().map(|i| i.name.clone()).collect();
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
    if !dns_ifs.is_empty() {
        let v: Vec<String> = dns_ifs.into_iter().collect();
        cmds.push(rule(
            "input",
            vec![ifmatch("iifname", &v), l4proto(&["tcp", "udp"]), dport("th", &[53]), verdict("accept")],
            "DNS",
        ));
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
                    let set6: Vec<Value> =
                        merge_v6(PRIVATE_V6.to_vec()).iter().map(|n| prefix(n.addr, n.len)).collect();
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
    json!({"nftables": cmds})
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
                if fam.and_then(Value::as_str) != Some(FAMILY) || name.and_then(Value::as_str) != Some(TABLE) {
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
    use crate::plan::plan;
    use crate::plan::tests::{PROFILE, caps3, host, secrets};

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
