//! Route and policy suggestions (docs/DESIGN.md § 5.5): each with an id, a
//! title, an explanation and the exact change it makes to the profile (or
//! none, when it only explains).

use serde::{Deserialize, Serialize};

use crate::host::HostState;
use crate::plan::{Level, Plan};
use crate::profile::{Action, HostAccess, Policy, Profile, Role, SubnetSel, Zone, ZoneKind};
use crate::text::{arg, tr};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "change")]
pub enum Change {
    AddPolicy {
        from: String,
        to: String,
        action: Action,
    },
    /// A new uplink zone with a system interface, and a policy to it.
    AddUplink {
        zone: String,
        ifname: String,
        from: String,
        action: Action,
    },
    SetSubnetAuto {
        network: String,
    },
    EnableNat66,
    /// Nothing to change: an explanation.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    pub id: String,
    pub title: String,
    pub explanation: String,
    pub change: Change,
}

/// The suggestions for a profile and its plan on this host.
pub fn suggest(profile: &Profile, plan: &Plan, host: &HostState) -> Vec<Suggestion> {
    let mut out = Vec::new();
    let uplinks: Vec<&Zone> = profile.zones.iter().filter(|z| z.kind == ZoneKind::Uplink).collect();
    let default_dev = host.default_uplinks().iter().find(|r| !r.v6).and_then(|r| r.dev.clone());
    for z in profile.zones.iter().filter(|z| z.kind == ZoneKind::Internal) {
        let serving = profile.networks.iter().any(|n| n.enabled && n.zone == z.id && n.serves());
        if !serving {
            continue;
        }
        let out_edge = profile
            .policies
            .iter()
            .any(|p| p.from == z.id && p.action != Action::Deny && uplinks.iter().any(|u| u.id == p.to));
        if out_edge {
            continue;
        }
        if let Some(u) = uplinks.first() {
            out.push(Suggestion {
                id: format!("nat-{}-{}", z.id, u.id),
                title: tr("suggest.nat.title", &[("zone", arg(&z.id)), ("uplink", arg(&u.id))]).text,
                explanation: tr(
                    "suggest.nat.text",
                    &[
                        ("zone", arg(&z.id)),
                        ("uplink", arg(&u.id)),
                        ("internet", arg(Action::Internet.label())),
                        ("nat", arg(Action::Nat.label())),
                    ],
                )
                .text,
                change: Change::AddPolicy { from: z.id.clone(), to: u.id.clone(), action: Action::Internet },
            });
        } else if let Some(dev) = &default_dev {
            let zone = if profile.zone("wan").is_none() { "wan".to_string() } else { format!("wan-{dev}") };
            out.push(Suggestion {
                id: format!("nat-{}-{dev}", z.id),
                title: tr("suggest.default.title", &[("dev", arg(dev)), ("zone", arg(&z.id))]).text,
                explanation: tr(
                    "suggest.default.text",
                    &[
                        ("dev", arg(dev)),
                        ("uplink", arg(&zone)),
                        ("zone", arg(&z.id)),
                        ("internet", arg(Action::Internet.label())),
                    ],
                )
                .text,
                change: Change::AddUplink { zone, ifname: dev.clone(), from: z.id.clone(), action: Action::Internet },
            });
        }
    }
    // policy routing that the plan set up, explained
    for r in plan.routes.iter().filter(|r| r.dst.is_none()) {
        let users: Vec<&str> = plan.rules.iter().filter(|x| x.table == r.table).map(|x| x.src.as_str()).collect();
        out.push(Suggestion {
            id: format!("policy-routing-{}", r.dev),
            title: tr("suggest.routing.title", &[("users", arg(users.join(", "))), ("dev", arg(&r.dev))]).text,
            explanation: tr(
                "suggest.routing.text",
                &[
                    ("dev", arg(&r.dev)),
                    (
                        "default",
                        arg(default_dev
                            .as_ref()
                            .map(|d| format!(" {}", tr("suggest.routing.default_is", &[("dev", arg(d))]).text))
                            .unwrap_or_default()),
                    ),
                    ("users", arg(users.join(", "))),
                    ("table", arg(r.table)),
                    (
                        "gateway",
                        arg(match r.gateway {
                            crate::plan::Gateway::FromLease => format!(" {}", tr("suggest.routing.gw_lease", &[]).text),
                            crate::plan::Gateway::FromMain => format!(" {}", tr("suggest.routing.gw_main", &[]).text),
                            _ => String::new(),
                        }),
                    ),
                ],
            )
            .text,
            change: Change::None,
        });
    }
    // station and AP on a one-channel radio
    for rp in &plan.radios {
        let roles: Vec<Role> = plan
            .interfaces
            .iter()
            .filter(|i| i.phy == rp.phy)
            .filter_map(|i| profile.network(&i.network).map(|n| n.role))
            .collect();
        let one_channel =
            plan.diags.iter().any(|d| d.subject == format!("radio:{}", rp.id) && d.key == "plan.radio.one_channel");
        if roles.contains(&Role::Station) && roles.iter().any(|r| *r != Role::Station) && one_channel {
            out.push(Suggestion {
                id: format!("separate-uplink-{}", rp.id),
                title: tr("suggest.second_card.title", &[("radio", arg(&rp.id))]).text,
                explanation: tr("suggest.second_card.text", &[("phy", arg(&rp.phy_name))]).text,
                change: Change::None,
            });
        }
    }
    // subnet clashes
    for d in plan.diags.iter().filter(|d| d.level == Level::Error && d.key == "plan.addr.overlap") {
        if let Some(net) = d.subject.strip_prefix("network:") {
            out.push(Suggestion {
                id: format!("subnet-auto-{net}"),
                title: tr("suggest.subnet.title", &[("network", arg(net))]).text,
                explanation: tr(
                    "suggest.subnet.text",
                    &[("problem", arg(&d.message)), ("pool", arg(profile.settings.ipv4_pool))],
                )
                .text,
                change: Change::SetSubnetAuto { network: net.to_string() },
            });
        }
    }
    // IPv6 to the internet
    let v6_uplink = host.default_uplinks().iter().any(|r| r.v6);
    let v6_inside = plan.networks.iter().any(|n| !n.v6.is_empty());
    let nat_edges = profile.policies.iter().any(|p| matches!(p.action, Action::Nat | Action::Internet));
    if v6_uplink && v6_inside && nat_edges && !profile.settings.nat66 {
        out.push(Suggestion {
            id: "ipv6-internet".into(),
            title: tr("suggest.v6.title", &[]).text,
            explanation: tr("suggest.v6.text", &[]).text,
            change: Change::EnableNat66,
        });
    }
    for f in &host.foreign_forward_drop {
        out.push(Suggestion {
            id: format!("foreign-firewall-{}", f.replace(' ', "-")),
            title: tr("suggest.foreign.title", &[("chain", arg(f))]).text,
            explanation: tr("suggest.foreign.text", &[("chain", arg(f))]).text,
            change: Change::None,
        });
    }
    out
}

/// The profile with a suggestion's change made.
pub fn apply(profile: &Profile, change: &Change) -> Result<Profile, String> {
    let mut p = profile.clone();
    match change {
        Change::AddPolicy { from, to, action } => {
            if p.policies.iter().any(|x| &x.from == from && &x.to == to) {
                return Err(tr("suggest.err.policy_exists", &[("from", arg(from)), ("to", arg(to))]).text);
            }
            p.policies.push(Policy { from: from.clone(), to: to.clone(), action: *action });
        }
        Change::AddUplink { zone, ifname, from, action } => {
            if p.zone(zone).is_some() {
                return Err(tr("suggest.err.zone_exists", &[("zone", arg(zone))]).text);
            }
            p.zones.push(Zone {
                id: zone.clone(),
                kind: ZoneKind::Uplink,
                interfaces: vec![ifname.clone()],
                host_access: HostAccess::None,
            });
            p.policies.push(Policy { from: from.clone(), to: zone.clone(), action: *action });
        }
        Change::SetSubnetAuto { network } => {
            let n = p
                .networks
                .iter_mut()
                .find(|n| &n.id == network)
                .ok_or_else(|| tr("suggest.err.no_network", &[("network", arg(network))]).text)?;
            n.ipv4 = SubnetSel::Auto;
        }
        Change::EnableNat66 => p.settings.nat66 = true,
        Change::None => {}
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{PROFILE, caps3, host, secrets};
    use crate::plan::plan;

    #[test]
    fn suggestions() {
        let mut s = secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        // without policies: one suggestion per internal zone
        let mut p = crate::profile::Profile::from_toml(PROFILE).unwrap();
        p.policies.clear();
        let pl = plan(&p, Some(&s), &caps3(), &host(), &[]);
        let sug = suggest(&p, &pl, &host());
        let nat: Vec<&Suggestion> = sug.iter().filter(|x| x.id.starts_with("nat-")).collect();
        assert_eq!(nat.len(), 2, "{sug:#?}");
        let p2 = apply(&p, &nat[0].change).unwrap();
        assert_eq!(p2.policies.len(), 1);
        assert!(apply(&p2, &nat[0].change).is_err(), "not twice");
        // no uplink zone at all: the host's default route is offered
        let mut p3 = p.clone();
        p3.zones.retain(|z| z.kind != ZoneKind::Uplink);
        p3.networks.retain(|n| n.role != Role::Station);
        let pl3 = plan(&p3, Some(&s), &caps3(), &host(), &[]);
        let sug3 = suggest(&p3, &pl3, &host());
        let add = sug3.iter().find(|x| matches!(x.change, Change::AddUplink { .. })).unwrap();
        let p4 = apply(&p3, &add.change).unwrap();
        assert!(p4.zone("wan").unwrap().interfaces == vec!["eth0"]);
        // the profile's lab -> wan2 (a station) is policy routing, explained
        let full = crate::profile::Profile::from_toml(PROFILE).unwrap();
        let plf = plan(&full, Some(&s), &caps3(), &host(), &[]);
        let sf = suggest(&full, &plf, &host());
        assert!(sf.iter().any(|x| x.id == "policy-routing-axw1s0" && x.explanation.contains("suppress_prefixlength")));
    }
}
