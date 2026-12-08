//! Route and policy suggestions (docs/DESIGN.md § 5.5): each with an id, a
//! title, an explanation and the exact change it makes to the profile (or
//! none, when it only explains).

use serde::{Deserialize, Serialize};

use crate::host::HostState;
use crate::plan::{Level, Plan};
use crate::profile::{Action, HostAccess, Policy, Profile, Role, SubnetSel, Zone, ZoneKind};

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
                title: format!("Let {} reach the internet through {}", z.id, u.id),
                explanation: format!(
                    "Clients in {} have no way out: no policy leads to an uplink. This adds {} -> {} as \"internet only\": forwarded with NAT (masquerade), but never to private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, link-local) or the uplink's own LAN. Choose \"allow + NAT\" instead if they should also reach the uplink's LAN.",
                    z.id, z.id, u.id
                ),
                change: Change::AddPolicy { from: z.id.clone(), to: u.id.clone(), action: Action::Internet },
            });
        } else if let Some(dev) = &default_dev {
            let zone = if profile.zone("wan").is_none() { "wan".to_string() } else { format!("wan-{dev}") };
            out.push(Suggestion {
                id: format!("nat-{}-{dev}", z.id),
                title: format!("Use {dev} (the host's default route) as the uplink for {}", z.id),
                explanation: format!(
                    "The host reaches the internet through {dev}. This adds an uplink zone {zone} holding {dev} and the policy {} -> {zone} \"internet only\" (NAT, no private destinations). {dev} itself stays with the system: only the forwarding and NAT rules are ours.",
                    z.id
                ),
                change: Change::AddUplink { zone, ifname: dev.clone(), from: z.id.clone(), action: Action::Internet },
            });
        }
    }
    // policy routing that the plan set up, explained
    for r in plan.routes.iter().filter(|r| r.dst.is_none()) {
        let users: Vec<&str> = plan.rules.iter().filter(|x| x.table == r.table).map(|x| x.src.as_str()).collect();
        out.push(Suggestion {
            id: format!("policy-routing-{}", r.dev),
            title: format!("{} leaves through {} by policy routing", users.join(", "), r.dev),
            explanation: format!(
                "{} is not the host's default uplink{}. So traffic from {} is routed by its source: a rule \"from SUBNET lookup main suppress_prefixlength 0\" keeps local routes, then \"from SUBNET lookup {}\" sends the rest to a table whose only route is the default via {}{}. The host's own traffic is unchanged.",
                r.dev,
                default_dev.as_ref().map(|d| format!(" ({d} is)")).unwrap_or_default(),
                users.join(", "),
                r.table,
                r.dev,
                match r.gateway {
                    crate::plan::Gateway::FromLease => " (its gateway is taken from its DHCP lease and followed; dhcpcd itself installs no routes)",
                    crate::plan::Gateway::FromMain => " (its gateway is taken from the main table and followed)",
                    _ => "",
                }
            ),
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
        let one_channel = plan
            .diags
            .iter()
            .any(|d| d.subject == format!("radio:{}", rp.id) && d.message.contains("must use the channel"));
        if roles.contains(&Role::Station) && roles.iter().any(|r| *r != Role::Station) && one_channel {
            out.push(Suggestion {
                id: format!("separate-uplink-{}", rp.id),
                title: format!("Use a second card for the uplink on {}", rp.id),
                explanation: format!(
                    "{} has one channel at a time: the AP has to sit on the channel of the network the station joins, and restarts when that changes (roaming, DFS). A second stick for the uplink keeps the AP stable.",
                    rp.phy_name
                ),
                change: Change::None,
            });
        }
    }
    // subnet clashes
    for d in plan.diags.iter().filter(|d| d.level == Level::Error && d.message.contains("overlaps")) {
        if let Some(net) = d.subject.strip_prefix("network:") {
            out.push(Suggestion {
                id: format!("subnet-auto-{net}"),
                title: format!("Give {net} a free subnet"),
                explanation: format!(
                    "{} This sets its subnet to \"auto\": the next free one from the pool {}.",
                    d.message, profile.settings.ipv4_pool
                ),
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
            title: "IPv6 inside reaches only the local networks".into(),
            explanation: "The host has IPv6 to the internet, the networks get unique local addresses (ULA), and nothing gives them a public prefix. As it is, their IPv6 stays local and internet traffic goes over IPv4 (clients prefer IPv4 for public destinations when they only have ULA). Alternatively NAT66 masquerades their IPv6 behind the uplink's address: it works, but hides the clients and breaks end-to-end IPv6. This change switches NAT66 on.".into(),
            change: Change::EnableNat66,
        });
    }
    for f in &host.foreign_forward_drop {
        out.push(Suggestion {
            id: format!("foreign-firewall-{}", f.replace(' ', "-")),
            title: format!("{f} drops forwarded traffic"),
            explanation: format!(
                "Another firewall's chain ({f}) has policy drop on the forward hook. nftables evaluates every base chain and a drop is final, so our accept cannot pass traffic through it. Allow the axw* interfaces there yourself (for firewalld: put them in a zone with forwarding; for ufw: `ufw route allow in on axw0a0`). axross-wifi-manager never changes other tables."
            ),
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
                return Err(format!("there is already a policy {from} -> {to}"));
            }
            p.policies.push(Policy { from: from.clone(), to: to.clone(), action: *action });
        }
        Change::AddUplink { zone, ifname, from, action } => {
            if p.zone(zone).is_some() {
                return Err(format!("there is already a zone {zone}"));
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
            let n = p.networks.iter_mut().find(|n| &n.id == network).ok_or_else(|| format!("no network {network}"))?;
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
