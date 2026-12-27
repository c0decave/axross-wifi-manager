//! Does a set of interfaces fit a radio? The kernel's rule, so that a plan
//! the GUI or CLI accepts is one the kernel accepts too.
//!
//! The rule is `cfg80211_iter_combinations` (Linux `net/wireless/util.c`)
//! together with its caller `ieee80211_check_combinations`
//! (`net/mac80211/util.c`):
//!
//! - software interface types (`NL80211_ATTR_SOFTWARE_IFTYPES`, usually
//!   monitor and AP/VLAN) are not counted;
//! - one interface without radar detection is always allowed;
//! - otherwise some combination must hold: the total is at most
//!   `max_interfaces`, the number of different channels at most
//!   `num_channels`; for every used type, every limit naming that type must
//!   still hold all interfaces of the type (and is used up by them); every
//!   used type must be named by some limit of the combination; the radar
//!   widths needed must all be in `radar_detect_widths` (and the DFS region
//!   in `radar_detect_regions` when that is given); with beacon intervals,
//!   their greatest common divisor must be at least `beacon_int_min_gcd`, or,
//!   when the combination has none, all intervals must be equal.

use serde::{Deserialize, Serialize};

use crate::caps::{ChanWidth, DfsRegion, IfType, IfaceCombination, Phy};
use crate::text::{arg, num, tr};

/// What a plan wants from one radio at once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComboRequest {
    /// One entry per interface.
    pub ifaces: Vec<IfType>,
    /// How many different channels they use.
    pub channels: u32,
    /// The widths of DFS channels in use (radar detection needed).
    pub radar_widths: Vec<ChanWidth>,
    pub region: Option<DfsRegion>,
    /// Beacon intervals (TU) of the beaconing interfaces (AP, mesh, IBSS).
    pub beacon_intervals: Vec<u32>,
    /// The fixed channel's frequency, when there is one: on a multi-radio
    /// wiphy it picks the physical radio whose combinations apply too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
}

/// The answer, with the reason for every combination that does not fit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "verdict")]
pub enum ComboVerdict {
    /// It fits: `combination` is the index of the first combination that
    /// holds, `None` when no combination is needed (a single interface, or
    /// only software types).
    Fits { combination: Option<usize> },
    /// It does not fit; one reason per combination, or one overall.
    DoesNotFit { reasons: Vec<String> },
}

impl ComboVerdict {
    pub fn fits(&self) -> bool {
        matches!(self, ComboVerdict::Fits { .. })
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

fn bit(t: IfType) -> u64 {
    let n = t.to_nl();
    if n < 64 { 1u64 << n } else { 0 }
}

/// Check a request against a radio.
pub fn check(phy: &Phy, req: &ComboRequest) -> ComboVerdict {
    for t in &req.ifaces {
        if !phy.supports(*t) {
            return ComboVerdict::DoesNotFit {
                reasons: vec![tr("combo.no_type", &[("phy", arg(&phy.name)), ("type", arg(t.label()))]).text],
            };
        }
    }
    let counted: Vec<IfType> = req.ifaces.iter().copied().filter(|t| !phy.software_iftypes.contains(t)).collect();
    let radar = !req.radar_widths.is_empty();
    if counted.is_empty() && !radar {
        return ComboVerdict::Fits { combination: None };
    }
    if counted.len() == 1 && !radar && req.channels <= 1 {
        return ComboVerdict::Fits { combination: None };
    }
    if phy.combinations.is_empty() {
        return ComboVerdict::DoesNotFit {
            reasons: vec![tr(if radar { "combo.none_radar" } else { "combo.none" }, &[("phy", arg(&phy.name))]).text],
        };
    }
    let mut reasons = Vec::new();
    let mut fits = None;
    for (i, c) in phy.combinations.iter().enumerate() {
        match why_not(c, &counted, req) {
            None => {
                fits = Some(i);
                break;
            }
            Some(r) => reasons.push(tr("combo.prefix", &[("index", arg(i + 1)), ("reason", arg(r))]).text),
        }
    }
    let Some(i) = fits else { return ComboVerdict::DoesNotFit { reasons } };
    // a multi-radio wiphy: the physical radio of the channel must allow it
    // too (mac80211 checks both)
    if !phy.radios.is_empty() {
        let radios: Vec<_> = match req.freq_mhz {
            Some(f) => phy.radios.iter().filter(|r| r.covers(f)).collect(),
            None => phy.radios.iter().collect(),
        };
        if radios.is_empty() {
            return ComboVerdict::DoesNotFit {
                reasons: vec![
                    tr("combo.no_radio_serves", &[("phy", arg(&phy.name)), ("mhz", arg(req.freq_mhz.unwrap_or(0)))])
                        .text,
                ],
            };
        }
        let mut per_radio = Vec::new();
        let ok = radios.iter().any(|r| {
            r.combinations.is_empty()
                || r.combinations.iter().enumerate().any(|(j, c)| match why_not(c, &counted, req) {
                    None => true,
                    Some(why) => {
                        per_radio.push(
                            tr(
                                "combo.radio_prefix",
                                &[("radio", arg(r.index)), ("index", arg(j + 1)), ("reason", arg(why))],
                            )
                            .text,
                        );
                        false
                    }
                })
        });
        if !ok {
            return ComboVerdict::DoesNotFit { reasons: per_radio };
        }
    }
    ComboVerdict::Fits { combination: Some(i) }
}

/// Only the type rule (no channels, radar, beacons): used by the capability
/// summary.
pub fn fits_types(c: &IfaceCombination, ifaces: &[IfType], software: &[IfType]) -> bool {
    let counted: Vec<IfType> = ifaces.iter().copied().filter(|t| !software.contains(t)).collect();
    type_rule(c, &counted).is_none()
}

fn type_rule(c: &IfaceCombination, counted: &[IfType]) -> Option<String> {
    if counted.len() as u64 > c.max_interfaces as u64 {
        return Some(tr("combo.too_many", &[("count", num(counted.len())), ("max", arg(c.max_interfaces))]).text);
    }
    let mut left: Vec<u64> = c.limits.iter().map(|l| l.max as u64).collect();
    let mut all_types = 0u64;
    let mut used = 0u64;
    let mut types: Vec<IfType> = counted.to_vec();
    types.sort();
    types.dedup();
    for l in &c.limits {
        for t in &l.types {
            all_types |= bit(*t);
        }
    }
    for t in &types {
        used |= bit(*t);
        let n = counted.iter().filter(|x| *x == t).count() as u64;
        for (j, l) in c.limits.iter().enumerate() {
            if !l.types.contains(t) {
                continue;
            }
            if left[j] < n {
                return Some(
                    tr(
                        "combo.group_limit",
                        &[("count", num(l.max as usize)), ("type", arg(t.label())), ("wanted", arg(n))],
                    )
                    .text,
                );
            }
            left[j] -= n;
        }
    }
    if all_types & used != used {
        let missing: Vec<String> = types.iter().filter(|t| all_types & bit(**t) == 0).map(|t| t.label()).collect();
        return Some(tr("combo.missing_types", &[("types", arg(missing.join(", ")))]).text);
    }
    None
}

fn why_not(c: &IfaceCombination, counted: &[IfType], req: &ComboRequest) -> Option<String> {
    if req.channels > c.num_channels {
        return Some(tr("combo.channels", &[("count", num(req.channels as usize)), ("max", arg(c.num_channels))]).text);
    }
    if let Some(r) = type_rule(c, counted) {
        return Some(r);
    }
    for w in &req.radar_widths {
        if !c.radar_detect_widths.contains(w) {
            return Some(tr("combo.no_radar_width", &[("width", arg(w.label()))]).text);
        }
    }
    // (the kernel takes an unknown region as "unset": BIT(NL80211_DFS_UNSET))
    let region = req.region.unwrap_or(DfsRegion::Unset);
    if !req.radar_widths.is_empty() && !c.radar_detect_regions.is_empty() && !c.radar_detect_regions.contains(&region) {
        return Some(tr("combo.no_radar_region", &[("region", arg(region.label()))]).text);
    }
    let bis: Vec<u32> = req.beacon_intervals.iter().copied().filter(|b| *b > 0).collect();
    if let Some(first) = bis.first() {
        let g = bis.iter().fold(*first, |a, b| gcd(a, *b));
        let different = bis.iter().any(|b| b != first);
        match c.beacon_int_min_gcd {
            Some(min) if min > 0 && g < min => {
                return Some(tr("combo.beacon_gcd", &[("min", arg(min))]).text);
            }
            Some(min) if min > 0 => {}
            _ if different => return Some(tr("combo.beacon_equal", &[]).text),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caps::IfaceLimit;

    /// mac80211_hwsim's combination (drivers/net/wireless/virtual/
    /// mac80211_hwsim.c, Linux v6.12, `mac80211_hwsim_new_radio`), with the
    /// default `channels=1`: IBSS max 1; station, P2P client, AP, P2P GO and
    /// mesh max 2048; total 2049; one channel.
    pub(crate) fn hwsim_phy() -> Phy {
        let mut p = Phy::new(0);
        p.supported_iftypes = vec![
            IfType::Adhoc,
            IfType::Station,
            IfType::Ap,
            IfType::ApVlan,
            IfType::Monitor,
            IfType::MeshPoint,
            IfType::P2pClient,
            IfType::P2pGo,
            IfType::Ocb,
        ];
        p.software_iftypes = vec![IfType::ApVlan, IfType::Monitor];
        p.combinations = vec![IfaceCombination {
            limits: vec![
                IfaceLimit { max: 1, types: vec![IfType::Adhoc] },
                IfaceLimit {
                    max: 2048,
                    types: vec![IfType::Station, IfType::Ap, IfType::MeshPoint, IfType::P2pClient, IfType::P2pGo],
                },
            ],
            max_interfaces: 2049,
            num_channels: 1,
            sta_ap_bi_match: false,
            radar_detect_widths: vec![
                ChanWidth::W20NoHt,
                ChanWidth::W20,
                ChanWidth::W40,
                ChanWidth::W80,
                ChanWidth::W160,
                ChanWidth::W5,
                ChanWidth::W10,
            ],
            radar_detect_regions: vec![],
            beacon_int_min_gcd: None,
        }];
        p
    }

    /// A combination shaped like many USB sticks' (one station plus a few
    /// APs on one channel); only the rule is under test here, not a driver.
    fn small_phy() -> Phy {
        let mut p = hwsim_phy();
        p.combinations = vec![IfaceCombination {
            limits: vec![
                IfaceLimit { max: 1, types: vec![IfType::Station] },
                IfaceLimit { max: 2, types: vec![IfType::Ap, IfType::MeshPoint] },
            ],
            max_interfaces: 3,
            num_channels: 1,
            sta_ap_bi_match: true,
            radar_detect_widths: vec![],
            radar_detect_regions: vec![],
            beacon_int_min_gcd: None,
        }];
        p
    }

    #[test]
    fn single_interface_needs_no_combination() {
        let mut p = small_phy();
        p.combinations.clear();
        let r = ComboRequest { ifaces: vec![IfType::Ap], channels: 1, ..Default::default() };
        assert_eq!(check(&p, &r), ComboVerdict::Fits { combination: None });
        let r2 = ComboRequest { ifaces: vec![IfType::Ap, IfType::Station], channels: 1, ..Default::default() };
        assert!(!check(&p, &r2).fits());
    }

    #[test]
    fn software_types_are_free() {
        let p = small_phy();
        let r = ComboRequest {
            ifaces: vec![IfType::Monitor, IfType::Monitor, IfType::Station],
            channels: 1,
            ..Default::default()
        };
        assert!(check(&p, &r).fits());
    }

    #[test]
    fn limits_and_totals() {
        let p = small_phy();
        let ok =
            ComboRequest { ifaces: vec![IfType::Station, IfType::Ap, IfType::Ap], channels: 1, ..Default::default() };
        assert_eq!(check(&p, &ok), ComboVerdict::Fits { combination: Some(0) });
        let three_aps =
            ComboRequest { ifaces: vec![IfType::Ap, IfType::Ap, IfType::Ap], channels: 1, ..Default::default() };
        let v = check(&p, &three_aps);
        assert!(!v.fits(), "{v:?}");
        // AP and mesh share one limit of 2: two APs and a mesh do not fit
        let shared =
            ComboRequest { ifaces: vec![IfType::Ap, IfType::Ap, IfType::MeshPoint], channels: 1, ..Default::default() };
        assert!(!check(&p, &shared).fits());
        let two_channels =
            ComboRequest { ifaces: vec![IfType::Station, IfType::Ap], channels: 2, ..Default::default() };
        assert!(!check(&p, &two_channels).fits());
    }

    #[test]
    fn type_outside_every_limit() {
        let p = small_phy();
        let r = ComboRequest { ifaces: vec![IfType::Adhoc, IfType::Station], channels: 1, ..Default::default() };
        match check(&p, &r) {
            ComboVerdict::DoesNotFit { reasons } => {
                assert!(reasons[0].contains("IBSS"), "{reasons:?}")
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn radar_and_beacons() {
        let p = hwsim_phy();
        let r = ComboRequest {
            ifaces: vec![IfType::Ap, IfType::Ap],
            channels: 1,
            radar_widths: vec![ChanWidth::W80],
            beacon_intervals: vec![100, 200],
            ..Default::default()
        };
        // no beacon_int_min_gcd: intervals must be equal
        assert!(!check(&p, &r).fits());
        let r2 = ComboRequest { beacon_intervals: vec![100, 100], ..r.clone() };
        assert!(check(&p, &r2).fits());
        let r3 = ComboRequest { radar_widths: vec![ChanWidth::W320], ..r2 };
        assert!(!check(&p, &r3).fits());
        let mut gcd_phy = hwsim_phy();
        gcd_phy.combinations[0].beacon_int_min_gcd = Some(100);
        assert!(check(&gcd_phy, &r).fits());
        let r4 = ComboRequest { beacon_intervals: vec![100, 150], ..r };
        assert!(!check(&gcd_phy, &r4).fits());
    }

    #[test]
    fn an_unknown_dfs_region_counts_as_unset() {
        let mut p = hwsim_phy();
        p.combinations[0].radar_detect_regions = vec![DfsRegion::Etsi];
        let r = ComboRequest {
            ifaces: vec![IfType::Ap, IfType::Ap],
            channels: 1,
            radar_widths: vec![ChanWidth::W20],
            ..Default::default()
        };
        // the kernel checks BIT(NL80211_DFS_UNSET) when no region is set
        assert!(!check(&p, &r).fits());
        assert!(check(&p, &ComboRequest { region: Some(DfsRegion::Etsi), ..r.clone() }).fits());
        p.combinations[0].radar_detect_regions.push(DfsRegion::Unset);
        assert!(check(&p, &r).fits());
    }

    #[test]
    fn a_multi_radio_wiphy_checks_the_radio_of_the_channel() {
        use crate::caps::WiphyRadio;
        // the wiphy as a whole allows four APs; the 2.4 GHz radio only one
        let mut p = hwsim_phy();
        let mut one = p.combinations[0].clone();
        one.limits = vec![IfaceLimit { max: 1, types: vec![IfType::Station, IfType::Ap] }];
        one.max_interfaces = 1;
        let four = p.combinations[0].clone();
        p.radios = vec![
            WiphyRadio { index: 0, freq_ranges_khz: vec![(2_400_000, 2_500_000)], combinations: vec![one] },
            WiphyRadio { index: 1, freq_ranges_khz: vec![(5_150_000, 5_895_000)], combinations: vec![four] },
        ];
        let two_aps = |f| ComboRequest {
            ifaces: vec![IfType::Ap, IfType::Ap],
            channels: 1,
            freq_mhz: Some(f),
            ..Default::default()
        };
        match check(&p, &two_aps(2437)) {
            ComboVerdict::DoesNotFit { reasons } => {
                assert!(reasons[0].starts_with("radio 0 combination 1"), "{reasons:?}")
            }
            v => panic!("{v:?}"),
        }
        assert!(check(&p, &two_aps(5180)).fits());
        assert!(!check(&p, &two_aps(5955)).fits(), "no radio serves 6 GHz here");
        // no fixed channel: some radio must allow it
        assert!(check(&p, &ComboRequest { freq_mhz: None, ..two_aps(0) }).fits());
        // a radio without combinations of its own adds no limit
        p.radios[0].combinations.clear();
        assert!(check(&p, &two_aps(2437)).fits());
    }

    #[test]
    fn hwsim_max_aps() {
        let p = hwsim_phy();
        assert_eq!(p.max_of(IfType::Ap), Some(2048));
        assert_eq!(p.max_of(IfType::Adhoc), Some(1));
        assert_eq!(p.max_of(IfType::Monitor), None);
        assert_eq!(small_phy().max_of(IfType::Ap), Some(2));
    }
}
