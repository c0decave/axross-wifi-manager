//! nl80211 over generic netlink: the radios' capabilities
//! (`NL80211_CMD_GET_WIPHY`, split dump), their interfaces
//! (`NL80211_CMD_GET_INTERFACE`) and the regulatory domain
//! (`NL80211_CMD_GET_REG`). Reading needs no privileges.
//!
//! The kernel's split dump (`NL80211_ATTR_SPLIT_WIPHY_DUMP`) sends each radio
//! in several messages, a band's channels possibly spread over more than one;
//! [`merge`] puts them back together.

use axross_wifi_core::caps::{
    Band, BandId, ChanWidth, Channel, Cipher, DfsRegion, DfsState, Features, HtCaps, IfType, IfaceCombination,
    IfaceLimit, IftypeData, MbssidConfig, NetIf, Phy, RegDomain, RegRule, VhtCaps, WiphyRadio, channel_number,
};

use crate::Error;
use crate::attr::{Attr, AttrWriter, Attrs};
use crate::genl;
use crate::msg::{self, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, RawMsg};
use crate::nl80211_consts as c;
use crate::transport::Transport;

/// The nl80211 family on this kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nl80211 {
    pub family: u16,
}

impl Nl80211 {
    pub fn resolve(t: &mut dyn Transport) -> Result<Nl80211, Error> {
        let family = genl::family_id(t, "nl80211")?;
        Ok(Nl80211 { family })
    }

    /// A request message for `cmd` with the given attributes.
    pub fn request(&self, cmd: u16, flags: u16, attrs: &[u8]) -> Vec<u8> {
        msg::build(self.family, NLM_F_REQUEST | flags, 0, 0, &msg::genl_payload(cmd as u8, 0, attrs))
    }

    fn dump(&self, t: &mut dyn Transport, cmd: u16, attrs: &[u8]) -> Result<Vec<RawMsg>, Error> {
        // an interrupted dump (the set changed meanwhile) is asked again
        crate::transport::dump(t, &self.request(cmd, NLM_F_DUMP, attrs))
    }

    /// Whether the kernel splits the wiphy dump (every kernel since 3.10).
    pub fn split_dump(&self, t: &mut dyn Transport) -> Result<bool, Error> {
        let req = self.request(c::CMD_GET_PROTOCOL_FEATURES, NLM_F_ACK, &[]);
        let replies = t.exchange(&req)?;
        for m in &replies {
            let (_, attrs) = m.genl()?;
            for a in Attrs::new(attrs) {
                let a = a?;
                if a.kind == c::ATTR_PROTOCOL_FEATURES {
                    return Ok(a.u32()? & 1 != 0);
                }
            }
        }
        Ok(false)
    }

    /// Every radio, merged from the (split) dump.
    pub fn wiphys(&self, t: &mut dyn Transport) -> Result<Vec<Phy>, Error> {
        let split = self.split_dump(t)?;
        let mut w = AttrWriter::new();
        if split {
            w.flag(c::ATTR_SPLIT_WIPHY_DUMP);
        }
        let replies = self.dump(t, c::CMD_GET_WIPHY, w.as_slice())?;
        let mut parts = Vec::new();
        for m in &replies {
            let (cmd, attrs) = m.genl()?;
            if cmd as u16 != c::CMD_NEW_WIPHY {
                continue;
            }
            parts.push(parse_wiphy(attrs)?);
        }
        Ok(merge(parts))
    }

    /// Every wireless interface.
    pub fn interfaces(&self, t: &mut dyn Transport) -> Result<Vec<(u32, NetIf)>, Error> {
        let replies = self.dump(t, c::CMD_GET_INTERFACE, &[])?;
        let mut out = Vec::new();
        for m in &replies {
            let (cmd, attrs) = m.genl()?;
            if cmd as u16 != c::CMD_NEW_INTERFACE {
                continue;
            }
            if let Some(i) = parse_interface(attrs)? {
                out.push(i);
            }
        }
        Ok(out)
    }

    /// The global regulatory domain, or a self-managed radio's own.
    pub fn regulatory(&self, t: &mut dyn Transport, wiphy: Option<u32>) -> Result<Option<RegDomain>, Error> {
        let mut w = AttrWriter::new();
        if let Some(i) = wiphy {
            w.u32(c::ATTR_WIPHY, i);
        }
        let replies = t.exchange(&self.request(c::CMD_GET_REG, NLM_F_ACK, w.as_slice()))?;
        for m in &replies {
            let (cmd, attrs) = m.genl()?;
            if cmd as u16 == c::CMD_GET_REG {
                return parse_reg(attrs);
            }
        }
        Ok(None)
    }
}

/// A radio as one message of the split dump describes it (a part).
#[derive(Clone, Debug)]
pub struct PhyPart {
    pub phy: Phy,
    /// Whether this part carried any of the list-valued attributes (so that
    /// an empty list in a later part does not erase an earlier one).
    pub has_iftypes: bool,
    pub has_software: bool,
    pub has_combinations: bool,
    /// `NL80211_ATTR_WIPHY_INTERFACE_COMBINATIONS`: on a multi-radio wiphy
    /// the combinations of all radios together (then the plain attribute
    /// holds only the first radio's).
    pub global_combinations: Option<Vec<IfaceCombination>>,
    pub has_ciphers: bool,
    pub has_commands: bool,
}

fn flag_list<'a>(a: &Attr<'a>) -> Result<Vec<IfType>, Error> {
    // a nested list of flags whose types are the interface types
    let mut v = Vec::new();
    for x in a.nested() {
        v.push(IfType::from_nl(x?.kind as u32));
    }
    v.sort();
    v.dedup();
    Ok(v)
}

fn mac_string(b: &[u8]) -> Option<String> {
    if b.len() != 6 {
        return None;
    }
    Some(b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"))
}

fn named_flags(bits: u32, table: &[(u32, &str)]) -> Vec<String> {
    let mut v: Vec<String> =
        table.iter().filter(|(b, _)| *b != 0 && bits & b == *b).map(|(_, n)| n.to_string()).collect();
    let known: u32 = table.iter().fold(0, |a, (b, _)| a | b);
    for i in 0..32 {
        if bits & (1 << i) != 0 && known & (1 << i) == 0 {
            v.push(format!("bit-{i}"));
        }
    }
    v
}

/// One `NL80211_CMD_NEW_WIPHY` message.
pub fn parse_wiphy(attrs: &[u8]) -> Result<PhyPart, Error> {
    let mut phy = Phy::new(u32::MAX);
    let mut part = PhyPart {
        phy: Phy::new(0),
        has_iftypes: false,
        has_software: false,
        has_combinations: false,
        global_combinations: None,
        has_ciphers: false,
        has_commands: false,
    };
    let mut have_index = false;
    let mut have_name = false;
    for a in Attrs::new(attrs) {
        let a = a?;
        match a.kind {
            c::ATTR_WIPHY => {
                phy.index = a.u32()?;
                have_index = true;
            }
            c::ATTR_WIPHY_NAME => {
                phy.name = a.string();
                have_name = true;
            }
            c::ATTR_MAC => phy.mac = mac_string(a.payload),
            c::ATTR_SUPPORTED_IFTYPES => {
                phy.supported_iftypes = flag_list(&a)?;
                part.has_iftypes = true;
            }
            c::ATTR_SOFTWARE_IFTYPES => {
                phy.software_iftypes = flag_list(&a)?;
                part.has_software = true;
            }
            c::ATTR_INTERFACE_COMBINATIONS => {
                for comb in a.nested() {
                    phy.combinations.push(parse_combination(&comb?)?);
                }
                part.has_combinations = true;
            }
            c::ATTR_WIPHY_INTERFACE_COMBINATIONS => {
                let mut v = Vec::new();
                for comb in a.nested() {
                    v.push(parse_combination(&comb?)?);
                }
                part.global_combinations.get_or_insert_with(Vec::new).extend(v);
            }
            c::ATTR_WIPHY_RADIOS => {
                for r in a.nested() {
                    phy.radios.push(parse_radio(&r?)?);
                }
            }
            c::ATTR_WIPHY_BANDS => {
                for b in a.nested() {
                    let b = b?;
                    phy.bands.push(parse_band(BandId::from_nl(b.kind as u32), &b)?);
                }
            }
            c::ATTR_CIPHER_SUITES => {
                phy.ciphers = a.payload.as_chunks::<4>().0.iter().map(|ch| Cipher(u32::from_ne_bytes(*ch))).collect();
                part.has_ciphers = true;
            }
            c::ATTR_MAX_NUM_SCAN_SSIDS => phy.max_scan_ssids = Some(a.uint()?),
            c::ATTR_MAX_AP_ASSOC_STA => phy.max_ap_assoc_sta = Some(a.uint()?),
            c::ATTR_DEVICE_AP_SME => phy.device_ap_sme = true,
            c::ATTR_WIPHY_SELF_MANAGED_REG => phy.self_managed_reg = true,
            c::ATTR_WIPHY_ANTENNA_AVAIL_TX => phy.antennas_tx = Some(a.uint()?),
            c::ATTR_WIPHY_ANTENNA_AVAIL_RX => phy.antennas_rx = Some(a.uint()?),
            c::ATTR_FEATURE_FLAGS => {
                phy.features.flags = named_flags(a.u32()?, c::FEATURE_FLAG_NAMES);
            }
            c::ATTR_EXT_FEATURES => {
                let mut ext = Vec::new();
                for (byte, v) in a.payload.iter().enumerate() {
                    for bit in 0..8 {
                        if v & (1 << bit) != 0 {
                            let idx = (byte * 8 + bit) as u32;
                            let name = c::EXT_FEATURE_NAMES
                                .iter()
                                .find(|(i, _)| *i == idx)
                                .map(|(_, n)| n.to_string())
                                .unwrap_or_else(|| format!("ext-{idx}"));
                            ext.push(name);
                        }
                    }
                }
                phy.features.ext = ext;
            }
            c::ATTR_SUPPORTED_COMMANDS => {
                for x in a.nested() {
                    let id = x?.uint()?;
                    let name = c::COMMAND_NAMES
                        .iter()
                        .find(|(i, _)| *i == id)
                        .map(|(_, n)| n.to_string())
                        .unwrap_or_else(|| format!("cmd-{id}"));
                    phy.commands.push(name);
                }
                part.has_commands = true;
            }
            c::ATTR_MBSSID_CONFIG => {
                let mut m = MbssidConfig { max_interfaces: None, max_ema_profile_periodicity: None };
                for x in a.nested() {
                    let x = x?;
                    match x.kind {
                        c::MBSSID_CONFIG_ATTR_MAX_INTERFACES => m.max_interfaces = Some(x.uint()?),
                        c::MBSSID_CONFIG_ATTR_MAX_EMA_PROFILE_PERIODICITY => {
                            m.max_ema_profile_periodicity = Some(x.uint()?)
                        }
                        _ => {}
                    }
                }
                phy.mbssid = Some(m);
            }
            _ => {}
        }
    }
    if !have_index {
        return Err(Error::Malformed("wiphy message without NL80211_ATTR_WIPHY".into()));
    }
    if !have_name {
        phy.name = String::new();
    }
    part.phy = phy;
    Ok(part)
}

fn parse_radio(a: &Attr<'_>) -> Result<WiphyRadio, Error> {
    let mut r = WiphyRadio { index: 0, freq_ranges_khz: Vec::new(), combinations: Vec::new() };
    for x in a.nested() {
        let x = x?;
        match x.kind {
            c::WIPHY_RADIO_ATTR_INDEX => r.index = x.uint()?,
            c::WIPHY_RADIO_ATTR_FREQ_RANGE => {
                let (mut start, mut end) = (None, None);
                for y in x.nested() {
                    let y = y?;
                    match y.kind {
                        c::WIPHY_RADIO_FREQ_ATTR_START => start = Some(y.uint()?),
                        c::WIPHY_RADIO_FREQ_ATTR_END => end = Some(y.uint()?),
                        _ => {}
                    }
                }
                if let (Some(s), Some(e)) = (start, end) {
                    r.freq_ranges_khz.push((s, e));
                }
            }
            c::WIPHY_RADIO_ATTR_INTERFACE_COMBINATION => r.combinations.push(parse_combination(&x)?),
            _ => {}
        }
    }
    Ok(r)
}

fn parse_combination(a: &Attr<'_>) -> Result<IfaceCombination, Error> {
    let mut comb = IfaceCombination {
        limits: Vec::new(),
        max_interfaces: 0,
        num_channels: 0,
        sta_ap_bi_match: false,
        radar_detect_widths: Vec::new(),
        radar_detect_regions: Vec::new(),
        beacon_int_min_gcd: None,
    };
    for x in a.nested() {
        let x = x?;
        match x.kind {
            c::IFACE_COMB_LIMITS => {
                for l in x.nested() {
                    let l = l?;
                    let mut limit = IfaceLimit { max: 0, types: Vec::new() };
                    for y in l.nested() {
                        let y = y?;
                        match y.kind {
                            c::IFACE_LIMIT_MAX => limit.max = y.uint()?,
                            c::IFACE_LIMIT_TYPES => limit.types = flag_list(&y)?,
                            _ => {}
                        }
                    }
                    comb.limits.push(limit);
                }
            }
            c::IFACE_COMB_MAXNUM => comb.max_interfaces = x.uint()?,
            c::IFACE_COMB_STA_AP_BI_MATCH => comb.sta_ap_bi_match = true,
            c::IFACE_COMB_NUM_CHANNELS => comb.num_channels = x.uint()?,
            c::IFACE_COMB_RADAR_DETECT_WIDTHS => comb.radar_detect_widths = ChanWidth::from_bitmap(x.uint()?),
            c::IFACE_COMB_RADAR_DETECT_REGIONS => comb.radar_detect_regions = DfsRegion::from_bitmap(x.uint()?),
            c::IFACE_COMB_BI_MIN_GCD => comb.beacon_int_min_gcd = Some(x.uint()?),
            _ => {}
        }
    }
    Ok(comb)
}

fn parse_band(id: BandId, a: &Attr<'_>) -> Result<Band, Error> {
    let mut band = Band::new(id);
    let mut ht_capa = None;
    let mut ht_mcs: Option<Vec<u8>> = None;
    let mut vht_capa = None;
    let mut vht_mcs: Option<Vec<u8>> = None;
    for x in a.nested() {
        let x = x?;
        match x.kind {
            c::BAND_ATTR_FREQS => {
                for f in x.nested() {
                    band.channels.push(parse_channel(id, &f?)?);
                }
            }
            c::BAND_ATTR_RATES => {
                for r in x.nested() {
                    for y in r?.nested() {
                        let y = y?;
                        if y.kind == c::BITRATE_ATTR_RATE {
                            band.rates.push(y.uint()?);
                        }
                    }
                }
            }
            c::BAND_ATTR_HT_CAPA => ht_capa = Some(x.u16()?),
            c::BAND_ATTR_HT_MCS_SET => ht_mcs = Some(x.payload.to_vec()),
            c::BAND_ATTR_VHT_CAPA => vht_capa = Some(x.u32()?),
            c::BAND_ATTR_VHT_MCS_SET => vht_mcs = Some(x.payload.to_vec()),
            c::BAND_ATTR_IFTYPE_DATA => {
                for d in x.nested() {
                    let d = d?;
                    let mut data = IftypeData { iftypes: Vec::new(), he_phy: None, eht_phy: None };
                    for y in d.nested() {
                        let y = y?;
                        match y.kind {
                            c::BAND_IFTYPE_ATTR_IFTYPES => data.iftypes = flag_list(&y)?,
                            c::BAND_IFTYPE_ATTR_HE_CAP_PHY => data.he_phy = Some(y.payload.to_vec()),
                            c::BAND_IFTYPE_ATTR_EHT_CAP_PHY => data.eht_phy = Some(y.payload.to_vec()),
                            _ => {}
                        }
                    }
                    band.iftype_data.push(data);
                }
            }
            _ => {}
        }
    }
    band.ht = ht_capa.map(|capa| HtCaps::new(capa, ht_mcs.as_deref()));
    band.vht = vht_capa.map(|capa| VhtCaps::new(capa, vht_mcs.as_deref()));
    Ok(band)
}

fn parse_channel(band: BandId, a: &Attr<'_>) -> Result<Channel, Error> {
    let mut ch = Channel::default();
    for x in a.nested() {
        let x = x?;
        match x.kind {
            c::FREQUENCY_ATTR_FREQ => ch.freq_mhz = x.uint()?,
            c::FREQUENCY_ATTR_DISABLED => ch.disabled = true,
            c::FREQUENCY_ATTR_NO_IR => ch.no_ir = true,
            c::FREQUENCY_ATTR_RADAR => ch.radar = true,
            c::FREQUENCY_ATTR_MAX_TX_POWER => ch.max_tx_power_mbm = Some(x.uint()?),
            c::FREQUENCY_ATTR_DFS_STATE => ch.dfs_state = Some(DfsState::from_nl(x.uint()?)),
            c::FREQUENCY_ATTR_INDOOR_ONLY => ch.indoor_only = true,
            c::FREQUENCY_ATTR_NO_HT40_MINUS => ch.no_ht40_minus = true,
            c::FREQUENCY_ATTR_NO_HT40_PLUS => ch.no_ht40_plus = true,
            c::FREQUENCY_ATTR_NO_80MHZ => ch.no_80mhz = true,
            c::FREQUENCY_ATTR_NO_160MHZ => ch.no_160mhz = true,
            c::FREQUENCY_ATTR_NO_HE => ch.no_he = true,
            c::FREQUENCY_ATTR_NO_EHT => ch.no_eht = true,
            _ => {}
        }
    }
    if ch.freq_mhz == 0 {
        return Err(Error::Malformed("channel without NL80211_FREQUENCY_ATTR_FREQ".into()));
    }
    ch.number = channel_number(band, ch.freq_mhz);
    Ok(ch)
}

/// Put the parts of the split dump together, one [`Phy`] per radio, in
/// index order.
pub fn merge(parts: Vec<PhyPart>) -> Vec<Phy> {
    let mut out: Vec<Phy> = Vec::new();
    let mut global: Vec<(u32, Vec<IfaceCombination>)> = Vec::new();
    for part in parts {
        if let Some(g) = part.global_combinations {
            match global.iter_mut().find(|(i, _)| *i == part.phy.index) {
                Some((_, have)) => have.extend(g),
                None => global.push((part.phy.index, g)),
            }
        }
        let p = part.phy;
        let Some(cur) = out.iter_mut().find(|x| x.index == p.index) else {
            let mut first = p;
            if first.name.is_empty() {
                first.name = format!("phy{}", first.index);
            }
            out.push(first);
            continue;
        };
        if !p.name.is_empty() {
            cur.name = p.name;
        }
        cur.mac = cur.mac.take().or(p.mac);
        if part.has_iftypes {
            cur.supported_iftypes = p.supported_iftypes;
        }
        if part.has_software {
            cur.software_iftypes = p.software_iftypes;
        }
        if part.has_combinations {
            cur.combinations.extend(p.combinations);
        }
        if part.has_ciphers {
            cur.ciphers = p.ciphers;
        }
        if part.has_commands {
            cur.commands.extend(p.commands);
        }
        for b in p.bands {
            match cur.bands.iter_mut().find(|x| x.band == b.band) {
                None => cur.bands.push(b),
                Some(have) => {
                    for ch in b.channels {
                        if !have.channels.iter().any(|x| x.freq_mhz == ch.freq_mhz) {
                            have.channels.push(ch);
                        }
                    }
                    have.rates.extend(b.rates);
                    have.ht = have.ht.take().or(b.ht);
                    have.vht = have.vht.take().or(b.vht);
                    have.iftype_data.extend(b.iftype_data);
                }
            }
        }
        if !p.features.flags.is_empty() {
            cur.features.flags = p.features.flags;
        }
        if !p.features.ext.is_empty() {
            cur.features.ext = p.features.ext;
        }
        cur.max_scan_ssids = cur.max_scan_ssids.or(p.max_scan_ssids);
        cur.max_ap_assoc_sta = cur.max_ap_assoc_sta.or(p.max_ap_assoc_sta);
        cur.mbssid = cur.mbssid.take().or(p.mbssid);
        cur.device_ap_sme |= p.device_ap_sme;
        cur.self_managed_reg |= p.self_managed_reg;
        cur.antennas_tx = cur.antennas_tx.or(p.antennas_tx);
        cur.antennas_rx = cur.antennas_rx.or(p.antennas_rx);
        cur.radios.extend(p.radios);
    }
    for (index, g) in global {
        // a multi-radio wiphy: the whole wiphy's combinations replace the
        // first radio's (which that radio keeps in `radios`)
        if let Some(p) = out.iter_mut().find(|p| p.index == index)
            && !p.radios.is_empty()
        {
            p.combinations = g;
        }
    }
    for p in &mut out {
        p.bands.sort_by_key(|b| b.band);
        for b in &mut p.bands {
            b.channels.sort_by_key(|c| c.freq_mhz);
            b.rates.sort_unstable();
            b.rates.dedup();
        }
        p.features = Features { flags: p.features.flags.clone(), ext: p.features.ext.clone() };
    }
    out.sort_by_key(|p| p.index);
    out
}

/// One `NL80211_CMD_NEW_INTERFACE` message: the radio's index and the
/// interface (`None` for a wireless device without a netdev, such as a P2P
/// device).
pub fn parse_interface(attrs: &[u8]) -> Result<Option<(u32, NetIf)>, Error> {
    let mut wiphy = None;
    let mut ifindex = None;
    let mut name = None;
    let mut iftype = IfType::Unknown(0);
    let mut mac = None;
    let mut freq = None;
    let mut width = None;
    let mut ssid = None;
    for a in Attrs::new(attrs) {
        let a = a?;
        match a.kind {
            c::ATTR_WIPHY => wiphy = Some(a.u32()?),
            c::ATTR_IFINDEX => ifindex = Some(a.u32()?),
            c::ATTR_IFNAME => name = Some(a.string()),
            c::ATTR_IFTYPE => iftype = IfType::from_nl(a.u32()?),
            c::ATTR_MAC => mac = mac_string(a.payload),
            c::ATTR_WIPHY_FREQ => freq = Some(a.u32()?),
            c::ATTR_CHANNEL_WIDTH => width = Some(ChanWidth::from_nl(a.u32()?)),
            c::ATTR_SSID => ssid = Some(ssid_text(a.payload)),
            _ => {}
        }
    }
    let (Some(wiphy), Some(ifindex), Some(name)) = (wiphy, ifindex, name) else {
        return Ok(None);
    };
    Ok(Some((wiphy, NetIf { ifindex, name, iftype, mac, freq_mhz: freq, width, ssid })))
}

/// An SSID for display: UTF-8 text without control characters, else hex.
pub fn ssid_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) if !s.chars().any(char::is_control) => s.to_string(),
        _ => format!("0x{}", msg::to_hex(b)),
    }
}

fn parse_reg(attrs: &[u8]) -> Result<Option<RegDomain>, Error> {
    let mut alpha2 = None;
    let mut region = DfsRegion::Unset;
    let mut rules = Vec::new();
    for a in Attrs::new(attrs) {
        let a = a?;
        match a.kind {
            c::ATTR_REG_ALPHA2 => alpha2 = Some(a.string()),
            c::ATTR_DFS_REGION => region = DfsRegion::from_nl(a.uint()?),
            c::ATTR_REG_RULES => {
                for r in a.nested() {
                    let mut rule = RegRule {
                        start_khz: 0,
                        end_khz: 0,
                        max_bw_khz: 0,
                        max_eirp_mbm: 0,
                        flags: Vec::new(),
                        dfs_cac_ms: None,
                    };
                    for x in r?.nested() {
                        let x = x?;
                        match x.kind {
                            c::ATTR_REG_RULE_FLAGS => rule.flags = named_flags(x.u32()?, c::REG_RULE_FLAG_NAMES),
                            c::ATTR_FREQ_RANGE_START => rule.start_khz = x.u32()?,
                            c::ATTR_FREQ_RANGE_END => rule.end_khz = x.u32()?,
                            c::ATTR_FREQ_RANGE_MAX_BW => rule.max_bw_khz = x.u32()?,
                            c::ATTR_POWER_RULE_MAX_EIRP => rule.max_eirp_mbm = x.u32()?,
                            c::ATTR_DFS_CAC_TIME => rule.dfs_cac_ms = Some(x.u32()?),
                            _ => {}
                        }
                    }
                    rules.push(rule);
                }
            }
            _ => {}
        }
    }
    Ok(alpha2.map(|alpha2| RegDomain { alpha2, dfs_region: region, rules }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comb(w: &mut AttrWriter, max_ap: u32, total: u32) {
        w.nested(c::IFACE_COMB_LIMITS, |l| {
            l.nested(1, |x| {
                x.u32(c::IFACE_LIMIT_MAX, max_ap);
                x.nested(c::IFACE_LIMIT_TYPES, |t| {
                    t.flag(IfType::Ap.to_nl() as u16);
                    t.flag(IfType::Station.to_nl() as u16);
                });
            });
        });
        w.u32(c::IFACE_COMB_MAXNUM, total);
        w.u32(c::IFACE_COMB_NUM_CHANNELS, 1);
    }

    /// A multi-radio wiphy (Linux 6.12): the plain attribute carries the
    /// first radio's combinations, the WIPHY_ one the whole wiphy's; parts of
    /// the split dump come one by one.
    #[test]
    fn multi_radio_wiphys_keep_both_sets_of_combinations() {
        let mut a = AttrWriter::new();
        a.u32(c::ATTR_WIPHY, 3).string(c::ATTR_WIPHY_NAME, "phy3");
        a.nested(c::ATTR_INTERFACE_COMBINATIONS, |n| {
            n.nested(1, |x| comb(x, 1, 1));
        });
        let mut b = AttrWriter::new();
        b.u32(c::ATTR_WIPHY, 3);
        b.nested(c::ATTR_WIPHY_RADIOS, |rs| {
            for (i, (lo, hi), max) in [(0u32, (2_400_000u32, 2_500_000u32), 1u32), (1, (5_150_000, 5_895_000), 4)] {
                rs.nested(i as u16 + 1, |r| {
                    r.u32(c::WIPHY_RADIO_ATTR_INDEX, i);
                    r.nested(c::WIPHY_RADIO_ATTR_FREQ_RANGE, |f| {
                        f.u32(c::WIPHY_RADIO_FREQ_ATTR_START, lo).u32(c::WIPHY_RADIO_FREQ_ATTR_END, hi);
                    });
                    r.nested(c::WIPHY_RADIO_ATTR_INTERFACE_COMBINATION, |x| comb(x, max, max));
                });
            }
        });
        b.nested(c::ATTR_WIPHY_INTERFACE_COMBINATIONS, |n| {
            n.nested(1, |x| comb(x, 5, 5));
        });
        let parts = vec![parse_wiphy(a.as_slice()).unwrap(), parse_wiphy(b.as_slice()).unwrap()];
        let phys = merge(parts);
        assert_eq!(phys.len(), 1);
        let p = &phys[0];
        assert_eq!(p.combinations.len(), 1);
        assert_eq!(p.combinations[0].max_interfaces, 5, "the whole wiphy's, not the first radio's");
        assert_eq!(p.radios.len(), 2);
        assert_eq!(p.radios[1].freq_ranges_khz, vec![(5_150_000, 5_895_000)]);
        assert_eq!(p.radios[0].combinations[0].limits[0].max, 1);
        assert!(p.radios[1].covers(5180) && !p.radios[1].covers(2437));
    }

    /// A one-radio wiphy keeps the plain attribute's combinations.
    #[test]
    fn one_radio_wiphys_are_unchanged() {
        let mut a = AttrWriter::new();
        a.u32(c::ATTR_WIPHY, 0);
        a.nested(c::ATTR_INTERFACE_COMBINATIONS, |n| {
            n.nested(1, |x| comb(x, 2, 3));
        });
        let phys = merge(vec![parse_wiphy(a.as_slice()).unwrap()]);
        assert_eq!(phys[0].combinations[0].max_interfaces, 3);
        assert!(phys[0].radios.is_empty());
    }
}
