//! nl80211 changes (the helper, `CAP_NET_ADMIN`): create and delete
//! interfaces, join and leave an open mesh or IBSS; and the channel survey
//! (scan results and channel load).

use axross_wifi_core::caps::{ChanWidth, IfType};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::attr::{AttrWriter, Attrs};
use crate::msg::{NLM_F_ACK, NLM_F_DUMP};
use crate::nl80211::Nl80211;
use crate::nl80211_consts as c;
use crate::transport::Transport;

/// One network seen by a scan (only what channel planning needs; the SSID
/// is shown only on request and never stored).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bss {
    pub freq_mhz: u32,
    /// dBm.
    pub signal_dbm: Option<f32>,
    pub ssid: Option<String>,
    pub seen_ms_ago: Option<u32>,
}

/// The load of one channel (`NL80211_CMD_GET_SURVEY`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SurveyEntry {
    pub freq_mhz: u32,
    pub noise_dbm: Option<i8>,
    pub in_use: bool,
    /// ms the radio was on the channel, and of it busy.
    pub time_ms: Option<u64>,
    pub busy_ms: Option<u64>,
}

fn width_attr(w: u32) -> u32 {
    match w {
        40 => ChanWidth::W40.to_nl(),
        80 => ChanWidth::W80.to_nl(),
        160 => ChanWidth::W160.to_nl(),
        _ => ChanWidth::W20.to_nl(),
    }
}

impl Nl80211 {
    pub fn new_interface_request(&self, phy: u32, name: &str, t: IfType, four_addr: bool) -> Vec<u8> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_WIPHY, phy).string(c::ATTR_IFNAME, name).u32(c::ATTR_IFTYPE, t.to_nl());
        if four_addr {
            w.u8(c::ATTR_4ADDR, 1);
        }
        self.request(c::CMD_NEW_INTERFACE, NLM_F_ACK, w.as_slice())
    }

    /// Create an interface on a phy (4-address mode for a client bridge);
    /// returns its ifindex.
    pub fn new_interface(
        &self,
        t: &mut dyn Transport,
        phy: u32,
        name: &str,
        ty: IfType,
        four_addr: bool,
    ) -> Result<u32, Error> {
        for m in t.exchange(&self.new_interface_request(phy, name, ty, four_addr))? {
            let (_, attrs) = m.genl()?;
            for a in Attrs::new(attrs) {
                let a = a?;
                if a.kind == c::ATTR_IFINDEX {
                    return a.u32();
                }
            }
        }
        Err(Error::Malformed("NEW_INTERFACE reply without an ifindex".into()))
    }

    pub fn del_interface(&self, t: &mut dyn Transport, ifindex: u32) -> Result<(), Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        match t.exchange(&self.request(c::CMD_DEL_INTERFACE, NLM_F_ACK, w.as_slice())) {
            Err(Error::Kernel { errno, .. }) if errno == libc::ENODEV => Ok(()),
            r => r.map(|_| ()),
        }
    }

    /// Change an interface's type (`NL80211_CMD_SET_INTERFACE`).
    pub fn set_iftype(&self, t: &mut dyn Transport, ifindex: u32, ty: IfType) -> Result<(), Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex).u32(c::ATTR_IFTYPE, ty.to_nl());
        t.exchange(&self.request(c::CMD_SET_INTERFACE, NLM_F_ACK, w.as_slice())).map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn join_request(
        &self,
        mesh: bool,
        ifindex: u32,
        id: &[u8],
        freq: u32,
        width: u32,
        center: u32,
        beacon_interval: Option<u32>,
    ) -> Vec<u8> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        w.bytes(if mesh { c::ATTR_MESH_ID } else { c::ATTR_SSID }, id);
        w.u32(c::ATTR_WIPHY_FREQ, freq).u32(c::ATTR_CHANNEL_WIDTH, width_attr(width)).u32(c::ATTR_CENTER_FREQ1, center);
        if let Some(b) = beacon_interval {
            w.u32(c::ATTR_BEACON_INTERVAL, b);
        }
        self.request(if mesh { c::CMD_JOIN_MESH } else { c::CMD_JOIN_IBSS }, NLM_F_ACK, w.as_slice())
    }

    /// Join an open mesh (`mesh = true`) or IBSS.
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        &self,
        t: &mut dyn Transport,
        mesh: bool,
        ifindex: u32,
        id: &[u8],
        freq: u32,
        width: u32,
        center: u32,
        beacon_interval: Option<u32>,
    ) -> Result<(), Error> {
        if id.is_empty() || id.len() > 32 {
            return Err(Error::Malformed("a mesh ID or SSID has 1 to 32 bytes".into()));
        }
        t.exchange(&self.join_request(mesh, ifindex, id, freq, width, center, beacon_interval)).map(|_| ())
    }

    pub fn leave(&self, t: &mut dyn Transport, mesh: bool, ifindex: u32) -> Result<(), Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        match t.exchange(&self.request(
            if mesh { c::CMD_LEAVE_MESH } else { c::CMD_LEAVE_IBSS },
            NLM_F_ACK,
            w.as_slice(),
        )) {
            // not joined (any more): fine
            Err(Error::Kernel { errno, .. })
                if errno == libc::ENOTCONN || errno == libc::ENODEV || errno == libc::ENOLINK =>
            {
                Ok(())
            }
            r => r.map(|_| ()),
        }
    }

    /// Start a scan on an interface (results come with [`Self::scan_results`]
    /// a few seconds later). `EBUSY`: a scan already runs, which is fine.
    pub fn trigger_scan(&self, t: &mut dyn Transport, ifindex: u32) -> Result<(), Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        match t.exchange(&self.request(c::CMD_TRIGGER_SCAN, NLM_F_ACK, w.as_slice())) {
            Err(Error::Kernel { errno, .. }) if errno == libc::EBUSY => Ok(()),
            r => r.map(|_| ()),
        }
    }

    pub fn scan_results(&self, t: &mut dyn Transport, ifindex: u32, with_ssid: bool) -> Result<Vec<Bss>, Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        let mut out = Vec::new();
        for m in crate::transport::dump(t, &self.request(c::CMD_GET_SCAN, NLM_F_DUMP, w.as_slice()))? {
            let (_, attrs) = m.genl()?;
            for a in Attrs::new(attrs) {
                let a = a?;
                if a.kind != c::ATTR_BSS {
                    continue;
                }
                let mut b = Bss { freq_mhz: 0, signal_dbm: None, ssid: None, seen_ms_ago: None };
                for x in a.nested() {
                    let x = x?;
                    match x.kind {
                        c::BSS_FREQUENCY => b.freq_mhz = x.u32()?,
                        c::BSS_SIGNAL_MBM => b.signal_dbm = Some(x.u32()? as i32 as f32 / 100.0),
                        c::BSS_SEEN_MS_AGO => b.seen_ms_ago = Some(x.u32()?),
                        c::BSS_INFORMATION_ELEMENTS if with_ssid => b.ssid = ssid_from_ies(x.payload),
                        _ => {}
                    }
                }
                if b.freq_mhz > 0 {
                    out.push(b);
                }
            }
        }
        Ok(out)
    }

    pub fn survey(&self, t: &mut dyn Transport, ifindex: u32) -> Result<Vec<SurveyEntry>, Error> {
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, ifindex);
        let mut out = Vec::new();
        for m in crate::transport::dump(t, &self.request(c::CMD_GET_SURVEY, NLM_F_DUMP, w.as_slice()))? {
            let (_, attrs) = m.genl()?;
            for a in Attrs::new(attrs) {
                let a = a?;
                if a.kind != c::ATTR_SURVEY_INFO {
                    continue;
                }
                let mut s = SurveyEntry { freq_mhz: 0, noise_dbm: None, in_use: false, time_ms: None, busy_ms: None };
                for x in a.nested() {
                    let x = x?;
                    match x.kind {
                        c::SURVEY_INFO_FREQUENCY => s.freq_mhz = x.u32()?,
                        c::SURVEY_INFO_NOISE => s.noise_dbm = Some(x.u8()? as i8),
                        c::SURVEY_INFO_IN_USE => s.in_use = true,
                        c::SURVEY_INFO_TIME => s.time_ms = Some(x.u64()?),
                        c::SURVEY_INFO_TIME_BUSY => s.busy_ms = Some(x.u64()?),
                        _ => {}
                    }
                }
                if s.freq_mhz > 0 {
                    out.push(s);
                }
            }
        }
        Ok(out)
    }
}

/// The SSID element (id 0) of a list of information elements.
pub fn ssid_from_ies(ies: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        let end = i + 2 + len;
        if end > ies.len() {
            return None;
        }
        if id == 0 {
            return Some(crate::nl80211::ssid_text(&ies[i + 2..end]));
        }
        i = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{self, NLM_F_MULTI, NLMSG_DONE, NLMSG_ERROR, to_hex};
    use crate::transport::{Exchange, Recording, Replay};

    const NL: Nl80211 = Nl80211 { family: 0x1c };

    fn reply(cmd: u16, attrs: &[u8]) -> String {
        to_hex(&msg::build(NL.family, NLM_F_MULTI, 0, 0, &msg::genl_payload(cmd as u8, 1, attrs)))
    }

    fn done() -> String {
        to_hex(&msg::build(NLMSG_DONE, NLM_F_MULTI, 0, 0, &0i32.to_ne_bytes()))
    }

    fn ack() -> String {
        let mut p = 0i32.to_ne_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        to_hex(&msg::build(NLMSG_ERROR, 0, 0, 0, &p))
    }

    #[test]
    fn new_interface_and_join() {
        let mut r = AttrWriter::new();
        r.u32(c::ATTR_IFINDEX, 42).string(c::ATTR_IFNAME, "axw0m0");
        let join = NL.join_request(true, 42, b"meshnet", 2462, 20, 2462, None);
        let rec = Recording {
            about: String::new(),
            exchanges: vec![
                Exchange {
                    request: to_hex(&NL.new_interface_request(1, "axw0m0", IfType::MeshPoint, false)),
                    replies: vec![reply(c::CMD_NEW_INTERFACE, r.as_slice()), ack()],
                },
                Exchange { request: to_hex(&join), replies: vec![ack()] },
            ],
        };
        let mut t = Replay::new(&rec).unwrap();
        assert_eq!(NL.new_interface(&mut t, 1, "axw0m0", IfType::MeshPoint, false).unwrap(), 42);
        NL.join(&mut t, true, 42, b"meshnet", 2462, 20, 2462, None).unwrap();
        assert!(NL.join(&mut t, true, 42, b"", 2462, 20, 2462, None).is_err());
        // the join carries the mesh ID, the frequency and a 20 MHz width
        let m = msg::parse(&join).unwrap().remove(0);
        let (cmd, attrs) = m.genl().unwrap();
        assert_eq!(cmd as u16, c::CMD_JOIN_MESH);
        let a: Vec<_> = Attrs::new(attrs).map(|x| x.unwrap()).collect();
        assert!(a.iter().any(|x| x.kind == c::ATTR_MESH_ID && x.payload == b"meshnet"));
        assert!(a.iter().any(|x| x.kind == c::ATTR_CHANNEL_WIDTH && x.u32().unwrap() == 1));
    }

    #[test]
    fn scan_and_survey() {
        let mut ies = vec![0u8, 4];
        ies.extend_from_slice(b"Cafe");
        ies.extend_from_slice(&[1, 2, 0x82, 0x84]);
        let mut bss = AttrWriter::new();
        bss.u32(c::ATTR_IFINDEX, 5).nested(c::ATTR_BSS, |b| {
            b.u32(c::BSS_FREQUENCY, 2437)
                .u32(c::BSS_SIGNAL_MBM, (-6100i32) as u32)
                .bytes(c::BSS_INFORMATION_ELEMENTS, &ies);
        });
        let mut sv = AttrWriter::new();
        sv.u32(c::ATTR_IFINDEX, 5).nested(c::ATTR_SURVEY_INFO, |s| {
            s.u32(c::SURVEY_INFO_FREQUENCY, 2437)
                .u8(c::SURVEY_INFO_NOISE, (-95i8) as u8)
                .flag(c::SURVEY_INFO_IN_USE)
                .u64(c::SURVEY_INFO_TIME, 1000)
                .u64(c::SURVEY_INFO_TIME_BUSY, 250);
        });
        let mut w = AttrWriter::new();
        w.u32(c::ATTR_IFINDEX, 5);
        let rec = Recording {
            about: String::new(),
            exchanges: vec![
                Exchange {
                    request: to_hex(&NL.request(c::CMD_GET_SCAN, NLM_F_DUMP, w.as_slice())),
                    replies: vec![reply(c::CMD_NEW_SCAN_RESULTS, bss.as_slice()), done()],
                },
                Exchange {
                    request: to_hex(&NL.request(c::CMD_GET_SURVEY, NLM_F_DUMP, w.as_slice())),
                    replies: vec![reply(c::CMD_NEW_SURVEY_RESULTS, sv.as_slice()), done()],
                },
            ],
        };
        let mut t = Replay::new(&rec).unwrap();
        let without = NL.scan_results(&mut t, 5, false).unwrap();
        assert_eq!(without[0].ssid, None, "no SSID unless asked");
        let with = NL.scan_results(&mut t, 5, true).unwrap();
        assert_eq!(with[0].ssid.as_deref(), Some("Cafe"));
        assert_eq!(with[0].signal_dbm, Some(-61.0));
        let s = NL.survey(&mut t, 5).unwrap();
        assert_eq!((s[0].freq_mhz, s[0].noise_dbm, s[0].busy_ms), (2437, Some(-95), Some(250)));
        assert!(s[0].in_use);
        assert_eq!(ssid_from_ies(&[0, 10, 1]), None, "a cut element is not read");
    }
}
