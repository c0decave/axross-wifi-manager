//! Netlink messages (`struct nlmsghdr`) and the generic netlink header
//! (`struct genlmsghdr`), Linux `include/uapi/linux/netlink.h` and
//! `genetlink.h`. Native byte order, as the kernel uses.

use crate::Error;
use crate::attr::{Attrs, align4};

pub const NLMSG_HDRLEN: usize = 16;
pub const GENL_HDRLEN: usize = 4;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_DUMP_INTR: u16 = 0x10;
pub const NLM_F_DUMP: u16 = 0x300;
/// On an `NLMSG_ERROR`: extended-ack attributes follow.
pub const NLM_F_ACK_TLVS: u16 = 0x200;
/// On an `NLMSG_ERROR`: the original request was cut to its header.
pub const NLM_F_CAPPED: u16 = 0x100;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;

const NLMSGERR_ATTR_MSG: u16 = 1;

/// One message as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMsg {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    /// Everything after the netlink header.
    pub payload: Vec<u8>,
}

impl RawMsg {
    /// For a generic netlink message: the command and the attributes.
    pub fn genl(&self) -> Result<(u8, &[u8]), Error> {
        if self.payload.len() < GENL_HDRLEN {
            return Err(Error::Malformed(
                "generic netlink message without its header".into(),
            ));
        }
        Ok((self.payload[0], &self.payload[GENL_HDRLEN..]))
    }

    /// The payload after a fixed family header of `n` bytes (rtnetlink's
    /// `ifinfomsg`, `ifaddrmsg`, `rtmsg` ...).
    pub fn after(&self, n: usize) -> Result<(&[u8], Attrs<'_>), Error> {
        let fixed = align4(n);
        if self.payload.len() < n {
            return Err(Error::Malformed(format!(
                "message shorter than its {n}-byte header"
            )));
        }
        let rest = self.payload.get(fixed..).unwrap_or(&[]);
        Ok((&self.payload[..n], Attrs::new(rest)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        build(self.ty, self.flags, self.seq, self.pid, &self.payload)
    }
}

/// A complete message: header plus payload, padded.
pub fn build(ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut v = Vec::with_capacity(align4(len));
    v.extend_from_slice(&(len as u32).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(&flags.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&pid.to_ne_bytes());
    v.extend_from_slice(payload);
    v.resize(align4(len), 0);
    v
}

/// A generic netlink request: `genlmsghdr` (command, version) and attributes.
pub fn genl_payload(cmd: u8, version: u8, attrs: &[u8]) -> Vec<u8> {
    let mut v = vec![cmd, version, 0, 0];
    v.extend_from_slice(attrs);
    v
}

/// Split a received datagram into messages.
pub fn parse(buf: &[u8]) -> Result<Vec<RawMsg>, Error> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(rest[0..4].try_into().unwrap_or([0; 4])) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(Error::Malformed(format!(
                "netlink message claims {len} bytes, {} left",
                rest.len()
            )));
        }
        out.push(RawMsg {
            ty: u16::from_ne_bytes([rest[4], rest[5]]),
            flags: u16::from_ne_bytes([rest[6], rest[7]]),
            seq: u32::from_ne_bytes(rest[8..12].try_into().unwrap_or([0; 4])),
            pid: u32::from_ne_bytes(rest[12..16].try_into().unwrap_or([0; 4])),
            payload: rest[NLMSG_HDRLEN..len].to_vec(),
        });
        rest = &rest[align4(len).min(rest.len())..];
    }
    Ok(out)
}

/// The errno and the kernel's extended-ack text of an `NLMSG_ERROR` (errno 0:
/// an acknowledgement).
pub fn error_of(m: &RawMsg) -> Result<(i32, Option<String>), Error> {
    if m.payload.len() < 4 {
        return Err(Error::Malformed(
            "NLMSG_ERROR without its error code".into(),
        ));
    }
    let errno = i32::from_ne_bytes(m.payload[0..4].try_into().unwrap_or([0; 4]));
    let mut text = None;
    if m.flags & NLM_F_ACK_TLVS != 0 && m.payload.len() >= 4 + NLMSG_HDRLEN {
        // the original request follows: only its header when capped
        let orig_len = u32::from_ne_bytes(m.payload[4..8].try_into().unwrap_or([0; 4])) as usize;
        let skip = if m.flags & NLM_F_CAPPED != 0 {
            NLMSG_HDRLEN
        } else {
            align4(orig_len)
        };
        if let Some(tlvs) = m.payload.get(4 + skip..) {
            for a in Attrs::new(tlvs).flatten() {
                if a.kind == NLMSGERR_ATTR_MSG {
                    text = Some(a.string());
                }
            }
        }
    }
    Ok((errno, text))
}

/// Lower-case hex (records, fixtures).
pub fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(Error::Malformed("odd-length hex".into()));
    }
    let digit = |c: u8| -> Result<u8, Error> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::Malformed("not a hex digit".into())),
        }
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::AttrWriter;

    #[test]
    fn build_and_parse() {
        let mut w = AttrWriter::new();
        w.string(2, "nl80211");
        let p = genl_payload(3, 1, w.as_slice());
        let mut stream = build(0x10, NLM_F_REQUEST | NLM_F_ACK, 7, 0, &p);
        stream.extend(build(NLMSG_DONE, NLM_F_MULTI, 7, 0, &0i32.to_ne_bytes()));
        let msgs = parse(&stream).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].ty, 0x10);
        let (cmd, attrs) = msgs[0].genl().unwrap();
        assert_eq!(cmd, 3);
        assert_eq!(
            Attrs::new(attrs).next().unwrap().unwrap().string(),
            "nl80211"
        );
        assert_eq!(msgs[1].ty, NLMSG_DONE);
        assert_eq!(msgs[0].to_bytes(), stream[..msgs[0].to_bytes().len()]);
    }

    #[test]
    fn error_with_ext_ack() {
        let req_hdr = build(0x1c, NLM_F_REQUEST, 1, 0, &[]);
        let mut payload = (-22i32).to_ne_bytes().to_vec();
        payload.extend_from_slice(&req_hdr);
        let mut w = AttrWriter::new();
        w.string(NLMSGERR_ATTR_MSG, "invalid interface type");
        payload.extend_from_slice(w.as_slice());
        let m = RawMsg {
            ty: NLMSG_ERROR,
            flags: NLM_F_ACK_TLVS | NLM_F_CAPPED,
            seq: 1,
            pid: 0,
            payload,
        };
        let (errno, text) = error_of(&m).unwrap();
        assert_eq!(errno, -22);
        assert_eq!(text.as_deref(), Some("invalid interface type"));
    }

    #[test]
    fn hex_roundtrip_and_bad_input() {
        assert_eq!(
            from_hex(&to_hex(&[0, 1, 0xab, 0xff])).unwrap(),
            vec![0, 1, 0xab, 0xff]
        );
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
        assert!(parse(&[20, 0, 0, 0, 1, 0]).is_ok());
        let mut bad = build(1, 0, 0, 0, &[1, 2, 3, 4]);
        bad[0] = 200;
        assert!(parse(&bad).is_err());
    }
}
