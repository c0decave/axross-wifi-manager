//! Netlink attributes (`struct nlattr`, Linux `include/uapi/linux/netlink.h`):
//! a 4-byte header (length including the header, type with the
//! `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER` flags in the top bits), the payload,
//! padding to 4 bytes. Parsing never panics and never reads past a buffer:
//! a malformed attribute ends the walk with an error.

use crate::Error;

const NLA_HDRLEN: usize = 4;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

pub(crate) const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One attribute: its type (flags removed) and payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

impl<'a> Attr<'a> {
    pub fn u8(&self) -> Result<u8, Error> {
        self.payload
            .first()
            .copied()
            .ok_or_else(|| Error::Malformed(format!("attribute {} too short for u8", self.kind)))
    }

    pub fn u16(&self) -> Result<u16, Error> {
        let b: [u8; 2] = self.fixed()?;
        Ok(u16::from_ne_bytes(b))
    }

    pub fn u32(&self) -> Result<u32, Error> {
        let b: [u8; 4] = self.fixed()?;
        Ok(u32::from_ne_bytes(b))
    }

    pub fn u64(&self) -> Result<u64, Error> {
        let b: [u8; 8] = self.fixed()?;
        Ok(u64::from_ne_bytes(b))
    }

    /// A u32 that the kernel may also send as u8 or u16 (some nl80211 values
    /// changed size over time).
    pub fn uint(&self) -> Result<u32, Error> {
        match self.payload.len() {
            1 => Ok(self.payload[0] as u32),
            2 => self.u16().map(u32::from),
            4 => self.u32(),
            8 => self.u64().map(|v| v as u32),
            n => Err(Error::Malformed(format!(
                "attribute {} has {n} bytes, not an integer",
                self.kind
            ))),
        }
    }

    fn fixed<const N: usize>(&self) -> Result<[u8; N], Error> {
        self.payload
            .get(..N)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                Error::Malformed(format!("attribute {} shorter than {N} bytes", self.kind))
            })
    }

    /// A NUL-terminated (or plain) string, lossy UTF-8.
    pub fn string(&self) -> String {
        let end = self
            .payload
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.payload.len());
        String::from_utf8_lossy(&self.payload[..end]).into_owned()
    }

    /// The nested attributes.
    pub fn nested(&self) -> Attrs<'a> {
        Attrs::new(self.payload)
    }
}

/// An iterator over a run of attributes.
#[derive(Clone, Debug)]
pub struct Attrs<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> Attrs<'a> {
    pub fn new(buf: &'a [u8]) -> Attrs<'a> {
        Attrs {
            rest: buf,
            failed: false,
        }
    }

    /// Collect all, failing on the first malformed one.
    pub fn all(self) -> Result<Vec<Attr<'a>>, Error> {
        self.collect()
    }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<Attr<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.len() < NLA_HDRLEN {
            // trailing bytes shorter than a header are padding
            return None;
        }
        let len = u16::from_ne_bytes([self.rest[0], self.rest[1]]) as usize;
        let kind = u16::from_ne_bytes([self.rest[2], self.rest[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > self.rest.len() {
            self.failed = true;
            return Some(Err(Error::Malformed(format!(
                "attribute {kind} claims {len} bytes, {} left",
                self.rest.len()
            ))));
        }
        let payload = &self.rest[NLA_HDRLEN..len];
        let next = align4(len).min(self.rest.len());
        self.rest = &self.rest[next..];
        Some(Ok(Attr { kind, payload }))
    }
}

/// Builds attributes (requests, and the tests' fixtures).
#[derive(Clone, Debug, Default)]
pub struct AttrWriter {
    buf: Vec<u8>,
}

impl AttrWriter {
    pub fn new() -> AttrWriter {
        AttrWriter::default()
    }

    pub fn bytes(&mut self, kind: u16, payload: &[u8]) -> &mut Self {
        self.raw(kind, payload);
        self
    }

    fn raw(&mut self, kind: u16, payload: &[u8]) {
        let len = NLA_HDRLEN + payload.len();
        assert!(len <= u16::MAX as usize, "netlink attribute too large");
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.buf.resize(align4(self.buf.len()), 0);
    }

    pub fn flag(&mut self, kind: u16) -> &mut Self {
        self.bytes(kind, &[])
    }

    pub fn u8(&mut self, kind: u16, v: u8) -> &mut Self {
        self.bytes(kind, &[v])
    }

    pub fn u16(&mut self, kind: u16, v: u16) -> &mut Self {
        self.bytes(kind, &v.to_ne_bytes())
    }

    pub fn u32(&mut self, kind: u16, v: u32) -> &mut Self {
        self.bytes(kind, &v.to_ne_bytes())
    }

    pub fn u64(&mut self, kind: u16, v: u64) -> &mut Self {
        self.bytes(kind, &v.to_ne_bytes())
    }

    /// A NUL-terminated string.
    pub fn string(&mut self, kind: u16, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.bytes(kind, &v)
    }

    /// A nested attribute, filled by `f`.
    pub fn nested(&mut self, kind: u16, f: impl FnOnce(&mut AttrWriter)) -> &mut Self {
        let mut inner = AttrWriter::new();
        f(&mut inner);
        self.raw(kind | NLA_F_NESTED, &inner.buf);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_padding() {
        let mut w = AttrWriter::new();
        w.u8(1, 7)
            .u16(2, 0x1234)
            .u32(3, 0xdead_beef)
            .string(4, "wlan0")
            .flag(5);
        w.nested(6, |n| {
            n.u32(1, 42);
        });
        let buf = w.finish();
        assert_eq!(buf.len() % 4, 0);
        let attrs = Attrs::new(&buf).all().unwrap();
        assert_eq!(attrs.len(), 6);
        assert_eq!(attrs[0].u8().unwrap(), 7);
        assert_eq!(attrs[1].u16().unwrap(), 0x1234);
        assert_eq!(attrs[2].u32().unwrap(), 0xdead_beef);
        assert_eq!(attrs[3].string(), "wlan0");
        assert!(attrs[4].payload.is_empty());
        assert_eq!(attrs[5].kind, 6, "nested flag masked off");
        let inner = attrs[5].nested().all().unwrap();
        assert_eq!(inner[0].u32().unwrap(), 42);
        assert_eq!(attrs[0].uint().unwrap(), 7);
    }

    #[test]
    fn malformed_lengths_fail_without_panic() {
        // length larger than the buffer
        let mut b = vec![0u8; 8];
        b[0..2].copy_from_slice(&100u16.to_ne_bytes());
        assert!(Attrs::new(&b).all().is_err());
        // length smaller than a header
        b[0..2].copy_from_slice(&2u16.to_ne_bytes());
        assert!(Attrs::new(&b).all().is_err());
        // too short for u32
        let mut w = AttrWriter::new();
        w.u16(1, 5);
        let buf = w.finish();
        let a = Attrs::new(&buf).next().unwrap().unwrap();
        assert!(a.u32().is_err());
        assert!(a.u64().is_err());
        // trailing bytes shorter than a header are ignored
        assert_eq!(Attrs::new(&[1, 0, 0]).count(), 0);
    }

    #[test]
    fn every_truncation_is_safe() {
        let mut w = AttrWriter::new();
        w.string(1, "phy0").nested(2, |n| {
            n.u32(1, 2412).flag(3);
        });
        let buf = w.finish();
        for cut in 0..buf.len() {
            for a in Attrs::new(&buf[..cut]).flatten() {
                let _ = a.nested().count();
                let _ = a.uint();
            }
        }
    }
}
