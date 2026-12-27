//! Addresses and prefixes: small own types (parse, format, overlap), MAC
//! addresses and interface names.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 prefix, e.g. `10.42.1.0/24` (host bits must be zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct V4Net {
    pub addr: Ipv4Addr,
    pub len: u8,
}

/// An IPv6 prefix, e.g. `fd5e:9c1a:77b2:1::/64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct V6Net {
    pub addr: Ipv6Addr,
    pub len: u8,
}

fn mask4(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

fn mask6(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - len as u32) }
}

impl V4Net {
    pub fn new(addr: Ipv4Addr, len: u8) -> Result<V4Net, String> {
        if len > 32 {
            return Err(crate::text::tr("net.v4_len", &[("len", crate::text::arg(len))]).text);
        }
        let n = V4Net { addr, len };
        if u32::from(addr) & !mask4(len) != 0 {
            return Err(crate::text::tr(
                "net.v4_host_bits",
                &[
                    ("addr", crate::text::arg(addr)),
                    ("len", crate::text::arg(len)),
                    ("net", crate::text::arg(n.network())),
                ],
            )
            .text);
        }
        Ok(n)
    }

    /// The prefix that holds `addr` (host bits cleared).
    pub fn containing(addr: Ipv4Addr, len: u8) -> V4Net {
        let len = len.min(32);
        V4Net { addr: Ipv4Addr::from(u32::from(addr) & mask4(len)), len }
    }

    pub fn network(&self) -> V4Net {
        V4Net::containing(self.addr, self.len)
    }

    pub fn contains(&self, a: Ipv4Addr) -> bool {
        u32::from(a) & mask4(self.len) == u32::from(self.addr) & mask4(self.len)
    }

    pub fn overlaps(&self, o: &V4Net) -> bool {
        let len = self.len.min(o.len);
        u32::from(self.addr) & mask4(len) == u32::from(o.addr) & mask4(len)
    }

    pub fn size(&self) -> u64 {
        1u64 << (32 - self.len as u32)
    }

    /// The n-th address of the prefix (0 = the network address).
    pub fn nth(&self, n: u64) -> Option<Ipv4Addr> {
        if n >= self.size() {
            return None;
        }
        Some(Ipv4Addr::from(u32::from(self.addr).wrapping_add(n as u32)))
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask4(self.len))
    }

    /// Private, shared, link-local or loopback (not routed on the
    /// internet): RFC 1918, RFC 6598, RFC 3927, 127/8.
    pub fn is_private_space(&self) -> bool {
        PRIVATE_V4.iter().any(|p| p.overlaps(self))
    }
}

/// Destinations an "internet only" zone may not reach.
pub const PRIVATE_V4: [V4Net; 5] = [
    V4Net { addr: Ipv4Addr::new(10, 0, 0, 0), len: 8 },
    V4Net { addr: Ipv4Addr::new(172, 16, 0, 0), len: 12 },
    V4Net { addr: Ipv4Addr::new(192, 168, 0, 0), len: 16 },
    V4Net { addr: Ipv4Addr::new(100, 64, 0, 0), len: 10 },
    V4Net { addr: Ipv4Addr::new(169, 254, 0, 0), len: 16 },
];

/// The IPv6 counterparts: unique local and link-local.
pub const PRIVATE_V6: [V6Net; 2] = [
    V6Net { addr: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), len: 7 },
    V6Net { addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), len: 10 },
];

impl V6Net {
    pub fn new(addr: Ipv6Addr, len: u8) -> Result<V6Net, String> {
        if len > 128 {
            return Err(crate::text::tr("net.v6_len", &[("len", crate::text::arg(len))]).text);
        }
        if u128::from(addr) & !mask6(len) != 0 {
            return Err(crate::text::tr(
                "net.v6_host_bits",
                &[("addr", crate::text::arg(addr)), ("len", crate::text::arg(len))],
            )
            .text);
        }
        Ok(V6Net { addr, len })
    }

    pub fn containing(addr: Ipv6Addr, len: u8) -> V6Net {
        let len = len.min(128);
        V6Net { addr: Ipv6Addr::from(u128::from(addr) & mask6(len)), len }
    }

    pub fn contains(&self, a: Ipv6Addr) -> bool {
        u128::from(a) & mask6(self.len) == u128::from(self.addr) & mask6(self.len)
    }

    pub fn overlaps(&self, o: &V6Net) -> bool {
        let len = self.len.min(o.len);
        u128::from(self.addr) & mask6(len) == u128::from(o.addr) & mask6(len)
    }

    /// The `index`-th subnet of length `len` inside this prefix.
    pub fn subnet(&self, len: u8, index: u128) -> Option<V6Net> {
        if len < self.len || len > 128 {
            return None;
        }
        let bits = (len - self.len) as u32;
        if bits < 128 && index >= (1u128 << bits) {
            return None;
        }
        let shifted = if len == 128 { index } else { index << (128 - len as u32) };
        Some(V6Net { addr: Ipv6Addr::from(u128::from(self.addr) | shifted), len })
    }

    /// The address `host` inside the prefix (`::1` = 1).
    pub fn host(&self, host: u128) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.addr) | (host & !mask6(self.len)))
    }

    /// A unique local prefix (RFC 4193): fd00::/8 + a 40-bit global id.
    pub fn ula(global_id: u64) -> V6Net {
        let gid = (global_id & 0xff_ffff_ffff) as u128;
        V6Net { addr: Ipv6Addr::from((0xfdu128 << 120) | (gid << 80)), len: 48 }
    }
}

impl fmt::Display for V4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl fmt::Display for V6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn split_prefix(s: &str) -> Result<(&str, u8), String> {
    let (a, l) = s
        .split_once('/')
        .ok_or_else(|| crate::text::tr("net.needs_len", &[("text", crate::text::arg(format!("{s:?}")))]).text)?;
    let len: u8 =
        l.parse().map_err(|_| crate::text::tr("net.bad_len", &[("text", crate::text::arg(format!("{s:?}")))]).text)?;
    Ok((a, len))
}

impl FromStr for V4Net {
    type Err = String;
    fn from_str(s: &str) -> Result<V4Net, String> {
        let (a, len) = split_prefix(s.trim())?;
        let addr: Ipv4Addr = a
            .parse()
            .map_err(|_| crate::text::tr("net.not_v4", &[("text", crate::text::arg(format!("{s:?}")))]).text)?;
        V4Net::new(addr, len)
    }
}

impl FromStr for V6Net {
    type Err = String;
    fn from_str(s: &str) -> Result<V6Net, String> {
        let (a, len) = split_prefix(s.trim())?;
        let addr: Ipv6Addr = a
            .parse()
            .map_err(|_| crate::text::tr("net.not_v6", &[("text", crate::text::arg(format!("{s:?}")))]).text)?;
        V6Net::new(addr, len)
    }
}

macro_rules! serde_by_string {
    ($t:ty) => {
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

serde_by_string!(V4Net);
serde_by_string!(V6Net);

/// An address on an interface with its prefix length (`10.42.1.1/24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "lowercase")]
pub enum IfAddr {
    V4 { addr: Ipv4Addr, len: u8 },
    V6 { addr: Ipv6Addr, len: u8 },
}

impl fmt::Display for IfAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IfAddr::V4 { addr, len } => write!(f, "{addr}/{len}"),
            IfAddr::V6 { addr, len } => write!(f, "{addr}/{len}"),
        }
    }
}

/// A MAC address, always written lower-case with colons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
    }
}

impl FromStr for Mac {
    type Err = String;
    fn from_str(s: &str) -> Result<Mac, String> {
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(format!("{s:?} is not a MAC address"));
        }
        let mut m = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            if p.len() != 2 {
                return Err(format!("{s:?} is not a MAC address"));
            }
            m[i] = u8::from_str_radix(p, 16).map_err(|_| format!("{s:?} is not a MAC address"))?;
        }
        Ok(Mac(m))
    }
}

serde_by_string!(Mac);

impl Mac {
    /// Only the vendor part (OUI), for logs: `aa:bb:cc:XX:XX:XX`.
    pub fn masked(&self) -> String {
        format!("{:02x}:{:02x}:{:02x}:XX:XX:XX", self.0[0], self.0[1], self.0[2])
    }
}

/// A Linux interface name we may pass to programs and netlink: 1-15
/// characters of `[A-Za-z0-9_.-]`, not `.` or `..`, not starting with `-`.
pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "."
        && s != ".."
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Names that are not interfaces but switch something for all of them
/// (`/proc/sys/net/*/conf/all`, `default`) or must never be touched (`lo`).
pub const RESERVED_IFNAMES: [&str; 4] = ["all", "default", "lo", "bonding_masters"];

pub fn is_reserved_ifname(s: &str) -> bool {
    RESERVED_IFNAMES.contains(&s)
}

/// A system interface a profile may name (an uplink, a LAN port): a valid
/// name, not reserved, not one of ours.
pub fn valid_system_ifname(s: &str) -> bool {
    valid_ifname(s) && !is_reserved_ifname(s) && !s.starts_with(OWN_IF_PREFIX)
}

/// Our own interfaces' prefix: the helper creates and deletes only these.
pub const OWN_IF_PREFIX: &str = "axw";

pub fn is_own_ifname(s: &str) -> bool {
    valid_ifname(s) && s.starts_with(OWN_IF_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_parse_overlap_nth() {
        let a: V4Net = "10.42.1.0/24".parse().unwrap();
        assert_eq!(a.to_string(), "10.42.1.0/24");
        assert!("10.42.1.1/24".parse::<V4Net>().is_err());
        assert!("10.42.1.0/33".parse::<V4Net>().is_err());
        assert!("10.42.1.0".parse::<V4Net>().is_err());
        let b: V4Net = "10.42.0.0/16".parse().unwrap();
        assert!(a.overlaps(&b) && b.overlaps(&a));
        assert!(!a.overlaps(&"10.42.2.0/24".parse().unwrap()));
        assert_eq!(a.nth(1), Some(Ipv4Addr::new(10, 42, 1, 1)));
        assert_eq!(a.nth(256), None);
        assert_eq!(a.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert!(a.is_private_space());
        assert!(!"8.8.8.0/24".parse::<V4Net>().unwrap().is_private_space());
        assert_eq!(V4Net::containing(Ipv4Addr::new(192, 168, 7, 99), 24).to_string(), "192.168.7.0/24");
        let all: V4Net = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn v6_ula_and_subnets() {
        let ula = V6Net::ula(0x5e_9c1a_77b2);
        assert_eq!(ula.to_string(), "fd5e:9c1a:77b2::/48");
        let s = ula.subnet(64, 1).unwrap();
        assert_eq!(s.to_string(), "fd5e:9c1a:77b2:1::/64");
        assert_eq!(s.host(1).to_string(), "fd5e:9c1a:77b2:1::1");
        assert!(ula.subnet(64, 1 << 16).is_none());
        assert!(PRIVATE_V6[0].overlaps(&s));
        assert!("fd00::1/64".parse::<V6Net>().is_err());
    }

    #[test]
    fn mac_and_ifnames() {
        let m: Mac = "02:00:00:AA:bb:0c".parse().unwrap();
        assert_eq!(m.to_string(), "02:00:00:aa:bb:0c");
        assert_eq!(m.masked(), "02:00:00:XX:XX:XX");
        assert!("02:00:00:aa:bb".parse::<Mac>().is_err());
        assert!("02:00:00:aa:bb:zz".parse::<Mac>().is_err());
        assert!(valid_ifname("axw0a1"));
        assert!(valid_ifname("eth0.100"));
        assert!(!valid_ifname("this-name-is-too-long"));
        assert!(!valid_ifname("a b"));
        assert!(!valid_ifname("-x"));
        assert!(!valid_ifname(".."));
        assert!(!valid_ifname("a/b"));
        assert!(is_own_ifname("axw1s0") && !is_own_ifname("wlan0"));
        for r in ["all", "default", "lo", "axw0a0", "a/b"] {
            assert!(!valid_system_ifname(r), "{r}");
        }
        assert!(valid_system_ifname("eth0") && valid_system_ifname("ciwan0"));
    }
}
