//! Review 2's fuzz harness: random replies to every reader (60,000 rounds,
//! a fixed seed): no panic, whatever the kernel says.
use axross_wifi_netlink::attr::{AttrWriter, Attrs};
use axross_wifi_netlink::msg::{self, RawMsg};
use axross_wifi_netlink::nl80211::{self, Nl80211};
use axross_wifi_netlink::transport::Transport;
use axross_wifi_netlink::{Error, genl, nl80211_ops, rtnl, system_caps, tunnels};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

fn rand_attrs(r: &mut Rng, depth: u32) -> Vec<u8> {
    let mut w = AttrWriter::new();
    for _ in 0..r.below(8) {
        let kind = match r.below(3) {
            0 => r.below(16) as u16,
            1 => r.below(320) as u16,
            _ => r.next() as u16 & 0x3fff,
        };
        match r.below(6) {
            0 if depth < 4 => {
                let inner = rand_attrs(r, depth + 1);
                w.bytes(kind, &inner);
            }
            1 => {
                w.u32(kind, r.next() as u32);
            }
            2 => {
                w.u8(kind, r.next() as u8);
            }
            3 => {
                w.u64(kind, r.next());
            }
            _ => {
                let n = r.below(40) as usize;
                let v: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
                w.bytes(kind, &v);
            }
        }
    }
    let mut b = w.finish();
    for _ in 0..r.below(3) {
        if !b.is_empty() {
            let i = r.below(b.len() as u64) as usize;
            b[i] ^= 1 << r.below(8);
        }
    }
    if r.below(4) == 0 && !b.is_empty() {
        let cut = r.below(b.len() as u64) as usize;
        b.truncate(cut);
    }
    b
}

struct Fuzz {
    r: Rng,
    fam: u16,
}
impl Transport for Fuzz {
    fn exchange(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
        let _ = msg::parse(req).unwrap();
        let mut out = Vec::new();
        for _ in 0..self.r.below(5) {
            let ty = match self.r.below(4) {
                0 => self.fam,
                1 => self.r.below(0x60) as u16,
                _ => (16 + self.r.below(80)) as u16,
            };
            let mut p = Vec::new();
            let fixed = self.r.below(20) as usize;
            for _ in 0..fixed {
                p.push(self.r.next() as u8);
            }
            p.extend(rand_attrs(&mut self.r, 0));
            let m = msg::build(ty, 2, 0, 0, &p);
            let mut parsed = msg::parse(&m)?;
            for m in parsed.drain(..) {
                let _ = msg::error_of(&m);
                if m.ty > 3 {
                    out.push(m);
                }
            }
        }
        if self.r.below(20) == 0 {
            return Err(Error::Kernel { errno: 2, message: None });
        }
        Ok(out)
    }
}

#[test]
fn fuzz_parsers() {
    let mut f = Fuzz { r: Rng(0x9e3779b97f4a7c15), fam: 0x1c };
    let nl = Nl80211 { family: 0x1c };
    for i in 0..60000u32 {
        let _ = system_caps(&mut f, None);
        let _ = rtnl::host_state(&mut f, &[]);
        let _ = rtnl::rules(&mut f, i % 2 == 0);
        let _ = rtnl::nexthops(&mut f);
        let _ = rtnl::route_get(&mut f, "192.0.2.1".parse().unwrap(), Some(7));
        let mut h = axross_wifi_core::host::HostState::default();
        let _ = tunnels::sessions_and_tunnels(&mut f, None, &mut h, &[(None, "192.0.2.9".parse().unwrap())]);
        let _ = nl.scan_results(&mut f, 3, true);
        let _ = nl.survey(&mut f, 3);
        let _ = nl.new_interface(&mut f, 0, "axw0", axross_wifi_core::caps::IfType::Station, false);
        let _ = genl::family_id(&mut f, "nl80211");
        let b = rand_attrs(&mut f.r, 0);
        let _ = nl80211::parse_wiphy(&b);
        let _ = nl80211::parse_interface(&b);
        let _ = nl80211_ops::ssid_from_ies(&b);
        let _ = tunnels::parse_wg_device(&b);
        for a in Attrs::new(&b).flatten() {
            let _ = a.uint();
            let _ = a.nested().count();
        }
        // raw datagram parse
        let n = f.r.below(64) as usize;
        let raw: Vec<u8> = (0..n).map(|_| f.r.next() as u8).collect();
        if let Ok(ms) = msg::parse(&raw) {
            for m in &ms {
                let _ = msg::error_of(m);
                let _ = m.genl();
                let _ = m.after(16);
            }
        }
    }
}
