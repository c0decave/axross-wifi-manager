//! A fake machine for the executor's tests: records every call in order,
//! keeps the state the calls make, can be told to fail a step.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axross_wifi_core::caps::{IfType, SystemCaps};
use axross_wifi_core::host::HostState;
use axross_wifi_core::net::IfAddr;
use axross_wifi_core::plan::Takeover;
use axross_wifi_core::plan::Unit;

use crate::system::{Pid, RouteOp, RuleOp, System};

#[derive(Default)]
pub struct FakeSystem {
    pub ops: Vec<String>,
    pub caps: SystemCaps,
    pub host: HostState,
    pub links: BTreeMap<String, bool>,
    pub files: BTreeMap<String, (String, u32)>,
    pub sysctls: BTreeMap<String, String>,
    pub procs: BTreeMap<Pid, Option<i32>>,
    /// The further BSS interfaces each hostapd made (gone when it ends).
    pub bss_of: BTreeMap<Pid, Vec<String>>,
    pub next_pid: Pid,
    pub now: u64,
    /// Seconds since the boot.
    pub boot: u64,
    /// Fail the first call whose op text contains this.
    pub fail_on: Option<String>,
    pub gateways: BTreeMap<String, std::net::IpAddr>,
    pub nft_table: Option<serde_json::Value>,
    pub routes: BTreeSet<String>,
    pub rules: BTreeSet<String>,
    pub released: BTreeSet<String>,
    pub bridges: BTreeMap<String, Vec<String>>,
    pub accept_ra: Vec<(String, String)>,
    pub leases: BTreeMap<String, axross_wifi_core::host::Lease>,
    /// Addresses as add_addr/del_addr left them (plus a lease's).
    pub addrs: BTreeMap<String, Vec<IfAddr>>,
    /// Updates of the uplink sets (flush + add element).
    pub nft_set_updates: Vec<serde_json::Value>,
    /// `net.ipv4.ip_forward` (`None`: cannot be read).
    pub ip_forward: Option<String>,
    /// Every journal written: (how many ops had run, its text).
    pub journal_at: Vec<(usize, String)>,
}

impl FakeSystem {
    fn op(&mut self, s: String) -> Result<(), String> {
        let fail = self.fail_on.as_ref().is_some_and(|f| s.contains(f.as_str()));
        self.ops.push(s.clone());
        if fail {
            self.fail_on = None;
            return Err(format!("injected failure at {s}"));
        }
        Ok(())
    }

    pub fn has(&self, prefix: &str) -> bool {
        self.ops.iter().any(|o| o.starts_with(prefix))
    }

    pub fn index(&self, prefix: &str) -> Option<usize> {
        self.ops.iter().position(|o| o.starts_with(prefix))
    }
}

impl System for FakeSystem {
    fn caps(&mut self) -> Result<SystemCaps, String> {
        Ok(self.caps.clone())
    }
    fn host(&mut self, _caps: &SystemCaps) -> Result<HostState, String> {
        Ok(self.host.clone())
    }
    fn new_interface(&mut self, phy: u32, name: &str, ty: IfType, four_addr: bool) -> Result<(), String> {
        self.op(format!("new_interface {name} phy{phy} {}{}", ty.label(), if four_addr { " 4addr" } else { "" }))?;
        self.links.insert(name.into(), false);
        Ok(())
    }
    fn del_interface(&mut self, name: &str) -> Result<(), String> {
        self.op(format!("del_interface {name}"))?;
        self.links.remove(name);
        // (as the kernel: its addresses and routes go with it)
        self.addrs.remove(name);
        let dev = format!(" dev {name} ");
        self.routes.retain(|r| !r.contains(&dev));
        self.sysctls.retain(|k, _| k.split('/').nth(3) != Some(name));
        Ok(())
    }
    fn new_bridge(&mut self, name: &str) -> Result<(), String> {
        self.op(format!("new_bridge {name}"))?;
        self.bridges.insert(name.into(), Vec::new());
        self.links.insert(name.into(), false);
        Ok(())
    }
    fn del_bridge(&mut self, name: &str) -> Result<(), String> {
        self.op(format!("del_bridge {name}"))?;
        self.bridges.remove(name);
        self.links.remove(name);
        self.sysctls.retain(|k, _| k.split('/').nth(3) != Some(name));
        Ok(())
    }
    fn set_master(&mut self, name: &str, bridge: Option<&str>) -> Result<(), String> {
        self.op(format!("set_master {name} {}", bridge.unwrap_or("-")))?;
        for v in self.bridges.values_mut() {
            v.retain(|x| x != name);
        }
        if let Some(b) = bridge {
            self.bridges.entry(b.into()).or_default().push(name.into());
        }
        Ok(())
    }
    fn own_links(&mut self) -> Vec<String> {
        self.links.keys().filter(|n| n.starts_with("axw")).cloned().collect()
    }
    fn set_mac(&mut self, name: &str, mac: &str) -> Result<(), String> {
        self.op(format!("set_mac {name} {mac}"))
    }
    fn set_link(&mut self, name: &str, up: bool) -> Result<(), String> {
        self.op(format!("set_link {name} {}", if up { "up" } else { "down" }))?;
        self.links.insert(name.into(), up);
        Ok(())
    }
    fn link_up(&mut self, name: &str) -> Result<Option<bool>, String> {
        Ok(self.links.get(name).copied())
    }
    fn add_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String> {
        self.op(format!("add_addr {name} {a}"))?;
        self.addrs.entry(name.into()).or_default().push(*a);
        Ok(())
    }
    fn del_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String> {
        self.op(format!("del_addr {name} {a}"))?;
        if let Some(v) = self.addrs.get_mut(name) {
            v.retain(|x| x != a);
        }
        Ok(())
    }
    fn join(
        &mut self,
        mesh: bool,
        name: &str,
        id: &[u8],
        freq: u32,
        _w: u32,
        _c: u32,
        _bi: Option<u32>,
    ) -> Result<(), String> {
        self.op(format!("join {} {name} {} {freq}", if mesh { "mesh" } else { "ibss" }, String::from_utf8_lossy(id)))
    }
    fn leave(&mut self, mesh: bool, name: &str) -> Result<(), String> {
        self.op(format!("leave {} {name}", if mesh { "mesh" } else { "ibss" }))
    }
    fn gateway_of(&mut self, dev: &str, _v6: bool) -> Result<Option<std::net::IpAddr>, String> {
        Ok(self.gateways.get(dev).copied())
    }
    fn lease(&mut self, dev: &str) -> Result<Option<axross_wifi_core::host::Lease>, String> {
        Ok(self.leases.get(dev).copied())
    }
    fn addrs_of(&mut self, dev: &str) -> Vec<IfAddr> {
        let mut v = self.addrs.get(dev).cloned().unwrap_or_default();
        // the host's own interfaces as the host state says
        if !dev.starts_with("axw") {
            v.extend(self.host.addrs.iter().filter(|a| a.ifname == dev).map(|a| a.addr));
        }
        // dhcpcd's address, while its unit runs
        if let Some(l) = self.leases.get(dev)
            && self.ops.iter().any(|o| o.starts_with("spawn dhcpcd-") || o.contains(&format!("{dev}.network")))
        {
            let a = IfAddr::V4 { addr: l.addr, len: l.len };
            if !v.contains(&a) && !self.ops.contains(&format!("del_addr {dev} {a}")) {
                v.push(a);
            }
        }
        v
    }
    fn master_of(&mut self, name: &str) -> Option<String> {
        self.bridges.iter().find(|(_, ports)| ports.iter().any(|p| p == name)).map(|(b, _)| b.clone())
    }
    fn add_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String> {
        let s = format!("table {} dev {} via {:?}", r.table, r.dev, gw);
        self.op(format!("add_route {s}"))?;
        self.routes.insert(s);
        Ok(())
    }
    fn del_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String> {
        let s = format!("table {} dev {} via {:?}", r.table, r.dev, gw);
        self.op(format!("del_route {s}"))?;
        self.routes.remove(&s);
        Ok(())
    }
    fn add_rule(&mut self, r: &RuleOp) -> Result<(), String> {
        let s = format!("prio {} from {} table {}", r.priority, r.src, r.table);
        self.op(format!("add_rule {s}"))?;
        self.rules.insert(s);
        Ok(())
    }
    fn del_rule(&mut self, r: &RuleOp) -> Result<(), String> {
        let s = format!("prio {} from {} table {}", r.priority, r.src, r.table);
        self.op(format!("del_rule {s}"))?;
        self.rules.remove(&s);
        Ok(())
    }
    fn flush_ours(&mut self) -> Result<(), String> {
        self.op("flush_ours".into())?;
        self.routes.clear();
        self.rules.clear();
        Ok(())
    }
    fn sysctl(&mut self, key: &str, value: &str) -> Result<String, String> {
        if !crate::real::sysctl_allowed(key, value) {
            return Err(format!("refusing to set {key}"));
        }
        let old = self.sysctl_get(key)?;
        self.op(format!("sysctl {key}={value}"))?;
        self.sysctls.insert(key.into(), value.into());
        Ok(old)
    }
    fn ip_forward(&mut self) -> Option<String> {
        self.ip_forward.clone()
    }
    fn sysctl_get(&mut self, key: &str) -> Result<String, String> {
        if !crate::real::sysctl_allowed(key, "0") {
            return Err(format!("refusing to read {key}"));
        }
        // (as in /proc: an interface's sysctls exist while it does)
        if let Some(i) = key.split('/').nth(3)
            && axross_wifi_core::net::is_own_ifname(i)
            && !self.links.contains_key(i)
        {
            return Err(format!("{key}: No such file or directory (os error 2)"));
        }
        if let Some(v) = self.sysctls.get(key) {
            return Ok(v.clone());
        }
        let ra = key.strip_prefix("net/ipv6/conf/").and_then(|k| k.strip_suffix("/accept_ra"));
        Ok(ra
            .and_then(|i| self.accept_ra.iter().find(|(n, _)| n == i))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "0".into()))
    }
    fn accept_ra(&mut self) -> Vec<(String, String)> {
        self.accept_ra.clone()
    }
    fn nft(&mut self, ruleset: &serde_json::Value, check: bool) -> Result<(), String> {
        let n = ruleset["nftables"].as_array().map(|a| a.len()).unwrap_or(0);
        self.op(format!("nft {} {n}", if check { "check" } else { "apply" }))?;
        if !axross_wifi_core::firewall::only_our_table(ruleset) {
            return Err("not only our table".into());
        }
        if !check && ruleset["nftables"][0].get("flush").is_some() {
            self.nft_set_updates.push(ruleset.clone());
            return Ok(());
        }
        if !check {
            // a removal of the inet table is add+delete only
            let inet_removal =
                n <= 2 && ruleset["nftables"][0].pointer("/add/table/family").and_then(|f| f.as_str()) == Some("inet");
            let bridge_removal = n <= 2 && !inet_removal;
            if inet_removal {
                self.nft_table = None;
            } else if !bridge_removal {
                self.nft_table = Some(ruleset.clone());
            }
        }
        Ok(())
    }
    fn write_file(&mut self, path: &str, content: &str, mode: u32) -> Result<(), String> {
        if path != crate::exec::JOURNAL && path != crate::exec::CARDS {
            self.op(format!("write {path} {mode:o}"))?;
        } else {
            self.journal_at.push((self.ops.len(), content.to_string()));
        }
        self.files.insert(path.into(), (content.into(), mode));
        Ok(())
    }
    fn remove_file(&mut self, path: &str) -> Result<(), String> {
        if path != crate::exec::JOURNAL && path != crate::exec::CARDS {
            self.op(format!("remove {path}"))?;
        }
        self.files.remove(path);
        Ok(())
    }
    fn read_file(&mut self, path: &str) -> Result<Option<String>, String> {
        Ok(self.files.get(path).map(|(c, _)| c.clone()))
    }
    fn make_dir(&mut self, path: &str) -> Result<(), String> {
        self.op(format!("mkdir {path}"))
    }
    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        self.op(format!("rmdir {path}"))
    }
    fn list_dir(&mut self, dir: &str) -> Vec<String> {
        let d = format!("{}/", dir.trim_end_matches('/'));
        self.files.keys().filter(|p| p.starts_with(&d) && !p[d.len()..].contains('/')).cloned().collect()
    }
    fn spawn(&mut self, unit: &Unit, dir: &str) -> Result<Pid, String> {
        self.op(format!("spawn {} {dir}", unit.id))?;
        self.next_pid += 1;
        let pid = 1000 + self.next_pid;
        // (hostapd makes the interfaces of its further BSSes itself)
        if unit.kind == axross_wifi_core::plan::UnitKind::Hostapd {
            let bss: Vec<String> = unit
                .files
                .iter()
                .flat_map(|f| f.content.lines().filter_map(|l| l.strip_prefix("bss=")))
                .map(String::from)
                .collect();
            for b in &bss {
                self.links.entry(b.clone()).or_insert(false);
            }
            self.bss_of.insert(pid, bss);
        }
        self.procs.insert(pid, None);
        Ok(pid)
    }
    fn stop(&mut self, pid: Pid, _grace: Duration) -> Result<(), String> {
        self.op(format!("stop {pid}"))?;
        self.procs.insert(pid, Some(0));
        for b in self.bss_of.remove(&pid).unwrap_or_default() {
            self.links.remove(&b);
            self.sysctls.retain(|k, _| k.split('/').nth(3) != Some(b.as_str()));
        }
        Ok(())
    }
    fn exited(&mut self, pid: Pid) -> Option<i32> {
        self.procs.get(&pid).copied().flatten()
    }
    fn ctrl(&mut self, socket: &str, cmd: &str) -> Result<String, String> {
        self.op(format!("ctrl {socket} {cmd}"))?;
        Ok("state=ENABLED\n".into())
    }
    fn release(&mut self, t: &Takeover) -> Result<(), String> {
        self.op(format!("release {} {}", t.ifname, t.manager.label()))?;
        self.released.insert(t.ifname.clone());
        Ok(())
    }
    fn hand_back(&mut self, t: &Takeover) -> Result<(), String> {
        self.op(format!("hand_back {} {}", t.ifname, t.manager.label()))?;
        self.released.remove(&t.ifname);
        Ok(())
    }
    fn reload_udev(&mut self) -> Result<(), String> {
        self.op("reload_udev".into())
    }
    fn reload_networkd(&mut self) -> Result<(), String> {
        self.op("reload_networkd".into())
    }
    fn survey(&mut self, phy: u32, _show: bool, may_create: bool) -> Result<axross_wifi_core::plan::Survey, String> {
        self.op(format!("survey phy{phy}{}", if may_create { " may-create" } else { "" }))?;
        Ok(axross_wifi_core::plan::Survey {
            phy: format!("phy{phy}"),
            channels: vec![axross_wifi_core::plan::ChannelLoad {
                freq_mhz: 2412,
                networks: 5,
                busy: Some(0.7),
                ..Default::default()
            }],
            networks: Vec::new(),
        })
    }
    fn sleep(&mut self, d: Duration) {
        self.now += d.as_millis() as u64;
    }
    fn now_ms(&mut self) -> u64 {
        self.now
    }
    fn boot_secs(&mut self) -> Option<u64> {
        Some(self.boot)
    }
}
