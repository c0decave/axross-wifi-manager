//! The real machine: netlink, files under the allowed paths only, the
//! forwarding sysctls only, `nft` (our tables only), the four programs, the
//! managers. Every guard is a free function with a test.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axross_wifi_core::caps::{IfType, SystemCaps};
use axross_wifi_core::host::{HostState, Managed};
use axross_wifi_core::net::{IfAddr, Mac, is_own_ifname, is_reserved_ifname, valid_ifname};
use axross_wifi_core::plan::{Arg, RTPROT_AXW, RUN_DIR, TABLE_BASE, TABLE_LAST, Takeover, Unit};
use axross_wifi_netlink::nl80211::Nl80211;
use axross_wifi_netlink::rtnl::{self, RouteSpec, Rule};
use axross_wifi_netlink::{Protocol, Socket};

use crate::log::Log;
use crate::managers::Managers;
use crate::system::{Pid, RouteOp, RuleOp, System};

/// Where files may be written (and removed).
const ALLOWED: [&str; 5] = [
    "/run/axross-wifi/",
    "/var/lib/axross-wifi/",
    "/run/udev/rules.d/00-axross-wifi",
    "/run/systemd/network/00-axross-wifi-",
    "/run/systemd/system/iwd.service.d/50-axross-wifi",
];

pub fn path_allowed(p: &str) -> bool {
    !p.contains("/../") && !p.ends_with("/..") && !p.contains('\0') && ALLOWED.iter().any(|a| p.starts_with(a))
}

/// A directory the helper may remove: a unit's below the runtime directory.
pub fn remove_dir_allowed(p: &str) -> bool {
    p.starts_with(&format!("{RUN_DIR}/"))
        && !p.contains("..")
        && p.len() > RUN_DIR.len() + 1
        && !p[RUN_DIR.len() + 1..].contains('/')
}

/// The sysctls the helper may write: per-interface IPv4 forwarding, IPv6
/// `accept_ra` per interface, the global IPv6 forwarding switch; never
/// `all`/`default`/`lo` otherwise; values 0, 1, 2.
pub fn sysctl_allowed(key: &str, value: &str) -> bool {
    let parts: Vec<&str> = key.split('/').collect();
    let ok = match parts.as_slice() {
        ["net", "ipv6", "conf", "all", "forwarding"] => true,
        ["net", "ipv4", "conf", ifname, "forwarding"] => valid_ifname(ifname) && !is_reserved_ifname(ifname),
        ["net", "ipv6", "conf", ifname, "accept_ra"] => valid_ifname(ifname) && !is_reserved_ifname(ifname),
        _ => false,
    };
    ok && ["0", "1", "2"].contains(&value)
}

/// Our routes: protocol 213 in our tables.
pub fn route_is_ours(table: u32, protocol: u8) -> bool {
    protocol == RTPROT_AXW && (TABLE_BASE..=TABLE_LAST).contains(&table)
}

/// Our rules: protocol 213 at our priorities.
pub fn rule_is_ours(priority: u32, protocol: u8) -> bool {
    protocol == RTPROT_AXW && (TABLE_BASE..=TABLE_LAST).contains(&priority)
}

/// Write a file atomically (temporary file, fsync, rename), never through a
/// symlink (neither the file nor its directory).
pub fn write_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let dir = path.parent().ok_or("no directory")?;
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} is not a plain directory", dir.display()));
    }
    let tmp =
        dir.join(format!(".{}.tmp{}", path.file_name().and_then(|f| f.to_str()).unwrap_or("f"), std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn write_allowed(path: &str, content: &str, mode: u32) -> Result<(), String> {
    if !path_allowed(path) {
        return Err(format!("refusing to write {path}"));
    }
    write_atomic(Path::new(path), content, mode)
}

/// Every process with its command line (for the takeover check).
pub fn processes() -> Vec<(u32, Vec<String>)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == std::process::id() {
            continue;
        }
        if let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) {
            let argv: Vec<String> = raw
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            if !argv.is_empty() {
                out.push((pid, argv));
            }
        }
    }
    out
}

/// A process's start time (clock ticks since boot, `/proc/PID/stat` field
/// 22): a pid reused by another process has another one.
pub fn start_time(pid: Pid) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the command name (field 2) may hold spaces and ')': read after the last ')'
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Whether `pid` still is the `program` we started (a pid from an old
/// journal may have been reused, even by the same program).
pub fn pid_is(pid: Pid, program: &str, started: u64) -> bool {
    let name_ok = fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .and_then(|raw| raw.split(|b| *b == 0).next().map(|a| String::from_utf8_lossy(a).into_owned()))
        .is_some_and(|argv0| argv0.rsplit('/').next() == Some(program));
    name_ok && started != 0 && start_time(pid) == Some(started)
}

/// The programs the helper may run, from fixed directories (or the
/// root-owned /etc/axross-wifi/helper.toml, naming root-owned binaries).
#[derive(Clone, Debug)]
pub struct Programs {
    pub paths: BTreeMap<String, String>,
}

pub const PROGRAMS: [&str; 6] = ["hostapd", "wpa_supplicant", "dnsmasq", "dhcpcd", "nft", "udevadm"];

/// A file only root can change.
fn root_only(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

impl Programs {
    pub fn find() -> Programs {
        let mut paths = BTreeMap::new();
        for p in PROGRAMS {
            for d in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
                let c = format!("{d}/{p}");
                if Path::new(&c).is_file() {
                    paths.insert(p.to_string(), c);
                    break;
                }
            }
        }
        let conf = Path::new("/etc/axross-wifi/helper.toml");
        if root_only(conf)
            && let Ok(text) = fs::read_to_string(conf)
            && let Ok(t) = text.parse::<toml::Table>()
            && let Some(progs) = t.get("programs").and_then(|v| v.as_table())
        {
            for (k, v) in progs {
                if PROGRAMS.contains(&k.as_str())
                    && let Some(s) = v.as_str()
                    && s.starts_with('/')
                    && root_only(Path::new(s))
                    && Path::new(s).parent().is_some_and(root_only)
                {
                    paths.insert(k.clone(), s.to_string());
                }
            }
        }
        Programs { paths }
    }

    pub fn get(&self, p: &str) -> Result<&str, String> {
        self.paths.get(p).map(String::as_str).ok_or_else(|| {
            format!("{p} is not installed: install the package {}", axross_wifi_core::host::package_hint(p))
        })
    }

    pub fn missing(&self) -> Vec<String> {
        PROGRAMS.iter().filter(|p| !self.paths.contains_key(**p)).map(|p| p.to_string()).collect()
    }
}

/// The two system calls std has no safe form for.
mod sys {
    /// Send a signal to a process.
    #[allow(unsafe_code)]
    pub fn signal(pid: u32, sig: i32) -> bool {
        // SAFETY: kill(2) with a pid and a signal number; no memory involved.
        unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
    }
}

/// Whether we run as root (the owner of /proc/self is our effective uid).
pub fn is_root() -> bool {
    fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

/// Run a program to its end within a budget; its output is read on threads
/// of its own, so a large output never blocks it.
pub fn run(program: &str, args: &[&str], budget: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let read = |s: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(mut s) = s {
                let _ = s.by_ref().take(16 << 20).read_to_end(&mut v);
            }
            v
        })
    };
    let out = read(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let err = read(child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() > budget => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish within {} s", budget.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned();
    if status.success() {
        Ok(stdout)
    } else {
        Err(format!("{program} failed: {}", stderr.trim().chars().take(600).collect::<String>()))
    }
}

/// Base chains of other tables on the forward hook that drop: by policy,
/// or by a last rule that drops or rejects everything (firewalld ends its
/// chains so), from `nft -j list ruleset`.
pub fn foreign_forward_drop(ruleset: &serde_json::Value) -> Vec<String> {
    let items = ruleset["nftables"].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in &items {
        let c = &item["chain"];
        if c.is_null() || c["hook"] != "forward" || c["table"] == axross_wifi_core::firewall::TABLE {
            continue;
        }
        let (fam, table, name) =
            (c["family"].as_str().unwrap_or(""), c["table"].as_str().unwrap_or(""), c["name"].as_str().unwrap_or(""));
        let last = items
            .iter()
            .filter_map(|i| i.get("rule"))
            .rfind(|r| r["family"] == fam && r["table"] == table && r["chain"] == name)
            .and_then(|r| r["expr"].as_array().cloned());
        let terminal = last.is_some_and(|e| {
            e.iter().all(|x| x.get("counter").is_some() || x.get("drop").is_some() || x.get("reject").is_some())
                && e.iter().any(|x| x.get("drop").is_some() || x.get("reject").is_some())
        });
        if c["policy"] == "drop" || terminal {
            out.push(format!("{fam} {table} {name}"));
        }
    }
    out
}

/// The router of a dhcpcd lease dump (`dhcpcd -U IFNAME`: `routers='a b'`).
pub fn lease_router(dump: &str) -> Option<std::net::IpAddr> {
    dump.lines()
        .find_map(|l| l.strip_prefix("routers="))
        .map(|v| v.trim_matches(|c| c == '\'' || c == '"'))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

pub struct RealSystem {
    genl: Socket,
    route: Socket,
    nl: Option<Nl80211>,
    programs: Programs,
    children: BTreeMap<Pid, Child>,
    log: Arc<Mutex<Log>>,
    managers: Managers,
    start: Instant,
    ctrl_n: u64,
}

impl RealSystem {
    pub fn new(log: Arc<Mutex<Log>>) -> Result<RealSystem, String> {
        // the runtime directory 0700 before anything is written into it
        // (systemd makes it so; --run-profile and --cleanup do it here)
        fs::create_dir_all(RUN_DIR).map_err(|e| format!("{RUN_DIR}: {e}"))?;
        fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o700)).map_err(|e| format!("{RUN_DIR}: {e}"))?;
        let genl = Socket::open(Protocol::Generic).map_err(|e| e.to_string())?;
        let route = Socket::open(Protocol::Route).map_err(|e| e.to_string())?;
        Ok(RealSystem {
            genl,
            route,
            nl: None,
            programs: Programs::find(),
            children: BTreeMap::new(),
            log,
            managers: Managers::new(),
            start: Instant::now(),
            ctrl_n: 0,
        })
    }

    fn nl(&mut self) -> Result<Nl80211, String> {
        if let Some(n) = self.nl {
            return Ok(n);
        }
        let n = Nl80211::resolve(&mut self.genl).map_err(|e| e.to_string())?;
        self.nl = Some(n);
        Ok(n)
    }

    fn ifindex(&self, name: &str) -> Result<u32, String> {
        if !valid_ifname(name) {
            return Err(format!("{name:?} is not an interface name"));
        }
        fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| format!("no interface {name}"))
    }

    fn spec(&self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<RouteSpec, String> {
        let dst = match &r.dst {
            None => None,
            Some(d) => {
                let (a, l) = d.split_once('/').ok_or("bad destination")?;
                Some((a.parse().map_err(|_| "bad destination")?, l.parse().map_err(|_| "bad destination")?))
            }
        };
        if !route_is_ours(r.table, RTPROT_AXW) {
            return Err(format!("table {} is not one of ours", r.table));
        }
        Ok(RouteSpec {
            v6: r.v6,
            dst,
            gateway: gw,
            oif: self.ifindex(&r.dev)?,
            table: r.table,
            metric: r.metric,
            protocol: RTPROT_AXW,
        })
    }

    fn rule(&self, r: &RuleOp) -> Result<Rule, String> {
        let (a, l) = r.src.split_once('/').ok_or("bad source")?;
        if !rule_is_ours(r.priority, RTPROT_AXW) {
            return Err(format!("priority {} is not one of ours", r.priority));
        }
        Ok(Rule {
            v6: r.v6,
            priority: r.priority,
            src: Some((a.parse().map_err(|_| "bad source")?, l.parse().map_err(|_| "bad source")?)),
            table: r.table,
            suppress_prefixlen: r.suppress_prefixlen.map(u32::from),
            protocol: RTPROT_AXW,
        })
    }
}

impl System for RealSystem {
    fn caps(&mut self) -> Result<SystemCaps, String> {
        axross_wifi_netlink::system_caps(&mut self.genl, Some(Path::new("/sys"))).map_err(|e| e.to_string())
    }

    fn host(&mut self, caps: &SystemCaps) -> Result<HostState, String> {
        let wireless: Vec<(String, u32)> =
            caps.phys.iter().flat_map(|p| p.interfaces.iter().map(move |i| (i.name.clone(), p.index))).collect();
        let mut h = rtnl::host_state(&mut self.route, &wireless).map_err(|e| e.to_string())?;
        let names: Vec<String> = wireless.iter().map(|(n, _)| n.clone()).filter(|n| !is_own_ifname(n)).collect();
        h.managed =
            self.managers.detect(&names).into_iter().map(|(ifname, manager)| Managed { ifname, manager }).collect();
        if let Ok(nft) = self.programs.get("nft").map(str::to_string)
            && let Ok(text) = run(&nft, &["-j", "list", "ruleset"], Duration::from_secs(10))
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
        {
            h.foreign_forward_drop = foreign_forward_drop(&v);
        }
        h.dhcpcd_manager = processes().iter().any(|(_, argv)| {
            argv.first().is_some_and(|a| a.rsplit('/').next() == Some("dhcpcd"))
                && !argv.iter().skip(1).any(|a| {
                    valid_ifname(a) && !a.starts_with('-') && Path::new(&format!("/sys/class/net/{a}")).exists()
                })
        });
        h.session_ifaces = axross_wifi_core::host::session_ifaces(
            &fs::read_to_string("/proc/net/tcp").unwrap_or_default(),
            &fs::read_to_string("/proc/net/tcp6").unwrap_or_default(),
            &h.addrs,
        );
        h.br_netfilter =
            fs::read_to_string("/proc/sys/net/bridge/bridge-nf-call-iptables").is_ok_and(|v| v.trim() == "1");
        h.missing_programs = self.programs.missing();
        Ok(h)
    }

    fn new_interface(&mut self, phy: u32, name: &str, ty: IfType, four_addr: bool) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to create {name}"));
        }
        let nl = self.nl()?;
        nl.new_interface(&mut self.genl, phy, name, ty, four_addr)
            .map(|_| ())
            .map_err(|e| format!("creating {name}: {e}"))
    }

    fn del_interface(&mut self, name: &str) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to delete {name}"));
        }
        let Ok(i) = self.ifindex(name) else { return Ok(()) };
        let nl = self.nl()?;
        nl.del_interface(&mut self.genl, i).map_err(|e| format!("deleting {name}: {e}"))
    }

    fn new_bridge(&mut self, name: &str) -> Result<(), String> {
        if !name.starts_with("axwbr") || !is_own_ifname(name) {
            return Err(format!("refusing to make the bridge {name}"));
        }
        rtnl::new_bridge(&mut self.route, name).map_err(|e| format!("bridge {name}: {e}"))
    }

    fn del_bridge(&mut self, name: &str) -> Result<(), String> {
        if !name.starts_with("axwbr") || !is_own_ifname(name) {
            return Err(format!("refusing to delete {name}"));
        }
        let Ok(i) = self.ifindex(name) else { return Ok(()) };
        rtnl::del_link(&mut self.route, i).map_err(|e| format!("bridge {name}: {e}"))
    }

    fn set_master(&mut self, name: &str, bridge: Option<&str>) -> Result<(), String> {
        let i = self.ifindex(name)?;
        let m = match bridge {
            Some(b) => self.ifindex(b)?,
            None => 0,
        };
        rtnl::set_master(&mut self.route, i, m)
            .map_err(|e| format!("{name} into {}: {e}", bridge.unwrap_or("no bridge")))
    }

    fn own_links(&mut self) -> Vec<String> {
        fs::read_dir("/sys/class/net")
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .filter(|n| is_own_ifname(n))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn set_mac(&mut self, name: &str, mac: &str) -> Result<(), String> {
        let m: Mac = mac.parse()?;
        let i = self.ifindex(name)?;
        rtnl::set_mac(&mut self.route, i, &m.0).map_err(|e| format!("{name} address: {e}"))
    }

    fn set_link(&mut self, name: &str, up: bool) -> Result<(), String> {
        let i = self.ifindex(name)?;
        rtnl::set_link(&mut self.route, i, up).map_err(|e| format!("{name} {}: {e}", if up { "up" } else { "down" }))
    }

    fn link_up(&mut self, name: &str) -> Result<Option<bool>, String> {
        let Ok(flags) = fs::read_to_string(format!("/sys/class/net/{name}/flags")) else { return Ok(None) };
        let v = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        Ok(Some(v & 1 != 0))
    }

    fn add_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to address {name}"));
        }
        let i = self.ifindex(name)?;
        rtnl::add_addr(&mut self.route, i, a).map_err(|e| format!("{name} {a}: {e}"))
    }

    fn del_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String> {
        let Ok(i) = self.ifindex(name) else { return Ok(()) };
        rtnl::del_addr(&mut self.route, i, a).map_err(|e| format!("{name} {a}: {e}"))
    }

    fn join(
        &mut self,
        mesh: bool,
        name: &str,
        id: &[u8],
        freq: u32,
        width: u32,
        center: u32,
        bi: Option<u32>,
    ) -> Result<(), String> {
        let i = self.ifindex(name)?;
        let nl = self.nl()?;
        nl.join(&mut self.genl, mesh, i, id, freq, width, center, bi).map_err(|e| format!("{name} join: {e}"))
    }

    fn leave(&mut self, mesh: bool, name: &str) -> Result<(), String> {
        let Ok(i) = self.ifindex(name) else { return Ok(()) };
        let nl = self.nl()?;
        nl.leave(&mut self.genl, mesh, i).map_err(|e| e.to_string())
    }

    fn gateway_of(&mut self, dev: &str, v6: bool) -> Result<Option<std::net::IpAddr>, String> {
        let i = self.ifindex(dev)?;
        let routes = rtnl::routes(&mut self.route).map_err(|e| e.to_string())?;
        Ok(routes
            .iter()
            .filter(|r| {
                r.v6 == v6 && r.dst.is_none() && r.table == 254 && (r.oif == Some(i) || r.nexthop_oifs.contains(&i))
            })
            .min_by_key(|r| r.metric)
            .and_then(|r| r.gateway))
    }

    fn lease_gateway(&mut self, dev: &str) -> Result<Option<std::net::IpAddr>, String> {
        if !is_own_ifname(dev) {
            return Ok(None);
        }
        let d = self.programs.get("dhcpcd")?.to_string();
        Ok(run(&d, &["-U", "-4", dev], Duration::from_secs(5)).ok().and_then(|o| lease_router(&o)))
    }

    fn add_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String> {
        let s = self.spec(r, gw)?;
        rtnl::add_route(&mut self.route, &s).map_err(|e| format!("route via {}: {e}", r.dev))
    }

    fn del_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String> {
        let Ok(s) = self.spec(r, gw) else { return Ok(()) };
        rtnl::del_route(&mut self.route, &s).map_err(|e| e.to_string())
    }

    fn add_rule(&mut self, r: &RuleOp) -> Result<(), String> {
        let x = self.rule(r)?;
        rtnl::add_rule(&mut self.route, &x).map_err(|e| format!("rule from {}: {e}", r.src))
    }

    fn del_rule(&mut self, r: &RuleOp) -> Result<(), String> {
        let x = self.rule(r)?;
        rtnl::del_rule(&mut self.route, &x).map_err(|e| e.to_string())
    }

    fn flush_ours(&mut self) -> Result<(), String> {
        for r in rtnl::routes(&mut self.route).map_err(|e| e.to_string())? {
            if route_is_ours(r.table, r.protocol) {
                let spec = RouteSpec {
                    v6: r.v6,
                    dst: r.dst,
                    gateway: r.gateway,
                    oif: r.oif.unwrap_or(0),
                    table: r.table,
                    metric: r.metric,
                    protocol: r.protocol,
                };
                let _ = rtnl::del_route(&mut self.route, &spec);
            }
        }
        for v6 in [false, true] {
            for r in rtnl::rules(&mut self.route, v6).map_err(|e| e.to_string())? {
                if rule_is_ours(r.priority, r.protocol) {
                    let _ = rtnl::del_rule(&mut self.route, &r);
                }
            }
        }
        Ok(())
    }

    fn sysctl(&mut self, key: &str, value: &str) -> Result<String, String> {
        if !sysctl_allowed(key, value) {
            return Err(format!("refusing to set {key}"));
        }
        let path = format!("/proc/sys/{key}");
        let old = fs::read_to_string(&path).map_err(|e| format!("{key}: {e}"))?.trim().to_string();
        fs::write(&path, value).map_err(|e| format!("{key}: {e}"))?;
        Ok(old)
    }

    fn accept_ra(&mut self) -> Vec<(String, String)> {
        fs::read_dir("/proc/sys/net/ipv6/conf")
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .filter(|n| valid_ifname(n) && !is_reserved_ifname(n))
                    .filter_map(|n| {
                        fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{n}/accept_ra"))
                            .ok()
                            .map(|v| (n, v.trim().to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn nft(&mut self, ruleset: &serde_json::Value, check: bool) -> Result<(), String> {
        if !axross_wifi_core::firewall::only_our_table(ruleset) {
            return Err("refusing a ruleset that touches other tables".into());
        }
        let nft = self.programs.get("nft")?.to_string();
        let path = format!("{RUN_DIR}/nft.json");
        write_allowed(&path, &serde_json::to_string(ruleset).map_err(|e| e.to_string())?, 0o600)?;
        let args: Vec<&str> = if check { vec!["-c", "-j", "-f", &path] } else { vec!["-j", "-f", &path] };
        let r = run(&nft, &args, Duration::from_secs(20)).map(|_| ());
        let _ = fs::remove_file(&path);
        r
    }

    fn write_file(&mut self, path: &str, content: &str, mode: u32) -> Result<(), String> {
        write_allowed(path, content, mode)
    }

    fn remove_file(&mut self, path: &str) -> Result<(), String> {
        if !path_allowed(path) {
            return Err(format!("refusing to remove {path}"));
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    fn read_file(&mut self, path: &str) -> Result<Option<String>, String> {
        if !path_allowed(path) {
            return Err(format!("refusing to read {path}"));
        }
        match fs::read_to_string(path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    fn make_dir(&mut self, path: &str) -> Result<(), String> {
        let p = format!("{path}/");
        let roots = [
            "/run/udev/rules.d",
            "/run/systemd/network",
            "/run/systemd/system/iwd.service.d",
            "/run/axross-wifi",
            "/var/lib/axross-wifi",
        ];
        if !path_allowed(&p) && !roots.contains(&path) {
            return Err(format!("refusing to create {path}"));
        }
        fs::create_dir_all(path).map_err(|e| format!("{path}: {e}"))?;
        if path.starts_with(RUN_DIR) || path.starts_with("/var/lib/axross-wifi") {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        if !remove_dir_allowed(path) {
            return Err(format!("refusing to remove {path}"));
        }
        let _ = fs::remove_dir_all(path);
        Ok(())
    }

    fn spawn(&mut self, unit: &Unit, dir: &str) -> Result<Pid, String> {
        let program = self.programs.get(unit.kind.program())?.to_string();
        let args: Vec<String> = unit
            .args
            .iter()
            .map(|a| match a {
                Arg::Lit(s) => s.clone(),
                Arg::File(f) => format!("{dir}/{f}"),
                Arg::Dir => dir.to_string(),
            })
            .collect();
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", unit.id))?;
        let pid = child.id();
        for (stream, name) in [
            (child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), "out"),
            (child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>), "err"),
        ] {
            let Some(stream) = stream else { continue };
            let log = self.log.clone();
            let source = unit.id.clone();
            let _ = std::thread::Builder::new().name(format!("{source}-{name}")).spawn(move || {
                let reader = BufReader::new(stream);
                for line in reader.split(b'\n').map_while(Result::ok) {
                    let text = String::from_utf8_lossy(&line);
                    if let Ok(mut l) = log.lock() {
                        l.push(&source, &text);
                    }
                }
            });
        }
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn stop(&mut self, pid: Pid, grace: Duration) -> Result<(), String> {
        let Some(mut child) = self.children.remove(&pid) else {
            // a leftover from an earlier run (checked by the caller)
            sys::signal(pid, libc::SIGTERM);
            let start = Instant::now();
            while start.elapsed() < grace && Path::new(&format!("/proc/{pid}")).exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
            if Path::new(&format!("/proc/{pid}")).exists() {
                sys::signal(pid, libc::SIGKILL);
            }
            return Ok(());
        };
        sys::signal(pid, libc::SIGTERM);
        let start = Instant::now();
        while start.elapsed() < grace {
            if let Ok(Some(_)) = child.try_wait() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        Ok(())
    }

    fn exited(&mut self, pid: Pid) -> Option<i32> {
        let child = self.children.get_mut(&pid)?;
        match child.try_wait() {
            Ok(Some(st)) => Some(st.code().unwrap_or(-1)),
            _ => None,
        }
    }

    fn ctrl(&mut self, socket: &str, cmd: &str) -> Result<String, String> {
        if !socket.starts_with(&format!("{RUN_DIR}/")) {
            return Err("not our control socket".into());
        }
        self.ctrl_n += 1;
        let dir = Path::new(socket).parent().ok_or("no directory")?;
        let local = dir.join(format!(".axw-client-{}-{}", std::process::id(), self.ctrl_n));
        let _ = fs::remove_file(&local);
        let s = UnixDatagram::bind(&local).map_err(|e| e.to_string())?;
        let r = (|| {
            s.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
            s.connect(socket).map_err(|e| e.to_string())?;
            s.send(cmd.as_bytes()).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 8192];
            let n = s.recv(&mut buf).map_err(|e| e.to_string())?;
            Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
        })();
        let _ = fs::remove_file(&local);
        r
    }

    fn release(&mut self, t: &Takeover) -> Result<(), String> {
        self.managers.release(t)
    }

    fn hand_back(&mut self, t: &Takeover) -> Result<(), String> {
        self.managers.hand_back(t)
    }

    fn reload_udev(&mut self) -> Result<(), String> {
        let u = self.programs.get("udevadm")?.to_string();
        run(&u, &["control", "--reload"], Duration::from_secs(10)).map(|_| ())
    }

    fn reload_networkd(&mut self) -> Result<(), String> {
        self.managers.networkd_reload()
    }

    fn survey(&mut self, phy: u32, show: bool, may_create: bool) -> Result<axross_wifi_core::plan::Survey, String> {
        use axross_wifi_core::plan::{ChannelLoad, SeenNetwork, Survey};
        let caps = self.caps()?;
        let p = caps.phys.iter().find(|p| p.index == phy).cloned().ok_or("no such radio")?;
        let nl = self.nl()?;
        // scan through a station interface of the card that is up (its
        // manager scans anyway); a temporary one only on a card of ours
        let mut existing = None;
        for i in p.interfaces.iter().filter(|i| i.iftype == IfType::Station) {
            if self.link_up(&i.name)? == Some(true) {
                existing = Some(i.name.clone());
                break;
            }
        }
        let (name, temp) = match existing {
            Some(n) => (n, false),
            None if may_create => {
                let n = format!("axwscan{phy}");
                self.new_interface(phy, &n, IfType::Station, false)?;
                if let Err(e) = self.set_link(&n, true) {
                    let _ = self.del_interface(&n);
                    return Err(e);
                }
                (n, true)
            }
            None => {
                return Err(format!(
                    "{} has no interface up to scan with, and it is not in use by axross-wifi: nothing is created on a card that is not ours",
                    p.name
                ));
            }
        };
        let idx = self.ifindex(&name);
        let result = idx.and_then(|idx| {
            nl.trigger_scan(&mut self.genl, idx).map_err(|e| format!("scan: {e}"))?;
            std::thread::sleep(Duration::from_secs(6));
            let bss = nl.scan_results(&mut self.genl, idx, show).map_err(|e| format!("scan results: {e}"))?;
            let surv = nl.survey(&mut self.genl, idx).map_err(|e| format!("survey: {e}"))?;
            Ok((bss, surv))
        });
        if temp {
            let _ = self.del_interface(&name);
        }
        let (bss, surv) = result?;
        let fresh: Vec<_> = bss.iter().filter(|b| b.seen_ms_ago.is_none_or(|ms| ms <= 15_000)).collect();
        let mut channels = Vec::new();
        for b in &p.bands {
            for c in b.channels.iter().filter(|c| !c.disabled) {
                let here: Vec<_> = fresh.iter().filter(|x| x.freq_mhz == c.freq_mhz).collect();
                let s = surv.iter().find(|x| x.freq_mhz == c.freq_mhz);
                channels.push(ChannelLoad {
                    freq_mhz: c.freq_mhz,
                    networks: here.len() as u32,
                    busy: s.and_then(|s| match (s.busy_ms, s.time_ms) {
                        (Some(b), Some(t)) if t > 0 => Some(b as f32 / t as f32),
                        _ => None,
                    }),
                    strongest_dbm: here
                        .iter()
                        .filter_map(|x| x.signal_dbm)
                        .fold(None, |a: Option<f32>, v| Some(a.map_or(v, |a| a.max(v)))),
                    noise_dbm: s.and_then(|s| s.noise_dbm),
                });
            }
        }
        let networks = if show {
            fresh
                .iter()
                .filter_map(|b| {
                    b.ssid.clone().map(|ssid| SeenNetwork { ssid, freq_mhz: b.freq_mhz, signal_dbm: b.signal_dbm })
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(Survey { phy: p.name.clone(), channels, networks })
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    fn now_ms(&mut self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_paths() {
        assert!(path_allowed("/run/axross-wifi/hostapd-r1/hostapd.conf"));
        assert!(path_allowed("/run/udev/rules.d/00-axross-wifi.rules"));
        assert!(path_allowed("/run/systemd/network/00-axross-wifi-axw0a0.network"));
        assert!(path_allowed("/var/lib/axross-wifi/autostart.toml"));
        assert!(path_allowed("/run/systemd/system/iwd.service.d/50-axross-wifi.conf"));
        assert!(!path_allowed("/etc/passwd"));
        assert!(!path_allowed("/run/axross-wifi/../../etc/shadow"));
        assert!(!path_allowed("/run/udev/rules.d/99-other.rules"));
        assert!(!path_allowed("/run/systemd/network/10-eth0.network"));
        assert!(!path_allowed("/run/systemd/system/sshd.service.d/x.conf"));
        assert!(write_allowed("/etc/x", "", 0o600).is_err());
    }

    #[test]
    fn remove_dirs() {
        assert!(remove_dir_allowed("/run/axross-wifi/hostapd-r1"));
        assert!(!remove_dir_allowed("/run/axross-wifi"));
        assert!(!remove_dir_allowed("/run/axross-wifi/"));
        assert!(!remove_dir_allowed("/run/axross-wifi/../etc"));
        assert!(!remove_dir_allowed("/run/axross-wifi/a/b"));
        assert!(!remove_dir_allowed("/etc"));
    }

    #[test]
    fn sysctls() {
        assert!(sysctl_allowed("net/ipv4/conf/axw0a0/forwarding", "1"));
        assert!(sysctl_allowed("net/ipv4/conf/eth0/forwarding", "0"));
        assert!(sysctl_allowed("net/ipv6/conf/eth0/accept_ra", "2"));
        assert!(sysctl_allowed("net/ipv6/conf/all/forwarding", "1"));
        for bad in [
            "net/ipv4/conf/all/forwarding",
            "net/ipv4/conf/default/forwarding",
            "net/ipv4/conf/lo/forwarding",
            "net/ipv6/conf/all/accept_ra",
            "net/ipv4/ip_forward",
            "net/ipv4/conf/eth0/rp_filter",
            "kernel/modprobe",
            "net/ipv4/conf/../../kernel/x/forwarding",
        ] {
            assert!(!sysctl_allowed(bad, "1"), "{bad}");
        }
        assert!(!sysctl_allowed("net/ipv4/conf/eth0/forwarding", "7"));
    }

    #[test]
    fn our_routes_and_rules_only() {
        assert!(route_is_ours(31000, RTPROT_AXW) && route_is_ours(31099, RTPROT_AXW));
        assert!(!route_is_ours(254, RTPROT_AXW), "the main table");
        assert!(!route_is_ours(31000, 4), "another protocol");
        assert!(!route_is_ours(31100, RTPROT_AXW));
        assert!(rule_is_ours(31001, RTPROT_AXW));
        assert!(!rule_is_ours(32766, RTPROT_AXW) && !rule_is_ours(31001, 0));
    }

    #[test]
    fn never_through_a_symlink() {
        let base = std::env::temp_dir().join(format!("axw-real-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert!(write_atomic(&base.join("link/f"), "x", 0o600).is_err(), "a symlinked directory");
        write_atomic(&base.join("real/f"), "x", 0o600).unwrap();
        assert_eq!(fs::metadata(base.join("real/f")).unwrap().permissions().mode() & 0o777, 0o600);
        std::os::unix::fs::symlink(base.join("real/f"), base.join("real/g")).unwrap();
        write_atomic(&base.join("real/g"), "y", 0o600).unwrap();
        assert_eq!(fs::read_to_string(base.join("real/f")).unwrap(), "x", "the link is replaced, its target untouched");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn foreign_firewalls_and_leases() {
        let v = serde_json::json!({"nftables": [
            {"chain": {"family": "inet", "table": "firewalld", "name": "filter_FORWARD", "hook": "forward", "policy": "accept"}},
            {"rule": {"family": "inet", "table": "firewalld", "chain": "filter_FORWARD", "expr": [{"match": {}}, {"accept": null}]}},
            {"rule": {"family": "inet", "table": "firewalld", "chain": "filter_FORWARD", "expr": [{"reject": {"type": "icmpx"}}]}},
            {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "ip", "table": "nat", "name": "POSTROUTING", "hook": "postrouting", "policy": "accept"}},
            {"chain": {"family": "inet", "table": "axross_wifi", "name": "forward", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "mine", "name": "fwd", "hook": "forward", "policy": "accept"}},
            {"rule": {"family": "inet", "table": "mine", "chain": "fwd", "expr": [{"match": {}}, {"drop": null}]}}
        ]});
        assert_eq!(foreign_forward_drop(&v), vec!["inet firewalld filter_FORWARD", "ip filter FORWARD"]);
        assert_eq!(
            lease_router("ip_address='192.168.77.51'\nrouters='192.168.77.1 192.168.77.2'\n"),
            Some("192.168.77.1".parse().unwrap())
        );
        assert_eq!(lease_router("ip_address='1.2.3.4'\n"), None);
    }

    #[test]
    fn start_times_tell_reused_pids() {
        let me = std::process::id();
        let t = start_time(me).expect("our own start time");
        assert!(t > 0);
        let prog = fs::read(format!("/proc/{me}/cmdline")).unwrap();
        let argv0 = String::from_utf8_lossy(prog.split(|b| *b == 0).next().unwrap()).into_owned();
        let name = argv0.rsplit('/').next().unwrap().to_string();
        assert!(pid_is(me, &name, t));
        assert!(!pid_is(me, &name, t + 1), "another start time: another process");
        assert!(!pid_is(me, "hostapd", t));
    }

    #[test]
    fn run_reads_large_output() {
        // more than a pipe holds, without blocking
        let r = run(
            "/bin/sh",
            &["-c", "i=0; while [ $i -lt 20000 ]; do echo 0123456789abcdef; i=$((i+1)); done"],
            Duration::from_secs(20),
        );
        assert_eq!(r.unwrap().len(), 20000 * 17);
    }
}
