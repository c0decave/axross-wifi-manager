//! The real machine: netlink, files under the allowed paths only, the
//! forwarding sysctls only, `nft`, the four programs, the managers.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axross_wifi_core::caps::{IfType, SystemCaps};
use axross_wifi_core::host::{HostState, Managed, Manager};
use axross_wifi_core::net::{IfAddr, Mac, is_own_ifname, valid_ifname};
use axross_wifi_core::plan::{Arg, RTPROT_AXW, RUN_DIR, TABLE_BASE, TABLE_LAST, Unit};
use axross_wifi_netlink::nl80211::Nl80211;
use axross_wifi_netlink::rtnl::{self, RouteSpec, Rule};
use axross_wifi_netlink::{Protocol, Socket};

use crate::log::Log;
use crate::managers::Managers;
use crate::system::{Pid, RouteOp, RuleOp, System};

/// Where files may be written (and removed).
const ALLOWED: [&str; 4] = [
    "/run/axross-wifi/",
    "/var/lib/axross-wifi/",
    "/run/udev/rules.d/00-axross-wifi",
    "/run/systemd/network/00-axross-wifi-",
];

pub fn path_allowed(p: &str) -> bool {
    !p.contains("/../") && !p.ends_with("/..") && !p.contains('\0') && ALLOWED.iter().any(|a| p.starts_with(a))
}

/// Write a file atomically (temporary file, fsync, rename) under an
/// allowed path, never through a symlink.
pub fn write_allowed(path: &str, content: &str, mode: u32) -> Result<(), String> {
    if !path_allowed(path) {
        return Err(format!("refusing to write {path}"));
    }
    let p = Path::new(path);
    let dir = p.parent().ok_or("no directory")?;
    if fs::symlink_metadata(dir).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!("{} is a symlink", dir.display()));
    }
    let tmp = dir.join(format!(".{}.tmp{}", p.file_name().and_then(|f| f.to_str()).unwrap_or("f"), std::process::id()));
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
    fs::rename(&tmp, p).map_err(|e| format!("{path}: {e}"))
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

/// Whether `pid` still runs `program` (a pid from an old journal may have
/// been reused).
pub fn pid_is(pid: Pid, program: &str) -> bool {
    fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .and_then(|raw| raw.split(|b| *b == 0).next().map(|a| String::from_utf8_lossy(a).into_owned()))
        .is_some_and(|argv0| argv0.rsplit('/').next() == Some(program))
}

/// The programs the helper may run, from fixed directories (or the
/// root-owned /etc/axross-wifi/helper.toml).
#[derive(Clone, Debug)]
pub struct Programs {
    pub paths: BTreeMap<String, String>,
}

const PROGRAMS: [&str; 6] = ["hostapd", "wpa_supplicant", "dnsmasq", "dhcpcd", "nft", "udevadm"];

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
        // overrides, only from a root-owned file nobody else can write
        let conf = Path::new("/etc/axross-wifi/helper.toml");
        if let Ok(meta) = fs::metadata(conf) {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && let Ok(text) = fs::read_to_string(conf)
                && let Ok(t) = text.parse::<toml::Table>()
                && let Some(progs) = t.get("programs").and_then(|v| v.as_table())
            {
                for (k, v) in progs {
                    if PROGRAMS.contains(&k.as_str())
                        && let Some(s) = v.as_str()
                        && s.starts_with('/')
                    {
                        paths.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        Programs { paths }
    }

    pub fn get(&self, p: &str) -> Result<&str, String> {
        self.paths.get(p).map(String::as_str).ok_or_else(|| format!("{p} is not installed"))
    }
}

/// The two system calls std has no safe form for.
mod sys {
    /// Send a signal to a child process.
    #[allow(unsafe_code)]
    pub fn signal(pid: u32, sig: i32) -> bool {
        // SAFETY: kill(2) with a pid we started and a signal number; no
        // memory is involved.
        unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
    }
}

/// Whether we run as root (the owner of /proc/self is our effective uid).
pub fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

fn run(program: &str, args: &[&str], budget: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > budget => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} did not finish within {} s", budget.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(text)
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!("{program} failed: {}", err.trim().chars().take(600).collect::<String>()))
    }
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
        if !(TABLE_BASE..=TABLE_LAST).contains(&r.table) {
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
        if !(TABLE_BASE..=TABLE_LAST).contains(&r.priority) {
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

    fn foreign_forward_drop(&mut self) -> Vec<String> {
        let Ok(nft) = self.programs.get("nft").map(str::to_string) else { return Vec::new() };
        let Ok(text) = run(&nft, &["-j", "list", "chains"], Duration::from_secs(10)) else { return Vec::new() };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return Vec::new() };
        let mut out = Vec::new();
        for item in v["nftables"].as_array().cloned().unwrap_or_default() {
            let c = &item["chain"];
            if c["hook"] == "forward" && c["policy"] == "drop" && c["table"] != axross_wifi_core::firewall::TABLE {
                out.push(format!(
                    "{} {} {}",
                    c["family"].as_str().unwrap_or(""),
                    c["table"].as_str().unwrap_or(""),
                    c["name"].as_str().unwrap_or("")
                ));
            }
        }
        out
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
        h.foreign_forward_drop = self.foreign_forward_drop();
        h.dhcpcd_manager = processes().iter().any(|(_, argv)| {
            argv.first().is_some_and(|a| a.rsplit('/').next() == Some("dhcpcd"))
                && !argv.iter().skip(1).any(|a| {
                    valid_ifname(a) && !a.starts_with('-') && Path::new(&format!("/sys/class/net/{a}")).exists()
                })
        });
        Ok(h)
    }

    fn new_interface(&mut self, phy: u32, name: &str, ty: IfType) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to create {name}"));
        }
        let nl = self.nl()?;
        nl.new_interface(&mut self.genl, phy, name, ty).map(|_| ()).map_err(|e| format!("creating {name}: {e}"))
    }

    fn del_interface(&mut self, name: &str) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to delete {name}"));
        }
        let Ok(i) = self.ifindex(name) else { return Ok(()) };
        let nl = self.nl()?;
        nl.del_interface(&mut self.genl, i).map_err(|e| format!("deleting {name}: {e}"))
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
            .filter(|r| r.v6 == v6 && r.dst.is_none() && r.table == 254 && r.oif == Some(i))
            .min_by_key(|r| r.metric)
            .and_then(|r| r.gateway))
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
            if r.protocol == RTPROT_AXW && (TABLE_BASE..=TABLE_LAST).contains(&r.table) {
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
                if r.protocol == RTPROT_AXW && (TABLE_BASE..=TABLE_LAST).contains(&r.priority) {
                    let _ = rtnl::del_rule(&mut self.route, &r);
                }
            }
        }
        Ok(())
    }

    fn sysctl(&mut self, key: &str, value: &str) -> Result<String, String> {
        let parts: Vec<&str> = key.split('/').collect();
        let ok = match parts.as_slice() {
            ["net", "ipv4", "ip_forward"] => true,
            ["net", "ipv4", "conf", ifname, "forwarding"] => valid_ifname(ifname),
            ["net", "ipv6", "conf", ifname, "forwarding" | "accept_ra"] => valid_ifname(ifname),
            _ => false,
        };
        if !ok || !["0", "1", "2"].contains(&value) {
            return Err(format!("refusing to set {key}"));
        }
        let path = format!("/proc/sys/{key}");
        let old = fs::read_to_string(&path).map_err(|e| format!("{key}: {e}"))?.trim().to_string();
        fs::write(&path, value).map_err(|e| format!("{key}: {e}"))?;
        Ok(old)
    }

    fn nft(&mut self, ruleset: &serde_json::Value, check: bool) -> Result<(), String> {
        if !axross_wifi_core::firewall::only_our_table(ruleset) {
            return Err("refusing a ruleset that touches other tables".into());
        }
        let nft = self.programs.get("nft")?.to_string();
        fs::create_dir_all(RUN_DIR).map_err(|e| e.to_string())?;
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
        if !path_allowed(&p)
            && !["/run/udev/rules.d", "/run/systemd/network", "/run/axross-wifi", "/var/lib/axross-wifi"]
                .contains(&path)
        {
            return Err(format!("refusing to create {path}"));
        }
        fs::create_dir_all(path).map_err(|e| format!("{path}: {e}"))?;
        if path.starts_with(RUN_DIR) || path.starts_with("/var/lib/axross-wifi") {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        if !path.starts_with(&format!("{RUN_DIR}/")) || path.contains("..") {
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
            (child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), "out"),
            (child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), "err"),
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
            Ok(Some(st)) => {
                let code = st.code().unwrap_or(-1);
                Some(code)
            }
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

    fn release(&mut self, ifname: &str, m: &Manager) -> Result<(), String> {
        self.managers.release(ifname, m)
    }

    fn hand_back(&mut self, ifname: &str, m: &Manager) -> Result<(), String> {
        self.managers.hand_back(ifname, m)
    }

    fn reload_udev(&mut self) -> Result<(), String> {
        let u = self.programs.get("udevadm")?.to_string();
        run(&u, &["control", "--reload"], Duration::from_secs(10)).map(|_| ())
    }

    fn reload_networkd(&mut self) -> Result<(), String> {
        self.managers.networkd_reload()
    }

    fn survey(&mut self, phy: u32, show: bool) -> Result<axross_wifi_core::plan::Survey, String> {
        use axross_wifi_core::plan::{ChannelLoad, SeenNetwork, Survey};
        let caps = self.caps()?;
        let p = caps.phys.iter().find(|p| p.index == phy).cloned().ok_or("no such radio")?;
        let nl = self.nl()?;
        // scan with a station interface that is up, else with a temporary one
        let mut existing = None;
        for i in p.interfaces.iter().filter(|i| i.iftype == IfType::Station) {
            if self.link_up(&i.name)? == Some(true) {
                existing = Some(i.name.clone());
                break;
            }
        }
        let (name, temp) = match existing {
            Some(n) => (n, false),
            None => {
                let n = format!("axwscan{phy}");
                self.new_interface(phy, &n, IfType::Station)?;
                if let Err(e) = self.set_link(&n, true) {
                    let _ = self.del_interface(&n);
                    return Err(e);
                }
                (n, true)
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
        assert!(!path_allowed("/etc/passwd"));
        assert!(!path_allowed("/run/axross-wifi/../../etc/shadow"));
        assert!(!path_allowed("/run/udev/rules.d/99-other.rules"));
        assert!(!path_allowed("/run/systemd/network/10-eth0.network"));
        assert!(write_allowed("/etc/x", "", 0o600).is_err());
    }
}
