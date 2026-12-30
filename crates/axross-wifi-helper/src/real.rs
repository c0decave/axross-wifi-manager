//! The real machine: netlink, files under the allowed paths only, the
//! forwarding sysctls only, `nft` (our tables only), the four programs, the
//! managers. Every guard is a free function with a test.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axross_wifi_core::caps::{IfType, SystemCaps};
use axross_wifi_core::host::{HostState, Managed};
use axross_wifi_core::net::{IfAddr, Mac, is_own_ifname, is_reserved_ifname, valid_ifname};
use axross_wifi_core::plan::{Arg, RTPROT_AXW, RUN_DIR, TABLE_BASE, TABLE_LAST, Takeover, Unit, UnitKind};
use axross_wifi_netlink::nl80211::Nl80211;
use axross_wifi_netlink::rtnl::{self, RouteSpec, Rule};
use axross_wifi_netlink::{Protocol, Socket};

use crate::log::Log;
use crate::managers::Managers;
use crate::system::{Pid, RouteOp, RuleOp, System};

/// Where files may be written (and removed).
const ALLOWED: [&str; 6] = [
    "/run/axross-wifi/",
    // dhcpcd's leases of our uplinks (removed so that a stale one is never
    // read as the current one)
    "/var/lib/dhcpcd/axw",
    "/var/lib/axross-wifi/",
    "/run/udev/rules.d/00-axross-wifi",
    "/run/systemd/network/00-axross-wifi-",
    "/run/systemd/system/iwd.service.d/zz-axross-wifi",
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
        // only on our own interfaces, and only off
        ["net", "ipv4" | "ipv6", "conf", ifname, "accept_redirects"] => is_own_ifname(ifname) && value == "0",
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
    // the program itself (/proc/PID/exe): dhcpcd and others rewrite their
    // titles, so argv[0] alone is not enough
    let exe_ok = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.trim_end_matches(" (deleted)") == program));
    let name_ok = exe_ok.unwrap_or_else(|| {
        fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .and_then(|raw| raw.split(|b| *b == 0).next().map(|a| String::from_utf8_lossy(a).into_owned()))
            .is_some_and(|argv0| argv0.rsplit('/').next() == Some(program))
    });
    name_ok && started != 0 && start_time(pid) == Some(started)
}

/// Whether a process descends from one of these (our own children's
/// helpers: dhcpcd forks its privilege-separation processes).
pub fn is_child_of(pid: u32, ancestors: &[u32]) -> bool {
    let mut p = pid;
    for _ in 0..16 {
        let Ok(stat) = fs::read_to_string(format!("/proc/{p}/stat")) else { return false };
        // field 4, after the ")" that ends the name
        let Some(ppid) =
            stat.rsplit_once(')').and_then(|(_, r)| r.split_whitespace().nth(1)).and_then(|x| x.parse().ok())
        else {
            return false;
        };
        if ancestors.contains(&ppid) {
            return true;
        }
        if ppid <= 1 {
            return false;
        }
        p = ppid;
    }
    false
}

/// A process's program (`/proc/PID/exe`, readable by root) and `comm`.
pub fn exe_and_comm(pid: u32) -> (String, String) {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    (exe, comm.trim().to_string())
}

/// The system's dhcpcd processes: (pid, the interfaces each runs on;
/// empty for a manager of all of them). Our own children are left out.
pub fn dhcpcd_processes(interfaces: &[String], ours: &[u32]) -> Vec<(u32, Vec<String>)> {
    processes()
        .into_iter()
        .filter(|(pid, _)| !ours.contains(pid))
        .filter_map(|(pid, argv)| {
            let (exe, comm) = exe_and_comm(pid);
            axross_wifi_core::host::dhcpcd_process(&exe, &comm, &argv, interfaces).map(|ifs| (pid, ifs))
        })
        .collect()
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

/// No core dumps of the helper, nor of its children: secrets pass through
/// their memory, and hostapd and wpa_supplicant parse frames from anyone.
/// `PR_SET_DUMPABLE` 0 does not survive `execve`; `RLIMIT_CORE` 0 does
/// (and the unit says `LimitCORE=0` too).
#[allow(unsafe_code)]
pub fn no_core_dumps() {
    let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: prctl(2) with integer arguments; setrlimit(2) with a valid
    // rlimit; no other memory involved.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
}

/// Switch off router advertisements and redirects on one of our
/// interfaces (`axw*` only), straight in /proc/sys.
pub fn quiet_ra_now(name: &str) {
    if !is_own_ifname(name) {
        return;
    }
    for k in ["ipv6/conf/{}/accept_ra", "ipv6/conf/{}/accept_redirects", "ipv4/conf/{}/accept_redirects"] {
        let path = format!("/proc/sys/net/{}", k.replace("{}", name));
        let _ = fs::write(path, "0");
    }
}

/// The RA guard: a thread that hears every new link from the kernel
/// (`RTM_NEWLINK`, the `RTMGRP_LINK` group) and switches router
/// advertisements and redirects off on each `axw*` at once, also on the
/// further BSS interfaces hostapd makes on every (re)start, before they
/// can take an RA. The executor does the same through its own steps;
/// this closes the gaps between them.
pub fn start_ra_guard() {
    const RTMGRP_LINK: u32 = 1;
    let Ok(sock) = Socket::open_events(Protocol::Route, RTMGRP_LINK) else {
        eprintln!("axross-wifi-helper: no link notifications: the RA guard relies on the executor's steps alone");
        return;
    };
    let _ = std::thread::Builder::new().name("ra-guard".into()).spawn(move || {
        // what is there already
        if let Ok(rd) = fs::read_dir("/sys/class/net") {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    quiet_ra_now(n);
                }
            }
        }
        loop {
            match sock.next_events(Duration::from_secs(60)) {
                Ok(msgs) => {
                    for m in &msgs {
                        if let Some(n) = rtnl::new_link_name(m) {
                            quiet_ra_now(&n);
                        }
                    }
                }
                Err(axross_wifi_netlink::Error::Timeout) => {}
                // (ENOBUFS: notifications were lost: sweep again)
                Err(_) => {
                    if let Ok(rd) = fs::read_dir("/sys/class/net") {
                        for e in rd.flatten() {
                            if let Some(n) = e.file_name().to_str() {
                                quiet_ra_now(n);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    });
}

/// The two system calls std has no safe form for.
mod sys {
    /// Send a signal to a process.
    #[allow(unsafe_code)]
    pub fn signal(pid: u32, sig: i32) -> bool {
        // never 0 (the process group), never a negative number (a group
        // or every process)
        let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
        if pid <= 0 {
            return false;
        }
        // SAFETY: kill(2) with a pid and a signal number; no memory involved.
        unsafe { libc::kill(pid, sig) == 0 }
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
    foreign_drop(ruleset, "forward")
}

/// The same for the input hook: they drop DHCP and DNS from our clients.
pub fn foreign_input_drop(ruleset: &serde_json::Value) -> Vec<String> {
    foreign_drop(ruleset, "input")
}

fn foreign_drop(ruleset: &serde_json::Value, hook: &str) -> Vec<String> {
    let items = ruleset["nftables"].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in &items {
        let c = &item["chain"];
        if c.is_null() || c["hook"] != hook || c["table"] == axross_wifi_core::firewall::TABLE {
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
            // ufw (iptables-nft) keeps its rules in chains named ufw-*
            let ufw = items.iter().filter_map(|i| i.get("chain")).any(|x| {
                x["family"] == fam && x["table"] == table && x["name"].as_str().is_some_and(|n| n.starts_with("ufw"))
            });
            out.push(format!("{fam} {table} {name}{}", if ufw { " (ufw)" } else { "" }));
        }
    }
    out
}

fn kv<'a>(dump: &'a str, key: &str) -> Option<&'a str> {
    dump.lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .map(|v| v.trim().trim_matches(|c| c == '\'' || c == '"'))
        .and_then(|v| v.split_whitespace().next())
}

fn mask_len(m: std::net::Ipv4Addr) -> Option<u8> {
    let n = u32::from(m);
    (n.leading_ones() + n.trailing_zeros() == 32).then_some(n.leading_ones() as u8)
}

/// A dhcpcd lease dump (`dhcpcd -U -4 IFNAME`: `ip_address=`,
/// `subnet_cidr=` or `subnet_mask=`, `routers='a b'`).
pub fn lease_from_dhcpcd(dump: &str) -> Option<axross_wifi_core::host::Lease> {
    let addr = kv(dump, "ip_address")?.parse().ok()?;
    let len = match kv(dump, "subnet_cidr").and_then(|v| v.parse().ok()) {
        Some(l) => l,
        None => mask_len(kv(dump, "subnet_mask")?.parse().ok()?)?,
    };
    let router = kv(dump, "routers").and_then(|v| v.parse().ok());
    Some(axross_wifi_core::host::Lease { addr, len, router })
}

/// A networkd lease file (`/run/systemd/netif/leases/IFINDEX`: `ADDRESS=`,
/// `NETMASK=`, `ROUTER=`).
pub fn lease_from_networkd(text: &str) -> Option<axross_wifi_core::host::Lease> {
    let addr = kv(text, "ADDRESS")?.parse().ok()?;
    let len = mask_len(kv(text, "NETMASK")?.parse().ok()?)?;
    let router = kv(text, "ROUTER").and_then(|v| v.parse().ok());
    Some(axross_wifi_core::host::Lease { addr, len, router })
}

/// The interface a scan uses: one of the card's that is up, else a
/// temporary `axwscanN` (true: to be made), but only on a card of ours.
pub fn scan_interface(
    existing: Option<String>,
    may_create: bool,
    phy: u32,
    name: &str,
) -> Result<(String, bool), String> {
    match existing {
        Some(n) => Ok((n, false)),
        None if may_create => Ok((format!("axwscan{phy}"), true)),
        None => Err(format!(
            "{name} has no interface up to scan with, and it is not in use by axross-wifi: nothing is created on a card that is not ours"
        )),
    }
}

/// The DHCP client of a Wi-Fi uplink of ours.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Client {
    Dhcpcd,
    Networkd,
}

pub struct RealSystem {
    genl: Socket,
    route: Socket,
    programs: Programs,
    children: BTreeMap<Pid, Child>,
    log: Arc<Mutex<Log>>,
    managers: Managers,
    start: Instant,
    ctrl_n: u64,
    /// Which DHCP client runs for an uplink of ours, and since when: only
    /// its own lease counts (a stale lease from before is never read).
    clients: BTreeMap<String, (Client, std::time::SystemTime)>,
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
            programs: Programs::find(),
            children: BTreeMap::new(),
            log,
            managers: Managers::new(),
            start: Instant::now(),
            ctrl_n: 0,
            clients: BTreeMap::new(),
        })
    }

    /// Our children and ourselves (their descendants are ours too).
    fn own_pids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.children.keys().copied().collect();
        v.push(std::process::id());
        v
    }

    /// dhcpcd's lease files of one of our interfaces (dhcpcd names them
    /// `IF.lease` or, on Wi-Fi, `IF-SSID.lease`).
    fn dhcpcd_lease_files(dev: &str) -> Vec<PathBuf> {
        fs::read_dir("/var/lib/dhcpcd")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            (n.starts_with(&format!("{dev}.")) || n.starts_with(&format!("{dev}-")))
                                && n.contains(".lease")
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Remove every stale dhcpcd lease of our interfaces.
    pub fn remove_stale_leases(dev: Option<&str>) {
        let Ok(rd) = fs::read_dir("/var/lib/dhcpcd") else { return };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let mine = match dev {
                Some(d) => name.starts_with(&format!("{d}.")) || name.starts_with(&format!("{d}-")),
                None => is_own_ifname(name.split(['.', '-']).next().unwrap_or("")),
            };
            if mine && name.contains(".lease") && path_allowed(&p.to_string_lossy()) {
                let _ = fs::remove_file(&p);
            }
        }
    }

    /// nl80211's family id, asked each time (one small request): after
    /// cfg80211 is reloaded the id is another one.
    fn nl(&mut self) -> Result<Nl80211, String> {
        Nl80211::resolve(&mut self.genl).map_err(|e| e.to_string())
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
            h.foreign_input_drop = foreign_input_drop(&v);
        }
        // a system dhcpcd manager (titles rewritten by dhcpcd 9+: found by
        // its program and "[manager]"; our own dhcpcds and their helpers,
        // children of ours, are left out)
        let names: Vec<String> = h.links.iter().map(|l| l.name.clone()).collect();
        let ours = self.own_pids();
        let system_dhcpcd: Vec<(u32, Vec<String>)> = dhcpcd_processes(&names, &ours)
            .into_iter()
            .filter(|(pid, ifs)| !ifs.iter().any(|i| is_own_ifname(i)) && !is_child_of(*pid, &ours))
            .collect();
        h.dhcpcd_manager = system_dhcpcd.iter().any(|(_, ifs)| ifs.is_empty());
        h.dhcpcd_denies_axw =
            fs::read_to_string("/etc/dhcpcd.conf").is_ok_and(|t| axross_wifi_core::host::dhcpcd_conf_denies_axw(&t));
        // the DNS servers a lease must never cover
        let mut dns = Vec::new();
        for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
            dns.extend(axross_wifi_core::host::resolv_conf_servers(&fs::read_to_string(f).unwrap_or_default()));
        }
        dns.sort();
        dns.dedup();
        h.dns_servers = dns;
        let peers = axross_wifi_netlink::tunnels::session_peers(&h);
        if let Err(e) =
            axross_wifi_netlink::tunnels::sessions_and_tunnels(&mut self.route, Some(&mut self.genl), &mut h, &peers)
        {
            // fail closed: every addressed interface counts as a session card
            h.notes.push(format!("sessions could not be read ({e}): every addressed interface counts as in use"));
            h.session_ifaces = h.all_addressed();
        }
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
        // into a bridge of ours, or out of one of ours (also a wired port)
        let ours = |b: &str| b.starts_with("axwbr") && is_own_ifname(b);
        let allowed = match bridge {
            Some(b) => ours(b) || is_own_ifname(name),
            None => is_own_ifname(name) || self.master_of(name).is_some_and(|m| ours(&m)),
        };
        if !allowed || is_reserved_ifname(name) {
            return Err(format!("refusing to change the bridge of {name}"));
        }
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
        if !is_own_ifname(name) {
            return Err(format!("refusing to change the address of {name}"));
        }
        let m: Mac = mac.parse()?;
        let i = self.ifindex(name)?;
        rtnl::set_mac(&mut self.route, i, &m.0).map_err(|e| format!("{name} address: {e}"))
    }

    fn set_link(&mut self, name: &str, up: bool) -> Result<(), String> {
        // ours, or a system interface the plan parks or bridges (named by
        // the validated plan); never all/default/lo
        if is_reserved_ifname(name) {
            return Err(format!("refusing to set {name} up or down"));
        }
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
        if !is_own_ifname(name) {
            return Err(format!("refusing to remove an address of {name}"));
        }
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
        if !is_own_ifname(name) {
            return Err(format!("refusing to join with {name}"));
        }
        let i = self.ifindex(name)?;
        let nl = self.nl()?;
        nl.join(&mut self.genl, mesh, i, id, freq, width, center, bi).map_err(|e| format!("{name} join: {e}"))
    }

    fn leave(&mut self, mesh: bool, name: &str) -> Result<(), String> {
        if !is_own_ifname(name) {
            return Err(format!("refusing to leave with {name}"));
        }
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

    fn lease(&mut self, dev: &str) -> Result<Option<axross_wifi_core::host::Lease>, String> {
        if !is_own_ifname(dev) {
            return Ok(None);
        }
        // only the lease of the client that runs for this uplink now
        let Some((kind, since)) = self.clients.get(dev).cloned() else { return Ok(None) };
        let fresh = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).is_ok_and(|t| t >= since);
        match kind {
            Client::Dhcpcd => {
                if !Self::dhcpcd_lease_files(dev).iter().any(|p| fresh(p)) {
                    return Ok(None);
                }
                let d = self.programs.get("dhcpcd")?.to_string();
                Ok(run(&d, &["-U", "-4", dev], Duration::from_secs(5)).ok().and_then(|o| lease_from_dhcpcd(&o)))
            }
            Client::Networkd => {
                let Ok(i) = self.ifindex(dev) else { return Ok(None) };
                let p = PathBuf::from(format!("/run/systemd/netif/leases/{i}"));
                if !fresh(&p) {
                    return Ok(None);
                }
                Ok(fs::read_to_string(&p).ok().and_then(|t| lease_from_networkd(&t)))
            }
        }
    }

    fn addrs_of(&mut self, dev: &str) -> Vec<IfAddr> {
        let Ok(i) = self.ifindex(dev) else { return Vec::new() };
        rtnl::addrs(&mut self.route)
            .map(|v| v.into_iter().filter(|(x, _)| *x == i).map(|(_, a)| a).collect())
            .unwrap_or_default()
    }

    fn master_of(&mut self, name: &str) -> Option<String> {
        if !valid_ifname(name) {
            return None;
        }
        fs::read_link(format!("/sys/class/net/{name}/master"))
            .ok()
            .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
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

    fn sysctl_get(&mut self, key: &str) -> Result<String, String> {
        if !sysctl_allowed(key, "0") {
            return Err(format!("refusing to read {key}"));
        }
        fs::read_to_string(format!("/proc/sys/{key}")).map(|v| v.trim().to_string()).map_err(|e| format!("{key}: {e}"))
    }

    fn ip_forward(&mut self) -> Option<String> {
        fs::read_to_string("/proc/sys/net/ipv4/ip_forward").ok().map(|v| v.trim().to_string())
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
        // a networkd uplink's file: its client (and lease) start now
        if let Some(dev) =
            path.strip_prefix("/run/systemd/network/00-axross-wifi-").and_then(|r| r.strip_suffix(".network"))
            && is_own_ifname(dev)
            && content.contains("DHCP=ipv4")
        {
            self.clients.insert(dev.to_string(), (Client::Networkd, std::time::SystemTime::now()));
        }
        write_allowed(path, content, mode)
    }

    fn list_dir(&mut self, dir: &str) -> Vec<String> {
        fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().map(|n| format!("{}/{n}", dir.trim_end_matches('/'))))
                    .filter(|p| path_allowed(p))
                    .collect()
            })
            .unwrap_or_default()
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
        if unit.kind == UnitKind::Dhcpcd {
            for dev in &unit.ifaces {
                // a lease of an earlier run is never taken for this one
                Self::remove_stale_leases(Some(dev));
                self.clients.insert(dev.clone(), (Client::Dhcpcd, std::time::SystemTime::now()));
            }
        }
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
        let (name, temp) = scan_interface(existing, may_create, phy, &p.name)?;
        if temp {
            self.new_interface(phy, &name, IfType::Station, false)?;
            // ours: no router advertisements, no redirects
            for k in ["net/ipv6/conf/{}/accept_ra", "net/ipv6/conf/{}/accept_redirects"] {
                let _ = self.sysctl(&k.replace("{}", &name), "0");
            }
            if let Err(e) = self.set_link(&name, true) {
                let _ = self.del_interface(&name);
                return Err(e);
            }
        }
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

    fn boot_secs(&mut self) -> Option<u64> {
        fs::read_to_string("/proc/uptime").ok()?.split(['.', ' ']).next()?.parse().ok()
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
        assert!(path_allowed(crate::managers::IWD_DROPIN));
        assert!(!path_allowed("/run/systemd/system/iwd.service.d/override.conf"));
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
    fn scans_make_interfaces_only_on_our_cards() {
        assert_eq!(scan_interface(Some("wlan0".into()), false, 0, "phy0"), Ok(("wlan0".into(), false)));
        assert_eq!(scan_interface(None, true, 2, "phy2"), Ok(("axwscan2".into(), true)));
        assert!(scan_interface(None, false, 0, "phy0").unwrap_err().contains("not ours"));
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
        // redirects: only switched off, only on ours
        assert!(sysctl_allowed("net/ipv6/conf/axw0a0/accept_redirects", "0"));
        assert!(sysctl_allowed("net/ipv4/conf/axw0a0/accept_redirects", "0"));
        assert!(!sysctl_allowed("net/ipv6/conf/axw0a0/accept_redirects", "1"));
        assert!(!sysctl_allowed("net/ipv6/conf/eth0/accept_redirects", "0"));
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
        // ufw (iptables-nft): its input policy, recognised by its chains
        let ufw = serde_json::json!({"nftables": [
            {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "hook": "input", "policy": "drop"}},
            {"chain": {"family": "ip", "table": "filter", "name": "ufw-before-input"}},
            {"chain": {"family": "ip6", "table": "filter", "name": "INPUT", "hook": "input", "policy": "drop"}}
        ]});
        assert_eq!(foreign_input_drop(&ufw), vec!["ip filter INPUT (ufw)", "ip6 filter INPUT"]);
        assert_eq!(
            lease_from_dhcpcd("ip_address='192.168.77.51'\nsubnet_cidr='24'\nrouters='192.168.77.1 192.168.77.2'\n")
                .and_then(|l| l.router)
                .map(std::net::IpAddr::V4),
            Some("192.168.77.1".parse().unwrap())
        );
        assert_eq!(lease_from_dhcpcd("routers='1.2.3.4'\n"), None);
        // the hostile mask 128.0.0.0 is read as what it is (/1)
        let l = lease_from_dhcpcd("ip_address=1.2.3.4\nsubnet_mask=128.0.0.0\nrouters=1.2.3.1\n").unwrap();
        assert_eq!((l.len, l.router), (1, Some("1.2.3.1".parse().unwrap())));
        assert_eq!(lease_from_dhcpcd("ip_address=1.2.3.4\nsubnet_mask=255.0.255.0\n"), None, "not a mask");
        let n = lease_from_networkd(
            "# This is private data.\nADDRESS=192.168.5.9\nNETMASK=255.255.255.0\nROUTER=192.168.5.1\n",
        )
        .unwrap();
        assert_eq!(
            (n.addr.to_string(), n.len, n.router.map(|r| r.to_string())),
            ("192.168.5.9".into(), 24, Some("192.168.5.1".into()))
        );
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
