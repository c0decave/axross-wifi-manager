//! Who manages a card, and asking them to let go and take it back
//! (docs/DESIGN.md § 3.6): NetworkManager and systemd-networkd over D-Bus,
//! iwd detected (it cannot release a card while it runs), other programs
//! found in /proc. Also systemd for the autostart unit.

use std::collections::HashMap;
use std::time::Duration;

use axross_wifi_core::host::Manager;
use axross_wifi_core::plan::Takeover;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

pub struct Managers {
    conn: Option<Connection>,
}

const TIMEOUT: Duration = Duration::from_secs(10);

impl Managers {
    pub fn new() -> Managers {
        let conn = zbus::blocking::connection::Builder::system()
            .map(|b| b.method_timeout(TIMEOUT))
            .and_then(|b| b.build())
            .ok();
        Managers { conn }
    }

    fn proxy<'a>(&'a self, dest: &'a str, path: &'a str, iface: &'a str) -> Option<Proxy<'a>> {
        let c = self.conn.as_ref()?;
        Proxy::new(c, dest, path, iface).ok()
    }

    fn nm_device(&self, ifname: &str) -> Option<OwnedObjectPath> {
        let p = self.proxy(
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
        )?;
        p.call("GetDeviceByIpIface", &(ifname,)).ok()
    }

    fn nm_managed(&self, ifname: &str) -> bool {
        let Some(path) = self.nm_device(ifname) else { return false };
        let Some(c) = self.conn.as_ref() else { return false };
        Proxy::new(c, "org.freedesktop.NetworkManager", path.as_str(), "org.freedesktop.NetworkManager.Device")
            .ok()
            .and_then(|d| d.get_property::<bool>("Managed").ok())
            .unwrap_or(false)
    }

    fn nm_set_managed(&self, ifname: &str, managed: bool) -> Result<(), String> {
        let path = self.nm_device(ifname).ok_or("NetworkManager does not know the device")?;
        let c = self.conn.as_ref().ok_or("no system bus")?;
        let d = Proxy::new(c, "org.freedesktop.NetworkManager", path.as_str(), "org.freedesktop.NetworkManager.Device")
            .map_err(|e| e.to_string())?;
        // NetworkManager >= 1.58: SetManaged(managed, RUNTIME); older: the
        // (runtime-only) property
        const RUNTIME: u32 = 0x1;
        let r: zbus::Result<()> = d.call("SetManaged", &(if managed { 1u32 } else { 0u32 }, RUNTIME));
        match r {
            Ok(()) => Ok(()),
            Err(_) => d.set_property("Managed", managed).map_err(|e| format!("NetworkManager: {e}")),
        }
    }

    fn networkd_state(&self, ifname: &str) -> Option<String> {
        let p =
            self.proxy("org.freedesktop.network1", "/org/freedesktop/network1", "org.freedesktop.network1.Manager")?;
        let (_, path): (i32, OwnedObjectPath) = p.call("GetLinkByName", &(ifname,)).ok()?;
        let c = self.conn.as_ref()?;
        Proxy::new(c, "org.freedesktop.network1", path.as_str(), "org.freedesktop.network1.Link")
            .ok()?
            .get_property::<String>("AdministrativeState")
            .ok()
    }

    pub fn networkd_reload(&self) -> Result<(), String> {
        let Some(p) =
            self.proxy("org.freedesktop.network1", "/org/freedesktop/network1", "org.freedesktop.network1.Manager")
        else {
            return Ok(());
        };
        let r: zbus::Result<()> = p.call("Reload", &());
        match r {
            Ok(()) => Ok(()),
            // networkd not running: nothing to reload
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str().contains("ServiceUnknown") => Ok(()),
            Err(e) => Err(format!("networkd reload: {e}")),
        }
    }

    fn iwd_devices(&self) -> Vec<String> {
        self.iwd_devices_now().unwrap_or_default()
    }

    /// iwd's devices; `None` while iwd is not on the bus.
    fn iwd_devices_now(&self) -> Option<Vec<String>> {
        let p = self.proxy("net.connman.iwd", "/", "org.freedesktop.DBus.ObjectManager")?;
        let objs: HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>> =
            p.call("GetManagedObjects", &()).ok()?;
        let mut v = Vec::new();
        for ifaces in objs.values() {
            if let Some(dev) = ifaces.get("net.connman.iwd.Device")
                && let Some(name) = dev.get("Name")
                && let Ok(s) = String::try_from(name.clone())
            {
                v.push(s);
            }
        }
        Some(v)
    }

    /// Who manages these interfaces.
    pub fn detect(&self, ifnames: &[String]) -> Vec<(String, Manager)> {
        let mut out = Vec::new();
        let iwd = self.iwd_devices();
        let procs = crate::real::processes();
        for n in ifnames {
            if iwd.contains(n) {
                out.push((n.clone(), Manager::Iwd));
                continue;
            }
            if self.nm_managed(n) {
                out.push((n.clone(), Manager::NetworkManager));
            }
            if let Some(state) = self.networkd_state(n)
                && state != "unmanaged"
                && state != "linger"
                && !state.is_empty()
            {
                out.push((n.clone(), Manager::Networkd));
            }
            for (pid, argv) in &procs {
                let prog = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a).to_string()).unwrap_or_default();
                if !["wpa_supplicant", "hostapd", "dhcpcd", "dhclient", "udhcpc"].contains(&prog.as_str()) {
                    continue;
                }
                if argv.iter().any(|a| a == n || a == &format!("-i{n}")) {
                    out.push((n.clone(), Manager::Process(format!("{prog} (pid {pid})"))));
                }
            }
        }
        out
    }

    pub fn release(&self, t: &Takeover) -> Result<(), String> {
        let ifname = t.ifname.as_str();
        match &t.manager {
            Manager::NetworkManager => self.nm_set_managed(ifname, false),
            Manager::Networkd => {
                // a runtime .network that sorts first and says Unmanaged
                let path = networkd_file(ifname);
                crate::real::write_allowed(
                    &path,
                    &format!(
                        "# axross-wifi-manager: {ifname} is in use (runtime only)\n[Match]\nName={ifname}\n\n[Link]\nUnmanaged=yes\n"
                    ),
                    0o644,
                )?;
                self.networkd_reload()
            }
            Manager::Iwd => {
                let phy = t.phy.as_deref().ok_or("no phy for iwd")?;
                let mut phys = iwd_dropin_phys();
                if !phys.iter().any(|p| p == phy) {
                    phys.push(phy.to_string());
                }
                self.iwd_restart_with(&phys)?;
                // did iwd really let go? (an admin's drop-in that sorts
                // after ours, or an iwd without -P, would keep the card)
                let mut last = None;
                for _ in 0..20 {
                    std::thread::sleep(Duration::from_millis(500));
                    last = self.iwd_devices_now();
                    if last.as_ref().is_some_and(|d| !d.contains(&t.ifname)) {
                        return Ok(());
                    }
                }
                match last {
                    Some(_) => Err(format!("iwd still manages {ifname} after its restart without {phy}")),
                    // iwd did not come back: it holds nothing
                    None => Ok(()),
                }
            }
            Manager::Process(p) => Err(format!("{p} uses it")),
        }
    }

    pub fn hand_back(&self, t: &Takeover) -> Result<(), String> {
        let ifname = t.ifname.as_str();
        match &t.manager {
            Manager::NetworkManager => self.nm_set_managed(ifname, true),
            Manager::Networkd => {
                let _ = std::fs::remove_file(networkd_file(ifname));
                self.networkd_reload()
            }
            Manager::Iwd => {
                let mut phys = iwd_dropin_phys();
                match t.phy.as_deref() {
                    Some(phy) => phys.retain(|p| p != phy),
                    // (cleanup without a journal: every card back)
                    None => phys.clear(),
                }
                self.iwd_restart_with(&phys)
            }
            Manager::Process(_) => Ok(()),
        }
    }

    /// iwd keeps away from `phys` (`-P`, a runtime drop-in) or, with none,
    /// runs as before; then systemd reloads and iwd restarts.
    fn iwd_restart_with(&self, phys: &[String]) -> Result<(), String> {
        if !valid_phys(phys) {
            return Err("bad phy name".into());
        }
        let p = self
            .proxy("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")
            .ok_or("no system bus")?;
        // iwd's command as systemd runs it now, with every drop-in of the
        // admin's (ours first taken out, so that its -P is not counted)
        let had_ours = std::fs::remove_file(IWD_DROPIN).is_ok();
        if had_ours || !phys.is_empty() {
            let _: () = p.call("Reload", &()).map_err(|e| format!("systemd: {e}"))?;
        }
        if !phys.is_empty() {
            // the admin's own -P (cards iwd must never touch) stays: one -P
            // with theirs and ours
            let (argv, merged) = merge_nophys(&self.iwd_effective_argv(&p)?, phys)?;
            let exec = systemd_command(&argv).ok_or("iwd's command line cannot be repeated safely")?;
            let dropin = format!(
                "# axross-wifi-manager: iwd keeps away from these cards while they are in use (runtime only)\n[Service]\nExecStart=\nExecStart={exec} -P {merged}\n"
            );
            std::fs::create_dir_all("/run/systemd/system/iwd.service.d").map_err(|e| e.to_string())?;
            crate::real::write_allowed(IWD_DROPIN, &dropin, 0o644)?;
            let _: () = p.call("Reload", &()).map_err(|e| format!("systemd: {e}"))?;
            // an admin's drop-in that sorts after ours would win: check
            let now = self.iwd_effective_argv(&p)?;
            let want = merged.clone();
            if !now.windows(2).any(|w| w[0] == "-P" && w[1] == want) {
                let _ = std::fs::remove_file(IWD_DROPIN);
                let _: () = p.call("Reload", &()).map_err(|e| format!("systemd: {e}"))?;
                return Err(format!(
                    "another drop-in of iwd.service sets ExecStart after ours: iwd would keep the card; add `-P {want}` to it yourself"
                ));
            }
        }
        let _: OwnedObjectPath =
            p.call("RestartUnit", &("iwd.service", "replace")).map_err(|e| format!("restarting iwd: {e}"))?;
        Ok(())
    }

    /// The argv of iwd.service's (last) ExecStart, from systemd itself
    /// (`org.freedesktop.systemd1.Service.ExecStart`: every drop-in
    /// applied).
    fn iwd_effective_argv(&self, mgr: &Proxy<'_>) -> Result<Vec<String>, String> {
        let unit: OwnedObjectPath = mgr.call("LoadUnit", &("iwd.service",)).map_err(|e| format!("systemd: {e}"))?;
        let c = self.conn.as_ref().ok_or("no system bus")?;
        type Exec = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);
        let execs: Vec<Exec> =
            Proxy::new(c, "org.freedesktop.systemd1", unit.as_str(), "org.freedesktop.systemd1.Service")
                .and_then(|u| u.get_property("ExecStart"))
                .map_err(|e| format!("systemd: {e}"))?;
        let (path, argv, ..) = execs.into_iter().last().ok_or("iwd.service has no ExecStart")?;
        // argv[0] is the name the program sees; systemd runs `path`
        let mut v = vec![path];
        v.extend(argv.into_iter().skip(1));
        Ok(v)
    }

    /// Whether the job systemd runs on our unit is a restart (and not a stop).
    pub fn helper_is_restarting(&self) -> bool {
        type Listed = (u32, String, String, String, OwnedObjectPath, OwnedObjectPath);
        let jobs: Option<Vec<Listed>> = self
            .proxy("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")
            .and_then(|p| p.call("ListJobs", &()).ok());
        jobs.is_some_and(|j| restart_job(j.iter().map(|x| (x.1.as_str(), x.2.as_str()))))
    }

    /// Whether systemd started our unit by its own `Restart=` (its restart counter, which a
    /// manual stop or start sets back to zero): not for a D-Bus activation after a stop.
    pub fn helper_was_auto_restarted(&self) -> bool {
        let count = || -> Option<u32> {
            let mgr = self.proxy(
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
            )?;
            let unit: OwnedObjectPath = mgr.call("LoadUnit", &("axross-wifi-helper.service",)).ok()?;
            Proxy::new(
                self.conn.as_ref()?,
                "org.freedesktop.systemd1",
                unit.as_str(),
                "org.freedesktop.systemd1.Service",
            )
            .ok()?
            .get_property("NRestarts")
            .ok()
        };
        count().is_some_and(|n| n > 0)
    }

    /// Enable or disable a systemd unit file (autostart).
    pub fn systemd_enable(&self, unit: &str, enable: bool) -> Result<(), String> {
        let p = self
            .proxy("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")
            .ok_or("no system bus")?;
        if enable {
            let _: (bool, Vec<(String, String, String)>) =
                p.call("EnableUnitFiles", &(vec![unit], false, false)).map_err(|e| format!("systemd: {e}"))?;
        } else {
            let _: Vec<(String, String, String)> =
                p.call("DisableUnitFiles", &(vec![unit], false)).map_err(|e| format!("systemd: {e}"))?;
        }
        let _: () = p.call("Reload", &()).map_err(|e| format!("systemd: {e}"))?;
        Ok(())
    }
}

/// The helper's unit has a restart job among `(unit, job type)`.
pub fn restart_job<'a>(mut jobs: impl Iterator<Item = (&'a str, &'a str)>) -> bool {
    jobs.any(|(unit, kind)| unit == "axross-wifi-helper.service" && kind.ends_with("restart"))
}

/// Sorts after the usual admin drop-ins (`override.conf`, `10-…`); one that
/// still sorts later is caught by checking the effective command.
pub const IWD_DROPIN: &str = "/run/systemd/system/iwd.service.d/zz-axross-wifi.conf";

/// Phy names as the kernel makes them (`phy` and digits): nothing else goes
/// into iwd's command line.
pub fn valid_phys(phys: &[String]) -> bool {
    phys.iter()
        .all(|p| p.starts_with("phy") && p.len() > 3 && p.len() <= 15 && p[3..].bytes().all(|b| b.is_ascii_digit()))
}

/// iwd's argv without its `-P`/`--nophys` options, and one list of every
/// phy they named plus ours (iwd keeps only the last `-P` it is given). A
/// `-p`/`--phys` whitelist that names one of ours is refused: iwd would
/// take only those cards anyway, and ours would conflict.
pub fn merge_nophys(argv: &[String], ours: &[String]) -> Result<(Vec<String>, String), String> {
    let mut out = Vec::new();
    let mut theirs: Vec<String> = Vec::new();
    let mut whitelist: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        let take =
            |v: &str, into: &mut Vec<String>| into.extend(v.split(',').filter(|x| !x.is_empty()).map(str::to_string));
        if i > 0 && (a == "-P" || a == "--nophys") {
            if let Some(v) = argv.get(i + 1) {
                take(v, &mut theirs);
            }
            i += 2;
            continue;
        }
        if i > 0
            && let Some(v) = a.strip_prefix("--nophys=").or_else(|| a.strip_prefix("-P").filter(|v| !v.is_empty()))
        {
            take(v, &mut theirs);
            i += 1;
            continue;
        }
        if i > 0 && (a == "-p" || a == "--phys") {
            if let Some(v) = argv.get(i + 1) {
                take(v, &mut whitelist);
            }
        } else if i > 0
            && let Some(v) = a.strip_prefix("--phys=").or_else(|| a.strip_prefix("-p").filter(|v| !v.is_empty()))
        {
            take(v, &mut whitelist);
        }
        out.push(a.clone());
        i += 1;
    }
    if let Some(p) = ours.iter().find(|p| whitelist.contains(p)) {
        return Err(format!(
            "iwd is told to use only {} (-p): it names {p}; take it out of that list yourself",
            whitelist.join(",")
        ));
    }
    for p in ours {
        if !theirs.contains(p) {
            theirs.push(p.clone());
        }
    }
    if !valid_phys(&theirs) && theirs.iter().any(|p| p.chars().any(|c| c.is_control() || c == ' ')) {
        return Err("iwd's -P list cannot be repeated safely".into());
    }
    Ok((out, theirs.join(",")))
}

/// An argv as a systemd command line: every word double-quoted (`\` and `"`
/// escaped, `$` and `%` doubled), nothing with control characters; the
/// program must be an absolute path.
pub fn systemd_command(argv: &[String]) -> Option<String> {
    let first = argv.first()?;
    if !first.starts_with('/') {
        return None;
    }
    let mut out = Vec::new();
    for a in argv {
        if a.chars().any(char::is_control) {
            return None;
        }
        let q = a.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "$$").replace('%', "%%");
        out.push(format!("\"{q}\""));
    }
    Some(out.join(" "))
}

/// The phys our iwd drop-in names now.
fn iwd_dropin_phys() -> Vec<String> {
    let Ok(t) = std::fs::read_to_string(IWD_DROPIN) else { return Vec::new() };
    t.lines()
        .filter(|l| l.starts_with("ExecStart=") && l.len() > "ExecStart=".len())
        .filter_map(|l| l.rsplit_once(" -P ").map(|(_, p)| p.split(',').map(str::to_string).collect::<Vec<_>>()))
        .next()
        .unwrap_or_default()
}

fn networkd_file(ifname: &str) -> String {
    format!("/run/systemd/network/00-axross-wifi-release-{ifname}.network")
}

#[cfg(test)]
mod tests {
    /// Review 3 (F7): an admin's own -P stays, merged with ours.
    #[test]
    fn iwd_keeps_the_admins_nophys() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (argv, m) = super::merge_nophys(&v(&["/usr/libexec/iwd", "-P", "phy3", "-d"]), &v(&["phy1"])).unwrap();
        assert_eq!(argv, v(&["/usr/libexec/iwd", "-d"]));
        assert_eq!(m, "phy3,phy1");
        let (_, m) =
            super::merge_nophys(&v(&["/usr/libexec/iwd", "--nophys=phy2,phy3", "-Pphy4"]), &v(&["phy3", "phy1"]))
                .unwrap();
        assert_eq!(m, "phy2,phy3,phy4,phy1");
        let (argv, m) = super::merge_nophys(&v(&["/usr/libexec/iwd"]), &v(&["phy1"])).unwrap();
        assert_eq!((argv.len(), m.as_str()), (1, "phy1"));
        assert!(
            super::merge_nophys(&v(&["/usr/libexec/iwd", "-p", "phy1,phy2"]), &v(&["phy1"]))
                .unwrap_err()
                .contains("-p")
        );
        assert!(super::merge_nophys(&v(&["/usr/libexec/iwd", "-p", "phy2"]), &v(&["phy1"])).is_ok());
    }

    #[test]
    fn iwd_phys_and_command_lines() {
        assert!(super::valid_phys(&["phy0".into(), "phy12".into()]));
        for bad in ["phy", "phy0 -d", "wlan0", "phy0,phy1", "phy0\n"] {
            assert!(!super::valid_phys(&[bad.to_string()]), "{bad:?}");
        }
        // the check comes before anything is touched
        let m = super::Managers { conn: None };
        assert_eq!(m.iwd_restart_with(&["phy0; reboot".into()]).unwrap_err(), "bad phy name");
        assert_eq!(m.iwd_restart_with(&["phy0".into()]).unwrap_err(), "no system bus");
        // an admin's arguments are kept, quoted
        let argv: Vec<String> =
            ["/usr/libexec/iwd", "-i", "wlan0", "-d", "a \"b\" $c 50%"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            super::systemd_command(&argv).unwrap(),
            r#""/usr/libexec/iwd" "-i" "wlan0" "-d" "a \"b\" $$c 50%%""#
        );
        assert_eq!(super::systemd_command(&["iwd".into()]), None, "not an absolute path");
        assert_eq!(super::systemd_command(&["/usr/libexec/iwd".into(), "x\ny".into()]), None);
    }

    #[test]
    fn only_a_restart_of_our_unit_counts_as_one() {
        use super::restart_job;
        let ours = "axross-wifi-helper.service";
        assert!(restart_job([(ours, "restart")].into_iter()));
        assert!(restart_job([("x.service", "stop"), (ours, "try-restart")].into_iter()));
        assert!(!restart_job([(ours, "stop")].into_iter()));
        assert!(!restart_job([("other.service", "restart")].into_iter()));
    }
}
