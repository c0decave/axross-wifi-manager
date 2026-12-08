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
        let Some(p) = self.proxy("net.connman.iwd", "/", "org.freedesktop.DBus.ObjectManager") else {
            return Vec::new();
        };
        let objs: HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>> =
            match p.call("GetManagedObjects", &()) {
                Ok(o) => o,
                Err(_) => return Vec::new(),
            };
        let mut v = Vec::new();
        for ifaces in objs.values() {
            if let Some(dev) = ifaces.get("net.connman.iwd.Device")
                && let Some(name) = dev.get("Name")
                && let Ok(s) = String::try_from(name.clone())
            {
                v.push(s);
            }
        }
        v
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
                self.iwd_restart_with(&phys)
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
                phys.retain(|p| Some(p.as_str()) != t.phy.as_deref());
                self.iwd_restart_with(&phys)
            }
            Manager::Process(_) => Ok(()),
        }
    }

    /// iwd keeps away from `phys` (`-P`, a runtime drop-in) or, with none,
    /// runs as before; then systemd reloads and iwd restarts.
    fn iwd_restart_with(&self, phys: &[String]) -> Result<(), String> {
        if phys.iter().any(|p| !(p.starts_with("phy") && p.len() <= 15 && p[3..].bytes().all(|b| b.is_ascii_digit()))) {
            return Err("bad phy name".into());
        }
        let p = self
            .proxy("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")
            .ok_or("no system bus")?;
        if phys.is_empty() {
            let _ = std::fs::remove_file(IWD_DROPIN);
        } else {
            let unit: OwnedObjectPath = p.call("LoadUnit", &("iwd.service",)).map_err(|e| format!("systemd: {e}"))?;
            let c = self.conn.as_ref().ok_or("no system bus")?;
            let fragment: String =
                Proxy::new(c, "org.freedesktop.systemd1", unit.as_str(), "org.freedesktop.systemd1.Unit")
                    .and_then(|u| u.get_property("FragmentPath"))
                    .map_err(|e| format!("systemd: {e}"))?;
            let text = std::fs::read_to_string(&fragment).map_err(|e| format!("{fragment}: {e}"))?;
            let exec = iwd_exec_start(&text).ok_or("iwd.service has no ExecStart line")?;
            let dropin = format!(
                "# axross-wifi-manager: iwd keeps away from these cards while they are in use (runtime only)\n[Service]\nExecStart=\nExecStart={exec} -P {}\n",
                phys.join(",")
            );
            std::fs::create_dir_all("/run/systemd/system/iwd.service.d").map_err(|e| e.to_string())?;
            crate::real::write_allowed(IWD_DROPIN, &dropin, 0o644)?;
        }
        let _: () = p.call("Reload", &()).map_err(|e| format!("systemd: {e}"))?;
        let _: OwnedObjectPath =
            p.call("RestartUnit", &("iwd.service", "replace")).map_err(|e| format!("restarting iwd: {e}"))?;
        Ok(())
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

const IWD_DROPIN: &str = "/run/systemd/system/iwd.service.d/50-axross-wifi.conf";

/// The phys our iwd drop-in names now.
fn iwd_dropin_phys() -> Vec<String> {
    let Ok(t) = std::fs::read_to_string(IWD_DROPIN) else { return Vec::new() };
    t.lines()
        .filter(|l| l.starts_with("ExecStart=") && l.len() > "ExecStart=".len())
        .filter_map(|l| l.rsplit_once(" -P ").map(|(_, p)| p.split(',').map(str::to_string).collect::<Vec<_>>()))
        .next()
        .unwrap_or_default()
}

/// The command of a unit file's ExecStart line (one line, no `-P` of ours).
pub fn iwd_exec_start(unit: &str) -> Option<String> {
    let line = unit.lines().map(str::trim).rfind(|l| l.starts_with("ExecStart="))?;
    let cmd = line["ExecStart=".len()..].trim();
    if cmd.is_empty() || cmd.chars().any(char::is_control) || cmd.contains(" -P ") {
        return None;
    }
    Some(cmd.to_string())
}

fn networkd_file(ifname: &str) -> String {
    format!("/run/systemd/network/00-axross-wifi-release-{ifname}.network")
}

#[cfg(test)]
mod tests {
    #[test]
    fn iwd_exec_line() {
        let unit = "[Unit]\nDescription=Wireless service\n\n[Service]\nType=dbus\nExecStart=/usr/libexec/iwd\nRestart=on-failure\n";
        assert_eq!(super::iwd_exec_start(unit).as_deref(), Some("/usr/libexec/iwd"));
        assert_eq!(super::iwd_exec_start("[Service]\n").as_deref(), None);
        assert_eq!(super::iwd_exec_start("ExecStart=/usr/libexec/iwd -P phy0\n").as_deref(), None, "already ours");
    }
}
