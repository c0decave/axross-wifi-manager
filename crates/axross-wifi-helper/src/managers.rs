//! Who manages a card, and asking them to let go and take it back
//! (docs/DESIGN.md § 3.6): NetworkManager and systemd-networkd over D-Bus,
//! iwd detected (it cannot release a card while it runs), other programs
//! found in /proc. Also systemd for the autostart unit.

use std::collections::HashMap;
use std::time::Duration;

use axross_wifi_core::host::Manager;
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

    pub fn release(&self, ifname: &str, m: &Manager) -> Result<(), String> {
        match m {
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
            Manager::Iwd => Err("iwd cannot release a card while it runs (see the plan's message)".into()),
            Manager::Process(p) => Err(format!("{p} uses it")),
        }
    }

    pub fn hand_back(&self, ifname: &str, m: &Manager) -> Result<(), String> {
        match m {
            Manager::NetworkManager => self.nm_set_managed(ifname, true),
            Manager::Networkd => {
                let _ = std::fs::remove_file(networkd_file(ifname));
                self.networkd_reload()
            }
            Manager::Iwd | Manager::Process(_) => Ok(()),
        }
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

fn networkd_file(ifname: &str) -> String {
    format!("/run/systemd/network/00-axross-wifi-release-{ifname}.network")
}
