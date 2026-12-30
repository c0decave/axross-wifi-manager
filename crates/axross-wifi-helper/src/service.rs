//! The D-Bus service `io.github.c0decave.AxrossWifi1` (docs/DESIGN.md
//! § 1.3): every changing method asks polkit first (fail closed), parses its
//! arguments with size limits, and queues a job for the worker.

use std::collections::HashMap;
use std::sync::Arc;

use axross_wifi_core::profile::{MAX_FILE_BYTES, Profile, Secrets};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::zvariant::Value;
use zbus::{Connection, fdo, interface};

use crate::worker::{Cmd, Shared};

pub const BUS_NAME: &str = "io.github.c0decave.AxrossWifi1";
pub const OBJECT_PATH: &str = "/io/github/c0decave/AxrossWifi1";

pub const ACTION_APPLY: &str = "io.github.c0decave.axross-wifi.apply";
pub const ACTION_SCAN: &str = "io.github.c0decave.axross-wifi.scan";
pub const ACTION_AUTOSTART: &str = "io.github.c0decave.axross-wifi.autostart";

pub struct Manager {
    pub shared: Arc<Shared>,
}

/// The caller's uid, after polkit said yes to `action` (root needs no
/// polkit).
async fn authorize(conn: &Connection, hdr: &Header<'_>, action: &str) -> fdo::Result<u32> {
    let sender = hdr.sender().ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))?.to_owned();
    let dbus = fdo::DBusProxy::new(conn).await?;
    let uid = dbus.get_connection_unix_user(BusName::from(sender.clone())).await?;
    if uid == 0 {
        return Ok(0);
    }
    let authority = zbus::Proxy::new(
        conn,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await
    .map_err(|e| fdo::Error::AccessDenied(format!("polkit is not reachable: {e}")))?;
    let mut subject: HashMap<&str, Value<'_>> = HashMap::new();
    subject.insert("name", Value::from(sender.as_str()));
    let details: HashMap<&str, &str> = HashMap::new();
    const ALLOW_USER_INTERACTION: u32 = 1;
    let reply: Result<(bool, bool, HashMap<String, String>), zbus::Error> = authority
        .call("CheckAuthorization", &(("system-bus-name", subject), action, details, ALLOW_USER_INTERACTION, ""))
        .await;
    match reply {
        Ok((true, _, _)) => Ok(uid),
        Ok((false, _, _)) => Err(fdo::Error::AccessDenied(format!("not authorized for {action}"))),
        Err(e) => Err(fdo::Error::AccessDenied(format!("polkit: {e}"))),
    }
}

fn parse(profile: &str, secrets: &str) -> fdo::Result<(Profile, Secrets)> {
    if profile.len() > MAX_FILE_BYTES || secrets.len() > MAX_FILE_BYTES {
        return Err(fdo::Error::InvalidArgs("argument too large".into()));
    }
    let p = Profile::from_toml(profile).map_err(fdo::Error::InvalidArgs)?;
    let s = Secrets::from_toml(secrets).map_err(fdo::Error::InvalidArgs)?;
    Ok((p, s))
}

fn queued(r: Result<u64, String>) -> fdo::Result<u64> {
    r.map_err(fdo::Error::Failed)
}

#[interface(name = "io.github.c0decave.AxrossWifi1.Manager")]
impl Manager {
    /// The protocol and program version.
    async fn version(&self) -> String {
        format!("1 {}", env!("CARGO_PKG_VERSION"))
    }

    /// The state as JSON (no secrets).
    async fn status(&self) -> String {
        self.shared.status_json()
    }

    /// The helper's log lines after `since`, and the number to ask next.
    async fn logs(&self, since: u64) -> (u64, Vec<String>) {
        crate::exec::tail(&self.shared.log, since)
    }

    /// Bring the machine to this profile; returns the job number (its
    /// result, and a confirmation id, appear in `Status`).
    async fn apply(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile: String,
        secrets: String,
        confirm: bool,
    ) -> fdo::Result<u64> {
        let uid = authorize(conn, &hdr, ACTION_APPLY).await?;
        let (p, s) = parse(&profile, &secrets)?;
        queued(self.shared.queue("apply", |job| Cmd::Apply { job, profile: Box::new(p), secrets: s, uid, confirm }))
    }

    /// Revert the pending change now (back to the last confirmed state).
    async fn revert(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        id: String,
    ) -> fdo::Result<u64> {
        let uid = authorize(conn, &hdr, ACTION_APPLY).await?;
        if id.len() > 64 {
            return Err(fdo::Error::InvalidArgs("bad id".into()));
        }
        queued(self.shared.queue("revert", |job| Cmd::Revert { job, id, uid }))
    }

    /// Keep the pending firewall/routing change.
    async fn confirm(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        id: String,
    ) -> fdo::Result<u64> {
        let uid = authorize(conn, &hdr, ACTION_APPLY).await?;
        if id.len() > 64 {
            return Err(fdo::Error::InvalidArgs("bad id".into()));
        }
        queued(self.shared.queue("confirm", |job| Cmd::Confirm { job, id, uid }))
    }

    /// Tear everything down and hand the cards back.
    async fn stop(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection) -> fdo::Result<u64> {
        // a restore that waits (right after a crash) is held while this is decided
        let _hold = self.shared.hold_restore();
        authorize(conn, &hdr, ACTION_APPLY).await?;
        queued(self.shared.queue("stop", |job| Cmd::Stop { job }))
    }

    /// Survey a radio's channels (`show_networks`: also list the SSIDs
    /// seen; they are never stored).
    async fn scan(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        phy: String,
        show_networks: bool,
    ) -> fdo::Result<u64> {
        let uid = authorize(conn, &hdr, ACTION_SCAN).await?;
        if !valid_phy(&phy) {
            return Err(fdo::Error::InvalidArgs("a radio name like phy0".into()));
        }
        queued(self.shared.queue_scan(uid, phy, show_networks))
    }

    /// A finished scan's result, once, only for the caller who asked.
    async fn scan_result(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        job: u64,
    ) -> fdo::Result<String> {
        let sender = hdr.sender().ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))?.to_owned();
        let uid = fdo::DBusProxy::new(conn).await?.get_connection_unix_user(BusName::from(sender)).await?;
        self.shared.take_scan(job, uid).map_err(fdo::Error::Failed)
    }

    /// Store (or, with `enable = false`, remove) the profile brought up at
    /// boot.
    async fn autostart(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile: String,
        secrets: String,
        enable: bool,
    ) -> fdo::Result<u64> {
        authorize(conn, &hdr, ACTION_AUTOSTART).await?;
        let what = if enable {
            let (p, s) = parse(&profile, &secrets)?;
            let s = s.subset_for(&p);
            Some((Box::new(p), s))
        } else {
            None
        };
        queued(self.shared.queue("autostart", |job| Cmd::Autostart { job, profile: what }))
    }

    /// Bring the stored boot profile up (the autostart unit, root only).
    async fn start_autostart(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<u64> {
        let sender = hdr.sender().ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))?.to_owned();
        let uid = fdo::DBusProxy::new(conn).await?.get_connection_unix_user(BusName::from(sender)).await?;
        if uid != 0 {
            return Err(fdo::Error::AccessDenied("only root starts the autostart profile".into()));
        }
        queued(self.shared.queue("autostart-start", |job| Cmd::StartAutostart { job }))
    }
}

/// A radio name: `phy` and digits.
pub fn valid_phy(p: &str) -> bool {
    p.len() > 3 && p.len() <= 15 && p.starts_with("phy") && p[3..].bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        assert!(valid_phy("phy0") && valid_phy("phy12"));
        assert!(!valid_phy("phy") && !valid_phy("wlan0") && !valid_phy("phy0/../x") && !valid_phy("phy1234567890123"));
        assert!(parse(&"x".repeat(MAX_FILE_BYTES + 1), "").is_err());
        assert!(parse("format = 1\nname = \"a\"\n", "bad = [").is_err());
        assert!(parse("format = 1\nname = \"a\"\n", "").is_ok());
    }
}
