//! Secrets in the desktop's keyring (the Secret Service API,
//! `org.freedesktop.secrets` on the session bus: GNOME Keyring, KWallet,
//! KeePassXC). Spoken directly over D-Bus with zbus, no extra crate.
//!
//! Each secret is one item in the default collection with the attributes
//! `application = axross-wifi` and `name = NAME`. The session uses the
//! "plain" algorithm: the value crosses the user's own session bus, which
//! only the user (and root) can read. A locked keyring is unlocked through
//! the keyring's own prompt.

use std::collections::HashMap;
use std::time::Duration;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use axross_wifi_core::text::{arg, tr};

use crate::helper::timed;

const DEST: &str = "org.freedesktop.secrets";
const PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const APP: &str = "axross-wifi";
const CALLS: Duration = Duration::from_secs(20);
/// A prompt waits for the user.
const PROMPTS: Duration = Duration::from_secs(120);

type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[derive(Clone)]
pub struct Keyring {
    conn: Connection,
}

fn e(x: zbus::Error) -> String {
    tr("client.keyring.error", &[("detail", arg(x))]).text
}

fn is_root_path(p: &OwnedObjectPath) -> bool {
    p.as_str() == "/"
}

impl Keyring {
    /// The keyring, when one runs (or can be started) on the session bus.
    pub fn open() -> Option<Keyring> {
        timed(CALLS, "keyring", || {
            let conn = zbus::blocking::connection::Builder::session().and_then(|b| b.build()).map_err(e)?;
            let dbus = zbus::blocking::fdo::DBusProxy::new(&conn).map_err(e)?;
            let name = zbus::names::BusName::try_from(DEST).map_err(|x| x.to_string())?;
            let owned = dbus.name_has_owner(name.clone()).unwrap_or(false);
            let activatable =
                dbus.list_activatable_names().map(|v| v.iter().any(|n| n.as_str() == DEST)).unwrap_or(false);
            if owned || activatable { Ok(Keyring { conn }) } else { Err(tr("client.keyring.none", &[]).text) }
        })
        .ok()
    }

    fn service(conn: &Connection) -> Result<Proxy<'static>, String> {
        Proxy::new(conn, DEST, PATH, SERVICE).map_err(e)
    }

    fn session(conn: &Connection) -> Result<OwnedObjectPath, String> {
        let (_, s): (OwnedValue, OwnedObjectPath) =
            Self::service(conn)?.call("OpenSession", &("plain", Value::from(""))).map_err(e)?;
        Ok(s)
    }

    /// Follow a prompt (unlock, create, delete) until the user answers.
    fn prompt(conn: &Connection, prompt: &OwnedObjectPath) -> Result<(), String> {
        if is_root_path(prompt) {
            return Ok(());
        }
        let p = Proxy::new(conn, DEST, prompt.as_str(), "org.freedesktop.Secret.Prompt").map_err(e)?;
        let mut signals = p.receive_signal("Completed").map_err(e)?;
        let _: () = p.call("Prompt", &("",)).map_err(e)?;
        let msg = signals.next().ok_or_else(|| tr("client.keyring.prompt_ended", &[]).text)?;
        let (dismissed, _): (bool, OwnedValue) = msg.body().deserialize().map_err(e)?;
        if dismissed { Err(tr("client.keyring.dismissed", &[]).text) } else { Ok(()) }
    }

    fn collection(conn: &Connection) -> Result<OwnedObjectPath, String> {
        let svc = Self::service(conn)?;
        let c: OwnedObjectPath = svc.call("ReadAlias", &("default",)).map_err(e)?;
        if is_root_path(&c) {
            return Err(tr("client.keyring.no_collection", &[]).text);
        }
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            svc.call("Unlock", &(vec![c.clone()],)).map_err(e)?;
        Self::prompt(conn, &prompt)?;
        Ok(c)
    }

    fn attrs(name: Option<&str>) -> HashMap<String, String> {
        let mut a = HashMap::new();
        a.insert("application".to_string(), APP.to_string());
        if let Some(n) = name {
            a.insert("name".to_string(), n.to_string());
        }
        a
    }

    fn search(conn: &Connection, name: Option<&str>) -> Result<Vec<OwnedObjectPath>, String> {
        let svc = Self::service(conn)?;
        let (mut unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            svc.call("SearchItems", &(Self::attrs(name),)).map_err(e)?;
        if !locked.is_empty() {
            let (more, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
                svc.call("Unlock", &(locked.clone(),)).map_err(e)?;
            Self::prompt(conn, &prompt)?;
            unlocked.extend(if is_root_path(&prompt) { more } else { locked });
        }
        Ok(unlocked)
    }

    /// Every axross-wifi secret: name -> value.
    pub fn all(&self) -> Result<Vec<(String, String)>, String> {
        let conn = self.conn.clone();
        timed(PROMPTS, "keyring", move || {
            let items = Self::search(&conn, None)?;
            if items.is_empty() {
                return Ok(Vec::new());
            }
            let session = Self::session(&conn)?;
            let secrets: HashMap<OwnedObjectPath, Secret> =
                Self::service(&conn)?.call("GetSecrets", &(items.clone(), session)).map_err(e)?;
            let mut out = Vec::new();
            for (path, (_, _, value, _)) in secrets {
                let item = Proxy::new(&conn, DEST, path.as_str(), "org.freedesktop.Secret.Item").map_err(e)?;
                let attrs: HashMap<String, String> = item.get_property("Attributes").map_err(e)?;
                if let (Some(n), Ok(v)) = (attrs.get("name"), String::from_utf8(value)) {
                    out.push((n.clone(), v));
                }
            }
            out.sort();
            Ok(out)
        })
    }

    /// Store (or replace) one secret.
    pub fn set(&self, name: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.clone();
        let (name, value) = (name.to_string(), value.to_string());
        timed(PROMPTS, "keyring", move || {
            let coll = Self::collection(&conn)?;
            let session = Self::session(&conn)?;
            let mut props: HashMap<String, Value> = HashMap::new();
            props.insert("org.freedesktop.Secret.Item.Label".into(), Value::from(format!("axross-wifi: {name}")));
            props.insert("org.freedesktop.Secret.Item.Attributes".into(), Value::from(Self::attrs(Some(&name))));
            let secret: Secret = (session, Vec::new(), value.into_bytes(), "text/plain".to_string());
            let c = Proxy::new(&conn, DEST, coll.as_str(), "org.freedesktop.Secret.Collection").map_err(e)?;
            let (_, prompt): (OwnedObjectPath, OwnedObjectPath) =
                c.call("CreateItem", &(props, secret, true)).map_err(e)?;
            Self::prompt(&conn, &prompt)
        })
    }

    /// Remove one secret (true when there was one).
    pub fn remove(&self, name: &str) -> Result<bool, String> {
        let conn = self.conn.clone();
        let name = name.to_string();
        timed(PROMPTS, "keyring", move || {
            let items = Self::search(&conn, Some(&name))?;
            for i in &items {
                let item = Proxy::new(&conn, DEST, i.as_str(), "org.freedesktop.Secret.Item").map_err(e)?;
                let prompt: OwnedObjectPath = item.call("Delete", &()).map_err(e)?;
                Self::prompt(&conn, &prompt)?;
            }
            Ok(!items.is_empty())
        })
    }
}
