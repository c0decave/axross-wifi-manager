//! The privileged helper over D-Bus (docs/DESIGN.md § 1.3).
//!
//! Every call has a time budget of its own, enforced here: zbus applies a
//! connection's method timeout only to some call paths (not to
//! `call_with_flags`), so each call runs on a short-lived thread and is
//! given up when its budget runs out (review 1, H4). Reads get a few
//! seconds; calls that may ask polkit for a password get minutes.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use axross_wifi_core::profile::{Profile, Secrets};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zbus::blocking::{Connection, Proxy};
use zbus::proxy::MethodFlags;

/// What `status` and `logs` say when the helper does not run (it is started
/// by the first changing call).
pub const NOT_RUNNING: &str = "the helper is not running";

pub const BUS_NAME: &str = "io.github.c0decave.AxrossWifi1";
pub const OBJECT_PATH: &str = "/io/github/c0decave/AxrossWifi1";
pub const INTERFACE: &str = "io.github.c0decave.AxrossWifi1.Manager";

/// A read: the helper answers from memory.
pub const READ_BUDGET: Duration = Duration::from_secs(5);
/// A change: polkit may wait for the user's password.
pub const AUTH_BUDGET: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Job {
    pub id: u64,
    pub what: String,
    pub state: String,
    pub message: String,
    #[serde(default)]
    pub confirm_id: Option<String>,
}

impl Job {
    pub fn finished(&self) -> bool {
        self.state == "done" || self.state == "failed"
    }
}

#[derive(Clone)]
pub struct Helper {
    conn: Connection,
}

fn err(e: zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, _, _)
            if name.as_str().ends_with("ServiceUnknown") || name.as_str().ends_with("NameHasNoOwner") =>
        {
            NOT_RUNNING.into()
        }
        zbus::Error::MethodError(name, Some(msg), _) => {
            format!("{}: {msg}", name.as_str().rsplit('.').next().unwrap_or(""))
        }
        zbus::Error::MethodError(name, None, _) => name.to_string(),
        other => format!("the helper: {other}"),
    }
}

/// Run `f` with a time budget: on a thread of its own, given up (not
/// waited for) when the budget runs out.
pub fn timed<R: Send + 'static>(
    budget: Duration,
    what: &str,
    f: impl FnOnce() -> Result<R, String> + Send + 'static,
) -> Result<R, String> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("dbus-call".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| format!("{what}: {e}"))?;
    match rx.recv_timeout(budget) {
        Ok(r) => r,
        Err(_) => Err(format!("{what}: the helper did not answer within {} s", budget.as_secs())),
    }
}

impl Helper {
    pub fn connect() -> Result<Helper, String> {
        let conn = timed(READ_BUDGET, "the system bus", || {
            zbus::blocking::connection::Builder::system()
                .map(|b| b.method_timeout(AUTH_BUDGET))
                .and_then(|b| b.build())
                .map_err(|e| format!("system bus: {e}"))
        })?;
        Ok(Helper { conn })
    }

    /// A call that may start the helper and may ask polkit.
    fn call<B, R>(&self, method: &'static str, body: B, budget: Duration) -> Result<R, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType + Send + 'static,
        R: DeserializeOwned + zbus::zvariant::Type + Send + 'static,
    {
        let conn = self.conn.clone();
        timed(budget, method, move || {
            let p = Proxy::new(&conn, BUS_NAME, OBJECT_PATH, INTERFACE).map_err(err)?;
            p.call(method, &body).map_err(err)
        })
    }

    /// A read: never starts the helper (D-Bus `NoAutoStart`), so an open
    /// GUI does not keep a root process alive.
    fn read<B, R>(&self, method: &'static str, body: B) -> Result<R, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType + Send + 'static,
        R: DeserializeOwned + zbus::zvariant::Type + Send + 'static,
    {
        let conn = self.conn.clone();
        timed(READ_BUDGET, method, move || {
            let p = Proxy::new(&conn, BUS_NAME, OBJECT_PATH, INTERFACE).map_err(err)?;
            let r: zbus::Result<Option<R>> = p.call_with_flags(method, MethodFlags::NoAutoStart.into(), &body);
            match r {
                Ok(Some(v)) => Ok(v),
                Ok(None) => Err("no answer".into()),
                Err(e) => Err(err(e)),
            }
        })
    }

    pub fn version(&self) -> Result<String, String> {
        self.read("Version", ())
    }

    pub fn status(&self) -> Result<serde_json::Value, String> {
        let s: String = self.read("Status", ())?;
        serde_json::from_str(&s).map_err(|e| format!("status: {e}"))
    }

    pub fn logs(&self, since: u64) -> Result<(u64, Vec<String>), String> {
        self.read("Logs", (since,))
    }

    pub fn apply(&self, profile: &Profile, secrets: &Secrets, confirm: bool) -> Result<u64, String> {
        let s = secrets.subset_for(profile);
        self.call("Apply", (profile.to_toml(), s.to_toml(), confirm), AUTH_BUDGET)
    }

    pub fn confirm(&self, id: &str) -> Result<u64, String> {
        self.call("Confirm", (id.to_string(),), AUTH_BUDGET)
    }

    pub fn revert(&self, id: &str) -> Result<u64, String> {
        self.call("Revert", (id.to_string(),), AUTH_BUDGET)
    }

    pub fn stop(&self) -> Result<u64, String> {
        self.call("Stop", (), AUTH_BUDGET)
    }

    pub fn scan(&self, phy: &str, show_networks: bool) -> Result<u64, String> {
        self.call("Scan", (phy.to_string(), show_networks), AUTH_BUDGET)
    }

    /// A finished scan's result (once).
    pub fn scan_result(&self, job: u64) -> Result<serde_json::Value, String> {
        let s: String = self.read("ScanResult", (job,))?;
        serde_json::from_str(&s).map_err(|e| format!("scan: {e}"))
    }

    pub fn autostart(&self, profile: Option<(&Profile, &Secrets)>) -> Result<u64, String> {
        match profile {
            Some((p, s)) => self.call("Autostart", (p.to_toml(), s.subset_for(p).to_toml(), true), AUTH_BUDGET),
            None => self.call("Autostart", (String::new(), String::new(), false), AUTH_BUDGET),
        }
    }

    /// Poll `Status` until the job is finished (or `budget` runs out).
    pub fn wait(&self, job: u64, budget: Duration) -> Result<Job, String> {
        let start = Instant::now();
        loop {
            let st = self.status()?;
            if let Some(j) = job_of(&st, job)
                && j.finished()
            {
                return Ok(j);
            }
            if start.elapsed() > budget {
                return Err(format!(
                    "job {job} is still running after {} s (see `axross-wifi status`)",
                    budget.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

/// A job from a status JSON.
pub fn job_of(status: &serde_json::Value, id: u64) -> Option<Job> {
    status["jobs"].as_array()?.iter().filter_map(|j| serde_json::from_value::<Job>(j.clone()).ok()).find(|j| j.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_from_status() {
        let st = serde_json::json!({"jobs": [
            {"id": 3, "what": "apply", "state": "done", "message": "applied", "confirm_id": "c1"},
            {"id": 4, "what": "scan", "state": "running", "message": ""}
        ]});
        let j = job_of(&st, 3).unwrap();
        assert!(j.finished());
        assert_eq!(j.confirm_id.as_deref(), Some("c1"));
        assert!(!job_of(&st, 4).unwrap().finished());
        assert!(job_of(&st, 9).is_none());
    }

    #[test]
    fn a_hanging_call_is_given_up() {
        let t = Instant::now();
        let r: Result<(), String> = timed(Duration::from_millis(200), "Status", || {
            std::thread::sleep(Duration::from_secs(30));
            Ok(())
        });
        assert!(r.unwrap_err().contains("did not answer"));
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(timed(Duration::from_secs(1), "x", || Ok(5)).unwrap(), 5);
    }
}
