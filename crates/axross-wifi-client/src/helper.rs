//! The privileged helper over D-Bus (docs/DESIGN.md § 1.3). Every call has
//! a time budget; the GUI calls these on a worker thread only.

use std::time::{Duration, Instant};

use axross_wifi_core::profile::{Profile, Secrets};
use serde::Deserialize;
use zbus::blocking::{Connection, Proxy};
use zbus::proxy::MethodFlags;

/// What `status` and `logs` say when the helper does not run (it is started
/// by the first changing call).
pub const NOT_RUNNING: &str = "the helper is not running";

pub const BUS_NAME: &str = "io.github.c0decave.AxrossWifi1";
pub const OBJECT_PATH: &str = "/io/github/c0decave/AxrossWifi1";
pub const INTERFACE: &str = "io.github.c0decave.AxrossWifi1.Manager";

/// A polkit question may wait for the user's password.
const CALL_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Job {
    pub id: u64,
    pub what: String,
    pub state: String,
    pub message: String,
    #[serde(default)]
    pub confirm_id: Option<String>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
}

impl Job {
    pub fn finished(&self) -> bool {
        self.state == "done" || self.state == "failed"
    }
}

pub struct Helper {
    conn: Connection,
}

fn err(e: zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(msg), _) => {
            format!("{}: {msg}", name.as_str().rsplit('.').next().unwrap_or(""))
        }
        zbus::Error::MethodError(name, None, _) => name.to_string(),
        other => format!("the helper: {other}"),
    }
}

impl Helper {
    pub fn connect() -> Result<Helper, String> {
        let conn = zbus::blocking::connection::Builder::system()
            .map(|b| b.method_timeout(CALL_TIMEOUT))
            .and_then(|b| b.build())
            .map_err(|e| format!("system bus: {e}"))?;
        Ok(Helper { conn })
    }

    fn proxy(&self) -> Result<Proxy<'_>, String> {
        Proxy::new(&self.conn, BUS_NAME, OBJECT_PATH, INTERFACE).map_err(err)
    }

    pub fn version(&self) -> Result<String, String> {
        self.proxy()?.call("Version", &()).map_err(err)
    }

    /// Calls that only read never start the helper (D-Bus `NoAutoStart`):
    /// an open GUI does not keep a root process alive.
    fn read_call<R>(
        &self,
        method: &str,
        body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
    ) -> Result<R, String>
    where
        R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
    {
        let r: zbus::Result<Option<R>> = self.proxy()?.call_with_flags(method, MethodFlags::NoAutoStart.into(), body);
        match r {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err("no answer".into()),
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str().ends_with("ServiceUnknown") || name.as_str().ends_with("NameHasNoOwner") =>
            {
                Err(NOT_RUNNING.into())
            }
            Err(e) => Err(err(e)),
        }
    }

    pub fn status(&self) -> Result<serde_json::Value, String> {
        let s: String = self.read_call("Status", &())?;
        serde_json::from_str(&s).map_err(|e| format!("status: {e}"))
    }

    pub fn logs(&self, since: u64) -> Result<(u64, Vec<String>), String> {
        self.read_call("Logs", &(since,))
    }

    pub fn apply(&self, profile: &Profile, secrets: &Secrets, confirm: bool) -> Result<u64, String> {
        let s = secrets.subset_for(profile);
        self.proxy()?.call("Apply", &(profile.to_toml(), s.to_toml(), confirm)).map_err(err)
    }

    pub fn confirm(&self, id: &str) -> Result<u64, String> {
        self.proxy()?.call("Confirm", &(id,)).map_err(err)
    }

    pub fn stop(&self) -> Result<u64, String> {
        self.proxy()?.call("Stop", &()).map_err(err)
    }

    pub fn scan(&self, phy: &str, show_networks: bool) -> Result<u64, String> {
        self.proxy()?.call("Scan", &(phy, show_networks)).map_err(err)
    }

    pub fn autostart(&self, profile: Option<(&Profile, &Secrets)>) -> Result<u64, String> {
        match profile {
            Some((p, s)) => {
                self.proxy()?.call("Autostart", &(p.to_toml(), s.subset_for(p).to_toml(), true)).map_err(err)
            }
            None => self.proxy()?.call("Autostart", &("", "", false)).map_err(err),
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
}
