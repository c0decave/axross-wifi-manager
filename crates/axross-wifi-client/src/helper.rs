//! The privileged helper over D-Bus (docs/DESIGN.md § 1.3).
//!
//! Every call has a time budget of its own, enforced here: zbus applies a
//! connection's method timeout only to some call paths (not to
//! `call_with_flags`), so each call runs on a short-lived thread and is
//! given up when its budget runs out (review 1, H4). Reads get a few
//! seconds; calls that may ask polkit for a password get minutes.
//!
//! A `Helper` is one bus connection, shared by its clones, and at most one
//! read of it is on its way at a time: while the helper hangs, further
//! reads answer "busy" at once instead of leaving a thread (and, before,
//! a connection) behind each (review 2, N10).

use std::sync::mpsc;
use std::time::{Duration, Instant};

use axross_wifi_core::profile::{Profile, Secrets};
use axross_wifi_core::text::{arg, tr};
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

/// How long after the apply the helper accepts keeping a change that
/// takes the uplink or a remote session's card (the helper's
/// `RISK_CONFIRM_AFTER_MS`, plus a margin).
pub const RISK_CONFIRM_AFTER_MS: u64 = 5_500;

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
    /// A read is on its way (its thread clears this when it returns).
    reading: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The same for the reads of a job wait: apart from the window's own
    /// polls, so that one never makes the other fail with "busy".
    waiting: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What a read says while the last one has not come back.
pub const BUSY: &str = "the helper has not answered the last question yet";

/// What an error from the connection starts with (its text is the system's, shown as it is).
pub const HELPER_PREFIX: &str = "the helper: ";

/// An error of this module as the window and the command line say it: the two fixed ones and the
/// connection's own error get a sentence of the language in use; the helper's own words
/// (a refusal, a failed job) stay as the helper wrote them.
pub fn localize(e: &str) -> String {
    if e == NOT_RUNNING {
        tr("client.helper.not_running", &[]).text
    } else if e == BUSY {
        tr("client.helper.busy", &[]).text
    } else if e.starts_with("AccessDenied: not authorized") || e.starts_with("AccessDenied: polkit") {
        // over SSH, or without a polkit agent, nobody can be asked for the password
        tr("client.helper.denied", &[("detail", arg(e))]).text
    } else if let Some(d) = e.strip_prefix(HELPER_PREFIX) {
        tr("client.helper.error", &[("detail", arg(d))]).text
    } else {
        e.to_string()
    }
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
        other => format!("{HELPER_PREFIX}{other}"),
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
        Err(_) => Err(tr("client.helper.timeout", &[("what", arg(what)), ("seconds", arg(budget.as_secs()))]).text),
    }
}

/// [`timed`], but only one at a time per `flag`: while an earlier call has
/// not returned (it may hang longer than its budget), the next one is
/// refused at once with [`BUSY`] instead of starting another thread.
pub fn one_at_a_time<R: Send + 'static>(
    flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    budget: Duration,
    what: &str,
    f: impl FnOnce() -> Result<R, String> + Send + 'static,
) -> Result<R, String> {
    use std::sync::atomic::Ordering;
    if flag.swap(true, Ordering::AcqRel) {
        return Err(BUSY.into());
    }
    let done = flag.clone();
    timed(budget, what, move || {
        let r = f();
        done.store(false, Ordering::Release);
        r
    })
}

impl Helper {
    pub fn connect() -> Result<Helper, String> {
        let conn = timed(READ_BUDGET, "the system bus", || {
            zbus::blocking::connection::Builder::system()
                .map(|b| b.method_timeout(AUTH_BUDGET))
                .and_then(|b| b.build())
                .map_err(|e| tr("client.helper.system_bus", &[("detail", arg(e))]).text)
        })?;
        Ok(Helper { conn, reading: Default::default(), waiting: Default::default() })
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
        self.read_with(&self.reading, method, body)
    }

    fn read_with<B, R>(
        &self,
        flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        method: &'static str,
        body: B,
    ) -> Result<R, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType + Send + 'static,
        R: DeserializeOwned + zbus::zvariant::Type + Send + 'static,
    {
        let conn = self.conn.clone();
        one_at_a_time(flag, READ_BUDGET, method, move || {
            let p = Proxy::new(&conn, BUS_NAME, OBJECT_PATH, INTERFACE).map_err(err)?;
            let r: zbus::Result<Option<R>> = p.call_with_flags(method, MethodFlags::NoAutoStart.into(), &body);
            match r {
                Ok(Some(v)) => Ok(v),
                Ok(None) => Err(tr("client.helper.no_answer", &[]).text),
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
        let s: String = self.retry_busy(|h| h.read_with(&h.waiting, "ScanResult", (job,)))?;
        serde_json::from_str(&s).map_err(|e| format!("scan: {e}"))
    }

    /// A read of a job's own, tried again while an earlier one of it is
    /// still out (a few seconds at most), never failed for "busy".
    fn retry_busy<R>(&self, f: impl Fn(&Helper) -> Result<R, String>) -> Result<R, String> {
        for _ in 0..50 {
            match f(self) {
                Err(e) if e == BUSY => std::thread::sleep(Duration::from_millis(200)),
                r => return r,
            }
        }
        f(self)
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
            let s: String = self.retry_busy(|h| h.read_with(&h.waiting, "Status", ()))?;
            let st: serde_json::Value = serde_json::from_str(&s).map_err(|e| format!("status: {e}"))?;
            if let Some(j) = job_of(&st, job)
                && j.finished()
            {
                return Ok(j);
            }
            if start.elapsed() > budget {
                return Err(
                    tr("client.helper.job_running", &[("job", arg(job)), ("seconds", arg(budget.as_secs()))]).text
                );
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
    /// Review 2 (N10): a hung read holds one thread, not one per poll.
    #[test]
    fn a_refusal_says_to_use_sudo() {
        for e in ["AccessDenied: not authorized for io.github.c0decave.axross-wifi.apply", "AccessDenied: polkit: x"] {
            let said = super::localize(e);
            assert!(said.contains("sudo axross-wifi") && said.contains("SSH") && said.contains(e), "{said}");
        }
        assert_eq!(super::localize("AccessDenied: only root starts it"), "AccessDenied: only root starts it");
    }

    #[test]
    fn one_read_at_a_time() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let started = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s = started.clone();
        let r: Result<(), String> = super::one_at_a_time(&flag, Duration::from_millis(50), "Status", move || {
            s.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = rx.recv();
            Ok(())
        });
        assert!(r.unwrap_err().contains("did not answer"));
        for _ in 0..5 {
            let s = started.clone();
            let r: Result<(), String> = super::one_at_a_time(&flag, Duration::from_millis(50), "Status", move || {
                s.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            });
            assert_eq!(r.unwrap_err(), super::BUSY);
        }
        assert_eq!(started.load(std::sync::atomic::Ordering::SeqCst), 1, "no new thread while one hangs");
        tx.send(()).unwrap();
        for _ in 0..100 {
            if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let r: Result<u8, String> = super::one_at_a_time(&flag, Duration::from_secs(1), "Status", || Ok(7));
        assert_eq!(r, Ok(7), "free again once the hung call came back");
    }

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
