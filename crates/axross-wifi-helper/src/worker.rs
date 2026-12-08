//! The worker thread: owns the executor, takes commands from the D-Bus
//! service (or the test entry), keeps the shared snapshot the service
//! answers `Status` from. D-Bus handlers never wait for it: they queue a
//! command and return a job number.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axross_wifi_core::plan::{self, ChannelLoad, Plan};
use axross_wifi_core::profile::ChannelSel;
use axross_wifi_core::profile::{Profile, Secrets};
use serde::Serialize;

use crate::exec::Executor;
use crate::log::Log;
use crate::system::System;

pub const AUTOSTART_DIR: &str = "/var/lib/axross-wifi";
pub const AUTOSTART_PROFILE: &str = "/var/lib/axross-wifi/autostart.toml";
pub const AUTOSTART_SECRETS: &str = "/var/lib/axross-wifi/autostart.secrets.toml";
pub const AUTOSTART_UNIT: &str = "axross-wifi-autostart.service";

pub enum Cmd {
    Apply {
        job: u64,
        profile: Box<Profile>,
        secrets: Secrets,
        uid: u32,
        confirm: bool,
    },
    Stop {
        job: u64,
    },
    Confirm {
        job: u64,
        id: String,
        uid: u32,
    },
    Scan {
        job: u64,
        phy: String,
        show: bool,
    },
    Autostart {
        job: u64,
        profile: Option<(Box<Profile>, Secrets)>,
    },
    StartAutostart {
        job: u64,
    },
    /// Tear down and end (SIGTERM).
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Job {
    pub id: u64,
    pub what: String,
    pub state: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

#[derive(Default)]
pub struct Snapshot {
    pub status: serde_json::Value,
    pub jobs: BTreeMap<u64, Job>,
}

pub struct Shared {
    pub tx: Mutex<Sender<Cmd>>,
    pub snapshot: Mutex<Snapshot>,
    pub log: Arc<Mutex<Log>>,
    pub next_job: AtomicU64,
    /// Set when the worker has nothing running and saw no command for a
    /// while: a D-Bus-activated helper may end.
    pub idle: std::sync::atomic::AtomicBool,
}

impl Shared {
    pub fn new(tx: Sender<Cmd>, log: Arc<Mutex<Log>>) -> Shared {
        Shared {
            tx: Mutex::new(tx),
            snapshot: Mutex::new(Snapshot::default()),
            log,
            next_job: AtomicU64::new(1),
            idle: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Queue a job; returns its number.
    pub fn queue(&self, what: &str, make: impl FnOnce(u64) -> Cmd) -> Result<u64, String> {
        let id = self.next_job.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut s) = self.snapshot.lock() {
            s.jobs.insert(
                id,
                Job {
                    id,
                    what: what.into(),
                    state: "queued".into(),
                    message: String::new(),
                    confirm_id: None,
                    result: None,
                },
            );
            while s.jobs.len() > 32 {
                let first = *s.jobs.keys().next().unwrap_or(&0);
                s.jobs.remove(&first);
            }
        }
        self.tx
            .lock()
            .map_err(|_| "the worker is gone")?
            .send(make(id))
            .map_err(|_| "the worker is gone".to_string())?;
        Ok(id)
    }

    pub fn status_json(&self) -> String {
        let s = match self.snapshot.lock() {
            Ok(s) => s,
            Err(_) => return "{}".into(),
        };
        let mut v = s.status.clone();
        if !v.is_object() {
            v = serde_json::json!({});
        }
        v["version"] = serde_json::json!(env!("CARGO_PKG_VERSION"));
        v["jobs"] = serde_json::to_value(s.jobs.values().collect::<Vec<_>>()).unwrap_or_default();
        v.to_string()
    }
}

fn set_job(
    shared: &Shared,
    id: u64,
    state: &str,
    message: &str,
    confirm_id: Option<String>,
    result: Option<serde_json::Value>,
) {
    if let Ok(mut s) = shared.snapshot.lock()
        && let Some(j) = s.jobs.get_mut(&id)
    {
        j.state = state.into();
        j.message = message.into();
        j.confirm_id = confirm_id;
        j.result = result;
    }
}

/// Plan a profile on this machine (with a survey for `channel = "auto"`).
pub fn make_plan<S: System>(ex: &mut Executor<S>, profile: &Profile, secrets: &Secrets) -> Result<Plan, String> {
    let caps = ex.sys.caps()?;
    let host = ex.sys.host(&caps)?;
    let mut survey: Vec<ChannelLoad> = Vec::new();
    for r in profile.radios.iter().filter(|r| r.channel == ChannelSel::Auto) {
        let used = profile.networks.iter().any(|n| n.enabled && n.radio == r.id && n.serves());
        if !used {
            continue;
        }
        if let Ok(phy) = plan::match_radio(r, &caps) {
            // a radio we already run uses its channel; only a free one is surveyed
            let running = ex.plan().is_some_and(|p| p.radios.iter().any(|x| x.phy == phy.index));
            if !running && let Ok(s) = ex.sys.survey(phy.index, false) {
                survey.extend(s.channels);
            }
        }
    }
    Ok(plan::plan(profile, Some(secrets), &caps, &host, &survey))
}

fn handle<S: System>(
    ex: &mut Executor<S>,
    shared: &Shared,
    cmd: Cmd,
    managers: &dyn Fn(bool) -> Result<(), String>,
) -> bool {
    match cmd {
        Cmd::Apply { job, profile, secrets, uid, confirm } => {
            set_job(shared, job, "running", "", None, None);
            let r = make_plan(ex, &profile, &secrets).and_then(|p| ex.apply(p, uid, confirm));
            match r {
                Ok(c) => set_job(shared, job, "done", "applied", c, None),
                Err(e) => set_job(shared, job, "failed", &e, None, None),
            }
        }
        Cmd::Stop { job } => {
            set_job(shared, job, "running", "", None, None);
            ex.stop_all();
            set_job(shared, job, "done", "stopped", None, None);
        }
        Cmd::Confirm { job, id, uid } => match ex.confirm(&id, uid) {
            Ok(()) => set_job(shared, job, "done", "confirmed", None, None),
            Err(e) => set_job(shared, job, "failed", &e, None, None),
        },
        Cmd::Scan { job, phy, show } => {
            set_job(shared, job, "running", "", None, None);
            let r = ex.sys.caps().and_then(|caps| {
                let p = caps.phys.iter().find(|p| p.name == phy).ok_or_else(|| format!("no radio {phy}"))?;
                let s = ex.sys.survey(p.index, show)?;
                let rec: Vec<(String, u32)> =
                    s.recommend(p).into_iter().map(|(b, n)| (b.label().to_string(), n)).collect();
                Ok(serde_json::json!({"survey": s, "recommended": rec}))
            });
            match r {
                Ok(v) => set_job(shared, job, "done", "scanned", None, Some(v)),
                Err(e) => set_job(shared, job, "failed", &e, None, None),
            }
        }
        Cmd::Autostart { job, profile } => {
            set_job(shared, job, "running", "", None, None);
            let r = match profile {
                Some((p, s)) => ex
                    .sys
                    .make_dir(AUTOSTART_DIR)
                    .and_then(|_| ex.sys.write_file(AUTOSTART_PROFILE, &p.to_toml(), 0o600))
                    .and_then(|_| ex.sys.write_file(AUTOSTART_SECRETS, &s.to_toml(), 0o600))
                    .and_then(|_| managers(true)),
                None => ex
                    .sys
                    .remove_file(AUTOSTART_PROFILE)
                    .and_then(|_| ex.sys.remove_file(AUTOSTART_SECRETS))
                    .and_then(|_| managers(false)),
            };
            match r {
                Ok(()) => set_job(shared, job, "done", "autostart updated", None, None),
                Err(e) => set_job(shared, job, "failed", &e, None, None),
            }
        }
        Cmd::StartAutostart { job } => {
            set_job(shared, job, "running", "", None, None);
            let r = (|| {
                let p = ex.sys.read_file(AUTOSTART_PROFILE)?.ok_or("no autostart profile")?;
                let s = ex.sys.read_file(AUTOSTART_SECRETS)?.unwrap_or_default();
                let profile = Profile::from_toml(&p)?;
                let secrets = Secrets::from_toml(&s)?;
                let plan = make_plan(ex, &profile, &secrets)?;
                ex.apply(plan, 0, false)
            })();
            match r {
                Ok(_) => set_job(shared, job, "done", "autostart profile applied", None, None),
                Err(e) => set_job(shared, job, "failed", &e, None, None),
            }
        }
        Cmd::Shutdown => {
            ex.stop_all();
            return false;
        }
    }
    true
}

/// The worker loop. Returns when told to shut down or when idle for
/// `idle_exit` (nothing running, no command).
pub fn run<S: System>(
    mut ex: Executor<S>,
    shared: Arc<Shared>,
    rx: Receiver<Cmd>,
    idle_exit: Option<Duration>,
    managers: &dyn Fn(bool) -> Result<(), String>,
) {
    let mut idle_ms: u64 = 0;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(cmd) => {
                idle_ms = 0;
                if !handle(&mut ex, &shared, cmd, managers) {
                    update(&mut ex, &shared);
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => idle_ms += 250,
            Err(RecvTimeoutError::Disconnected) => {
                ex.stop_all();
                return;
            }
        }
        ex.tick();
        update(&mut ex, &shared);
        if let Some(limit) = idle_exit
            && ex.profile().is_none()
            && idle_ms >= limit.as_millis() as u64
        {
            shared.idle.store(true, Ordering::SeqCst);
            return;
        }
    }
}

fn update<S: System>(ex: &mut Executor<S>, shared: &Shared) {
    let v = ex.status_value();
    if let Ok(mut s) = shared.snapshot.lock() {
        s.status = v;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeSystem;
    use axross_wifi_core::fixtures;

    #[test]
    fn jobs_and_shutdown() {
        let log = Arc::new(Mutex::new(Log::new(false)));
        let mut fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
        fake.caps.phys.truncate(3);
        let ex = Executor::new(fake, log.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Arc::new(Shared::new(tx, log));
        let mut secrets = fixtures::secrets();
        secrets.0.insert("lab-sae".into(), "lab sae password".into());
        let profile = Profile::from_toml(fixtures::PROFILE).unwrap();
        let j = shared
            .queue("apply", |job| Cmd::Apply { job, profile: Box::new(profile), secrets, uid: 1000, confirm: true })
            .unwrap();
        let s2 = shared.clone();
        let t = std::thread::spawn(move || run(ex, s2, rx, None, &|_| Ok(())));
        let mut confirm = None;
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(20));
            let snap = shared.snapshot.lock().unwrap();
            if let Some(job) = snap.jobs.get(&j)
                && job.state != "queued"
                && job.state != "running"
            {
                assert_eq!(job.state, "done", "{}", job.message);
                confirm = job.confirm_id.clone();
                break;
            }
        }
        let id = confirm.expect("a confirmation id");
        let status: serde_json::Value = serde_json::from_str(&shared.status_json()).unwrap();
        assert_eq!(status["profile"], "lab");
        assert_eq!(status["pending_confirmation"]["id"], id.as_str());
        assert!(!shared.status_json().contains("passphrase"), "no secrets in the status");
        // a different user cannot confirm
        let c = shared.queue("confirm", |job| Cmd::Confirm { job, id: id.clone(), uid: 1001 }).unwrap();
        shared.queue("shutdown", |_| Cmd::Shutdown).unwrap();
        t.join().unwrap();
        let snap = shared.snapshot.lock().unwrap();
        assert_eq!(snap.jobs[&c].state, "failed");
        assert!(snap.status["profile"].is_null(), "shut down: nothing runs");
    }
}
