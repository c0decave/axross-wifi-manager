//! The worker thread owns the executor and takes commands from the D-Bus
//! service (or the test entry); it keeps the shared snapshot `Status` is
//! answered from. D-Bus handlers never wait for it: they queue a command
//! and return a job number.
//!
//! Three queues (review 1, H3):
//! - **urgent** (confirm, revert, stop, shutdown): taken before anything
//!   else, so a keep-or-revert answer is never stuck behind other work;
//! - **work** (apply, autostart): bounded; a full queue says "busy";
//! - **scans**: a thread of their own with their own netlink sockets, so a
//!   survey never delays the executor; at most one per caller and per
//!   radio, a few in all, rate limited per caller.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axross_wifi_core::plan::{self, ChannelLoad, Plan};
use axross_wifi_core::profile::{ChannelSel, Profile, Secrets};
use serde::Serialize;

use crate::exec::Executor;
use crate::log::Log;
use crate::system::System;

pub const AUTOSTART_DIR: &str = "/var/lib/axross-wifi";
pub const AUTOSTART_PROFILE: &str = "/var/lib/axross-wifi/autostart.toml";
pub const AUTOSTART_SECRETS: &str = "/var/lib/axross-wifi/autostart.secrets.toml";
pub const AUTOSTART_UNIT: &str = "axross-wifi-autostart.service";

/// Kept while the confirmed state is the boot profile: `up SECONDS` since the boot, rewritten
/// every few seconds; `restart SECONDS` is what a helper that systemd restarts leaves for its
/// successor. A helper brings the profile up again only if the mark is fresh and it was started
/// by the service's own restart (systemd after a crash, or the handover): never because some
/// later D-Bus call started it. `/run` is empty after a boot, where the autostart unit does it.
pub const BOOT_UP: &str = "/run/axross-wifi/boot-up";
/// When the boot profile was restored (seconds since the boot, one per line).
pub const RESTORES: &str = "/run/axross-wifi/restores";
/// A mark older than this is not believed.
const FRESH_SECS: u64 = 30;
const HEARTBEAT_SECS: u64 = 5;
/// At most so many restores in [`RESTORE_WINDOW_SECS`]; then the profile stays down.
const MAX_RESTORES: usize = 3;
const RESTORE_WINDOW_SECS: u64 = 600;
/// A restore waits this long, so that a `down` given right after a crash comes first.
pub const RESTORE_DELAY: Duration = Duration::from_secs(5);
/// Queued work at most (apply, autostart).
pub const WORK_QUEUE: usize = 8;
/// Scans queued or running at most, in all.
pub const SCAN_QUEUE: usize = 4;
/// Between two scans of one caller at least.
pub const SCAN_INTERVAL: Duration = Duration::from_secs(10);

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
    Revert {
        job: u64,
        id: String,
        uid: u32,
    },
    Autostart {
        job: u64,
        profile: Option<(Box<Profile>, Secrets)>,
    },
    StartAutostart {
        job: u64,
    },
    /// The helper started and found [`BOOT_UP`].
    Restore {
        job: u64,
    },
    /// Tear down and end (SIGTERM).
    Shutdown,
}

impl Cmd {
    fn urgent(&self) -> bool {
        matches!(self, Cmd::Stop { .. } | Cmd::Confirm { .. } | Cmd::Revert { .. } | Cmd::Shutdown)
    }
}

pub struct ScanCmd {
    pub job: u64,
    pub uid: u32,
    pub phy: String,
    pub show: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Job {
    pub id: u64,
    pub what: String,
    pub state: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_id: Option<String>,
}

#[derive(Default)]
pub struct Snapshot {
    pub status: serde_json::Value,
    pub jobs: BTreeMap<u64, Job>,
    /// Scan results, only for the caller who asked (job -> uid, result),
    /// given out once (`ScanResult`).
    pub scans: BTreeMap<u64, (u32, serde_json::Value)>,
    /// Scans queued or running: (uid, phy).
    pub scans_running: Vec<(u64, u32, String)>,
    pub last_scan: BTreeMap<u32, Instant>,
    /// The phys the running plan owns (a scan may make an interface there).
    pub owned_phys: Vec<u32>,
    /// Phys running an AP, mesh or IBSS of ours: not scanned.
    pub beaconing_phys: Vec<u32>,
    /// Phys an apply is taking right now: not scanned either.
    pub applying_phys: Vec<u32>,
}

pub struct Shared {
    urgent: Mutex<Sender<Cmd>>,
    work: Mutex<SyncSender<Cmd>>,
    scan: Mutex<Option<SyncSender<ScanCmd>>>,
    pub snapshot: Mutex<Snapshot>,
    pub log: Arc<Mutex<Log>>,
    pub next_job: AtomicU64,
    /// `Stop` calls that have arrived and are not decided (polkit may ask): no restore meanwhile.
    stops: AtomicU64,
    restore_delay: Mutex<Duration>,
}

/// Holds a restore back while a stop is being decided.
pub struct StopHold<'a>(&'a Shared);

impl Drop for StopHold<'_> {
    fn drop(&mut self) {
        self.0.stops.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Queues {
    pub urgent: Receiver<Cmd>,
    pub work: Receiver<Cmd>,
}

impl Shared {
    pub fn new(log: Arc<Mutex<Log>>) -> (Shared, Queues) {
        let (ut, ur) = std::sync::mpsc::channel();
        let (wt, wr) = std::sync::mpsc::sync_channel(WORK_QUEUE);
        let s = Shared {
            urgent: Mutex::new(ut),
            work: Mutex::new(wt),
            scan: Mutex::new(None),
            snapshot: Mutex::new(Snapshot::default()),
            log,
            next_job: AtomicU64::new(1),
            stops: AtomicU64::new(0),
            restore_delay: Mutex::new(RESTORE_DELAY),
        };
        (s, Queues { urgent: ur, work: wr })
    }

    pub fn hold_restore(&self) -> StopHold<'_> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        StopHold(self)
    }

    /// A sender the signal handler can use (urgent).
    pub fn urgent_sender(&self) -> Option<Sender<Cmd>> {
        self.urgent.lock().ok().map(|s| s.clone())
    }

    fn new_job(&self, what: &str) -> u64 {
        let id = self.next_job.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut s) = self.snapshot.lock() {
            s.jobs.insert(
                id,
                Job { id, what: what.into(), state: "queued".into(), message: String::new(), confirm_id: None },
            );
            while s.jobs.len() > 32 {
                let first = *s.jobs.keys().next().unwrap_or(&0);
                s.jobs.remove(&first);
            }
        }
        id
    }

    fn drop_job(&self, id: u64) {
        if let Ok(mut s) = self.snapshot.lock() {
            s.jobs.remove(&id);
        }
    }

    /// Queue a command; returns its job number ("busy" when the work queue
    /// is full).
    pub fn queue(&self, what: &str, make: impl FnOnce(u64) -> Cmd) -> Result<u64, String> {
        let id = self.new_job(what);
        let cmd = make(id);
        let r = if cmd.urgent() {
            self.urgent
                .lock()
                .map_err(|_| "the worker is gone".to_string())?
                .send(cmd)
                .map_err(|_| "the worker is gone".to_string())
        } else {
            match self.work.lock().map_err(|_| "the worker is gone".to_string())?.try_send(cmd) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => Err("busy: too much work queued; try again".to_string()),
                Err(TrySendError::Disconnected(_)) => Err("the worker is gone".to_string()),
            }
        };
        if r.is_err() {
            self.drop_job(id);
        }
        r.map(|_| id)
    }

    pub fn set_scanner(&self, tx: SyncSender<ScanCmd>) {
        if let Ok(mut s) = self.scan.lock() {
            *s = Some(tx);
        }
    }

    /// Queue a scan, within the limits (one per caller and radio, a few in
    /// all, one per caller every 10 s).
    pub fn queue_scan(&self, uid: u32, phy: String, show: bool) -> Result<u64, String> {
        {
            let mut s = self.snapshot.lock().map_err(|_| "the worker is gone".to_string())?;
            if s.scans_running.iter().any(|(_, u, p)| *u == uid || *p == phy) {
                return Err("busy: a scan of yours or of this radio runs".into());
            }
            if s.scans_running.len() >= SCAN_QUEUE {
                return Err("busy: too many scans; try again".into());
            }
            if uid != 0 && s.last_scan.get(&uid).is_some_and(|t| t.elapsed() < SCAN_INTERVAL) {
                return Err(format!("busy: one scan every {} s", SCAN_INTERVAL.as_secs()));
            }
            s.last_scan.insert(uid, Instant::now());
        }
        let id = self.new_job("scan");
        let tx = self.scan.lock().ok().and_then(|s| s.clone()).ok_or("scans are not available")?;
        if let Ok(mut s) = self.snapshot.lock() {
            s.scans_running.push((id, uid, phy.clone()));
        }
        match tx.try_send(ScanCmd { job: id, uid, phy, show }) {
            Ok(()) => Ok(id),
            Err(_) => {
                if let Ok(mut s) = self.snapshot.lock() {
                    s.scans_running.retain(|x| x.0 != id);
                }
                self.drop_job(id);
                Err("busy: too many scans; try again".into())
            }
        }
    }

    /// A scan's result, once, for the caller who asked.
    pub fn take_scan(&self, job: u64, uid: u32) -> Result<String, String> {
        let mut s = self.snapshot.lock().map_err(|_| "the worker is gone".to_string())?;
        match s.scans.get(&job) {
            Some((owner, _)) if *owner != uid && uid != 0 => Err("not your scan".into()),
            Some(_) => Ok(s.scans.remove(&job).map(|(_, v)| v.to_string()).unwrap_or_default()),
            None => Err(format!("no result for job {job} (not finished, or already read)")),
        }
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

fn set_job(shared: &Shared, id: u64, state: &str, message: &str, confirm_id: Option<String>) {
    if let Ok(mut s) = shared.snapshot.lock()
        && let Some(j) = s.jobs.get_mut(&id)
    {
        j.state = state.into();
        j.message = message.into();
        j.confirm_id = confirm_id;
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
            // a radio we already run keeps its channel; a free one is
            // surveyed through an interface that is up (nothing is made on
            // a card that is not ours yet)
            let running = ex.plan().is_some_and(|p| p.radios.iter().any(|x| x.phy == phy.index));
            if !running && let Ok(s) = ex.sys.survey(phy.index, false, false) {
                survey.extend(s.channels);
            }
        }
    }
    Ok(plan::plan(profile, Some(secrets), &caps, &host, &survey))
}

/// What the worker knows about the boot profile.
pub struct Boot<'a> {
    /// The mark of the stored profile.
    stored: Option<u64>,
    /// [`BOOT_UP`] was written for it.
    up: bool,
    /// When it was last written.
    beat: u64,
    /// Whether the stop under way is the first half of a restart.
    restarting: &'a dyn Fn() -> bool,
}

fn tag_of(profile: &Profile, secrets: &Secrets) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    // (where the nodes sit on the window's canvas is not part of what runs)
    let mut p = profile.clone();
    p.layout.clear();
    p.to_toml().hash(&mut h);
    secrets.to_toml().hash(&mut h);
    h.finish()
}

fn stored_boot<S: System>(ex: &mut Executor<S>) -> Result<(Profile, Secrets), String> {
    let p = ex.sys.read_file(AUTOSTART_PROFILE)?.ok_or("no autostart profile")?;
    let s = ex.sys.read_file(AUTOSTART_SECRETS)?.unwrap_or_default();
    Ok((Profile::from_toml(&p)?, Secrets::from_toml(&s)?))
}

impl<'a> Boot<'a> {
    pub fn new<S: System>(ex: &mut Executor<S>, restarting: &'a dyn Fn() -> bool) -> Boot<'a> {
        let stored = stored_boot(ex).ok().map(|(p, s)| tag_of(&p, &s));
        Boot { stored, up: false, beat: 0, restarting }
    }

    /// Write or remove the mark when the confirmed state starts or stops being the boot profile,
    /// and keep it fresh. Nothing while there is nothing to say: a mark left by the helper before
    /// this one is [`Boot::take_marker`]'s.
    fn sync<S: System>(&mut self, ex: &mut Executor<S>) {
        let up = self.stored.is_some() && ex.confirmed_tag() == self.stored;
        if !up {
            if self.up {
                self.forget(ex);
            }
            return;
        }
        let Some(now) = ex.sys.boot_secs() else { return };
        if !self.up || now.saturating_sub(self.beat) >= HEARTBEAT_SECS {
            self.up = ex.sys.write_file(BOOT_UP, &format!("up {now}"), 0o600).is_ok();
            self.beat = now;
        }
    }

    fn forget<S: System>(&mut self, ex: &mut Executor<S>) {
        self.up = false;
        let _ = ex.sys.remove_file(BOOT_UP);
    }

    /// At the start, once: whether the profile is to be restored. The mark is removed in any
    /// case, so a crash before the restore is done is not tried again. In doubt: no.
    fn take_marker<S: System>(&mut self, ex: &mut Executor<S>, auto_restarted: bool) -> bool {
        let Ok(Some(mark)) = ex.sys.read_file(BOOT_UP) else { return false };
        self.forget(ex);
        let now = ex.sys.boot_secs();
        let mut words = mark.split_whitespace();
        let kind = words.next().unwrap_or_default();
        let at: Option<u64> = words.next().and_then(|w| w.parse().ok());
        let fresh = matches!((now, at), (Some(now), Some(at)) if now >= at && now - at <= FRESH_SECS);
        if !fresh || !(kind == "restart" || (kind == "up" && auto_restarted)) {
            ex.log_line("the boot profile ran before, but this start is not the service's own restart: left down");
            return false;
        }
        true
    }
}

/// Count this restore; an error once there were too many (a helper that keeps crashing must
/// not take the cards again and again).
fn count_restore<S: System>(ex: &mut Executor<S>) -> Result<(), String> {
    let now = ex.sys.boot_secs().ok_or("the time since the boot is unknown")?;
    let mut times: Vec<u64> = ex
        .sys
        .read_file(RESTORES)?
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .filter(|t| now.saturating_sub(*t) < RESTORE_WINDOW_SECS)
        .collect();
    if times.len() >= MAX_RESTORES {
        return Err(format!(
            "the helper was restarted {MAX_RESTORES} times within {} minutes: the boot profile stays down, everything is \
             undone. See `journalctl -u axross-wifi-helper`, then bring it up with `axross-wifi up`",
            RESTORE_WINDOW_SECS / 60
        ));
    }
    times.push(now);
    let text: String = times.iter().map(|t| format!("{t}\n")).collect();
    ex.sys.write_file(RESTORES, &text, 0o600)
}

/// The boot profile again, after the helper was restarted. Never over a card that carries a
/// remote session now: that connection works, and the restore would cut it.
fn restore<S: System>(ex: &mut Executor<S>) -> Result<(), String> {
    let (profile, secrets) = stored_boot(ex)?;
    let plan = make_plan(ex, &profile, &secrets)?;
    let caps = ex.sys.caps()?;
    let sessions = ex.sys.host(&caps)?.session_ifaces;
    let carries = plan
        .radios
        .iter()
        .flat_map(|r| r.takeovers.iter().map(|t| &t.ifname).chain(r.park.iter()))
        .find(|n| sessions.contains(*n));
    if let Some(card) = carries {
        return Err(format!(
            "{card} carries a remote session now: the boot profile is left down (bring it up with `axross-wifi up`)"
        ));
    }
    ex.set_tag(tag_of(&profile, &secrets));
    ex.apply_unattended(plan).map(|_| ())
}

fn handle<S: System>(
    ex: &mut Executor<S>,
    shared: &Shared,
    cmd: Cmd,
    managers: &dyn Fn(bool) -> Result<(), String>,
    boot: &mut Boot,
) -> bool {
    match cmd {
        Cmd::Apply { job, profile, secrets, uid, confirm } => {
            set_job(shared, job, "running", "", None);
            ex.set_tag(tag_of(&profile, &secrets));
            // the radios this apply takes are off limits for scans while it
            // runs (a scan could take one off its channel mid-apply)
            let r = make_plan(ex, &profile, &secrets).and_then(|p| {
                if let Ok(mut s) = shared.snapshot.lock() {
                    s.applying_phys = p.radios.iter().map(|r| r.phy).collect();
                }
                let r = ex.apply(p, uid, confirm);
                if let Ok(mut s) = shared.snapshot.lock() {
                    s.applying_phys.clear();
                }
                r
            });
            match r {
                Ok(c) => set_job(shared, job, "done", "applied", c),
                Err(e) => set_job(shared, job, "failed", &e, None),
            }
        }
        Cmd::Stop { job } => {
            set_job(shared, job, "running", "", None);
            // the user takes it down: nothing brings it back before the next boot
            boot.forget(ex);
            ex.stop_all();
            set_job(shared, job, "done", "stopped", None);
        }
        Cmd::Confirm { job, id, uid } => match ex.confirm(&id, uid) {
            Ok(()) => set_job(shared, job, "done", "confirmed", None),
            Err(e) => set_job(shared, job, "failed", &e, None),
        },
        Cmd::Revert { job, id, uid } => match ex.revert_now(&id, uid) {
            Ok(()) => set_job(shared, job, "done", "reverted", None),
            Err(e) => set_job(shared, job, "failed", &e, None),
        },
        Cmd::Autostart { job, profile } => {
            set_job(shared, job, "running", "", None);
            let tag = profile.as_ref().map(|(p, s)| tag_of(p, s));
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
                Ok(()) => {
                    boot.stored = tag;
                    if tag.is_none() {
                        boot.forget(ex);
                    }
                    set_job(shared, job, "done", "autostart updated", None)
                }
                Err(e) => set_job(shared, job, "failed", &e, None),
            }
        }
        Cmd::StartAutostart { job } => {
            set_job(shared, job, "running", "", None);
            let r = (|| {
                let (profile, secrets) = stored_boot(ex)?;
                let plan = make_plan(ex, &profile, &secrets)?;
                boot.stored = Some(tag_of(&profile, &secrets));
                ex.set_tag(tag_of(&profile, &secrets));
                // at boot nobody can confirm: the stored profile takes what
                // it explicitly allows (docs/DESIGN.md § 7.3)
                ex.apply_unattended(plan)
            })();
            match r {
                Ok(_) => set_job(shared, job, "done", "autostart profile applied", None),
                Err(e) => set_job(shared, job, "failed", &e, None),
            }
        }
        Cmd::Restore { job } => {
            if ex.profile().is_none() {
                set_job(shared, job, "running", "", None);
                ex.log_line("the helper was restarted: bringing the boot profile up again");
                match count_restore(ex).and_then(|_| restore(ex)) {
                    Ok(()) => set_job(shared, job, "done", "boot profile restored", None),
                    Err(e) => {
                        ex.log_line(&format!("the boot profile was not restored: {e}"));
                        set_job(shared, job, "failed", &e, None)
                    }
                }
            } else {
                set_job(shared, job, "done", "nothing to restore", None);
            }
        }
        Cmd::Shutdown => {
            // a restart hands the profile over to the next helper; a stop takes it down
            let hand_over = boot.up && (boot.restarting)();
            boot.forget(ex);
            ex.stop_all();
            // (written after the tear-down, which may take long: the successor wants it fresh)
            if hand_over && let Some(now) = ex.sys.boot_secs() {
                let _ = ex.sys.write_file(BOOT_UP, &format!("restart {now}"), 0o600);
            }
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
    q: Queues,
    idle_exit: Option<Duration>,
    managers: &dyn Fn(bool) -> Result<(), String>,
    restarting: &dyn Fn() -> bool,
    auto_restarted: bool,
) {
    let mut boot = Boot::new(&mut ex, restarting);
    let delay = shared.restore_delay.lock().map(|d| *d).unwrap_or(RESTORE_DELAY);
    let mut restore_at = boot.take_marker(&mut ex, auto_restarted).then(|| Instant::now() + delay);
    let mut idle_ms: u64 = 0;
    loop {
        // urgent first, always
        let cmd = match q.urgent.try_recv() {
            Ok(c) => Some(c),
            Err(TryRecvError::Disconnected) => {
                ex.stop_all();
                return;
            }
            Err(TryRecvError::Empty) => match q.work.recv_timeout(Duration::from_millis(100)) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => {
                    ex.stop_all();
                    return;
                }
            },
        };
        match cmd {
            Some(c) => {
                if matches!(c, Cmd::Stop { .. }) {
                    restore_at = None;
                }
                idle_ms = 0;
                if !handle(&mut ex, &shared, c, managers, &mut boot) {
                    update(&mut ex, &shared);
                    return;
                }
            }
            None => idle_ms += 100,
        }
        // an urgent answer that came in meanwhile counts before the deadline
        while let Ok(c) = q.urgent.try_recv() {
            if matches!(c, Cmd::Stop { .. }) {
                restore_at = None;
            }
            if !handle(&mut ex, &shared, c, managers, &mut boot) {
                update(&mut ex, &shared);
                return;
            }
        }
        if restore_at.is_some_and(|t| Instant::now() >= t) {
            // (read before the queue is emptied: a stop is queued before its hold ends)
            let held = shared.stops.load(Ordering::SeqCst) > 0;
            while let Ok(c) = q.urgent.try_recv() {
                if matches!(c, Cmd::Stop { .. }) {
                    restore_at = None;
                }
                if !handle(&mut ex, &shared, c, managers, &mut boot) {
                    update(&mut ex, &shared);
                    return;
                }
            }
            if !held && restore_at.take().is_some() {
                let job = shared.new_job("restore");
                handle(&mut ex, &shared, Cmd::Restore { job }, managers, &mut boot);
            }
        }
        ex.tick();
        boot.sync(&mut ex);
        update(&mut ex, &shared);
        let scanning = shared.snapshot.lock().map(|s| !s.scans_running.is_empty()).unwrap_or(false);
        if let Some(limit) = idle_exit
            && ex.profile().is_none()
            && !scanning
            && idle_ms >= limit.as_millis() as u64
        {
            return;
        }
    }
}

fn update<S: System>(ex: &mut Executor<S>, shared: &Shared) {
    let v = ex.status_value();
    let phys = ex.owned_phys();
    let beaconing = ex.beaconing_phys();
    if let Ok(mut s) = shared.snapshot.lock() {
        s.status = v;
        s.owned_phys = phys;
        s.beaconing_phys = beaconing;
    }
}

/// Whether a scan may run on a radio, and whether it may make a temporary
/// interface there: never on a radio that runs an access point, mesh or
/// IBSS of ours (a scan takes it off its channel for seconds, and anyone
/// in an active session may scan); a temporary interface only on a radio
/// of ours.
pub fn scan_access(phy: u32, name: &str, owned: &[u32], beaconing: &[u32]) -> Result<bool, String> {
    if beaconing.contains(&phy) {
        return Err(format!(
            "{name} runs an access point (or mesh, IBSS) of the running profile: a scan would take it off its channel; scan another radio, or stop the profile first"
        ));
    }
    Ok(owned.contains(&phy))
}

/// The scan thread: its own system (own netlink sockets), one scan at a
/// time.
pub fn scanner<S: System>(mut sys: S, shared: Arc<Shared>, rx: Receiver<ScanCmd>) {
    while let Ok(c) = rx.recv() {
        set_job(&shared, c.job, "running", "", None);
        let (owned, beaconing) = shared
            .snapshot
            .lock()
            .map(|s| {
                (s.owned_phys.clone(), s.beaconing_phys.iter().chain(&s.applying_phys).copied().collect::<Vec<u32>>())
            })
            .unwrap_or_default();
        let r = sys.caps().and_then(|caps| {
            let p = caps.phys.iter().find(|p| p.name == c.phy).ok_or_else(|| format!("no radio {}", c.phy))?;
            let may_create = scan_access(p.index, &p.name, &owned, &beaconing)?;
            let s = sys.survey(p.index, c.show, may_create)?;
            let rec: Vec<(String, u32)> = s.recommend(p).into_iter().map(|(b, n)| (b.label().to_string(), n)).collect();
            Ok(serde_json::json!({"survey": s, "recommended": rec}))
        });
        if let Ok(mut s) = shared.snapshot.lock() {
            s.scans_running.retain(|x| x.0 != c.job);
            if let Ok(v) = &r {
                s.scans.insert(c.job, (c.uid, v.clone()));
                while s.scans.len() > 16 {
                    let first = *s.scans.keys().next().unwrap_or(&0);
                    s.scans.remove(&first);
                }
            }
        }
        match r {
            Ok(_) => set_job(&shared, c.job, "done", "scanned", None),
            Err(e) => set_job(&shared, c.job, "failed", &e, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeSystem;
    use axross_wifi_core::fixtures;

    fn setup() -> (Arc<Shared>, Queues, Executor<FakeSystem>) {
        let log = Arc::new(Mutex::new(Log::new(false)));
        let fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
        let ex = Executor::new(fake, log.clone());
        let (shared, q) = Shared::new(log);
        (Arc::new(shared), q, ex)
    }

    fn wait_job(shared: &Shared, j: u64) -> Job {
        for _ in 0..500 {
            std::thread::sleep(Duration::from_millis(10));
            let snap = shared.snapshot.lock().unwrap();
            if let Some(job) = snap.jobs.get(&j)
                && job.state != "queued"
                && job.state != "running"
            {
                return job.clone();
            }
        }
        panic!("job {j} did not finish");
    }

    #[test]
    fn jobs_confirm_and_shutdown() {
        let (shared, q, ex) = setup();
        let mut secrets = fixtures::secrets();
        secrets.0.insert("lab-sae".into(), "lab sae password".into());
        let profile = Profile::from_toml(fixtures::PROFILE).unwrap();
        let j = shared
            .queue("apply", |job| Cmd::Apply { job, profile: Box::new(profile), secrets, uid: 1000, confirm: true })
            .unwrap();
        let s2 = shared.clone();
        let t = std::thread::spawn(move || run(ex, s2, q, None, &|_| Ok(()), &|| false, false));
        let job = wait_job(&shared, j);
        assert_eq!(job.state, "done", "{}", job.message);
        let id = job.confirm_id.expect("a confirmation id");
        // (the job is marked done before the status snapshot follows)
        let mut status: serde_json::Value = serde_json::Value::Null;
        for _ in 0..200 {
            status = serde_json::from_str(&shared.status_json()).unwrap();
            if status["profile"] == "lab" {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(status["profile"], "lab");
        assert_eq!(status["pending_confirmation"]["id"], id.as_str());
        assert!(status["confirmed"].is_null(), "not confirmed yet");
        assert!(!shared.status_json().contains("passphrase"), "no secrets in the status");
        // another user cannot confirm; the one who applied can
        let c = shared.queue("confirm", |job| Cmd::Confirm { job, id: id.clone(), uid: 1001 }).unwrap();
        assert_eq!(wait_job(&shared, c).state, "failed");
        let c = shared.queue("confirm", |job| Cmd::Confirm { job, id: id.clone(), uid: 1000 }).unwrap();
        assert_eq!(wait_job(&shared, c).state, "done");
        shared.queue("shutdown", |_| Cmd::Shutdown).unwrap();
        t.join().unwrap();
        let snap = shared.snapshot.lock().unwrap();
        assert!(snap.status["profile"].is_null(), "shut down: nothing runs");
    }

    #[test]
    fn the_work_queue_is_bounded_and_urgent_goes_first() {
        let (shared, q, _ex) = setup();
        let p = Profile::from_toml(fixtures::PROFILE).unwrap();
        for _ in 0..WORK_QUEUE {
            shared
                .queue("apply", |job| Cmd::Apply {
                    job,
                    profile: Box::new(p.clone()),
                    secrets: Secrets::default(),
                    uid: 1,
                    confirm: true,
                })
                .unwrap();
        }
        let e = shared.queue("apply", |job| Cmd::Apply {
            job,
            profile: Box::new(p.clone()),
            secrets: Secrets::default(),
            uid: 1,
            confirm: true,
        });
        assert!(e.unwrap_err().contains("busy"));
        // a confirmation still gets in, and is read first
        shared.queue("confirm", |job| Cmd::Confirm { job, id: "x".into(), uid: 1 }).unwrap();
        assert!(matches!(q.urgent.try_recv(), Ok(Cmd::Confirm { .. })));
    }

    /// Mutation (review 2): run() reads the urgent queue first, also when
    /// work is waiting.
    #[test]
    fn run_takes_urgent_commands_first() {
        let (shared, q, ex) = setup();
        let mut secrets = fixtures::secrets();
        secrets.0.insert("lab-sae".into(), "lab sae password".into());
        let profile = Profile::from_toml(fixtures::PROFILE).unwrap();
        let a = shared
            .queue("apply", |job| Cmd::Apply { job, profile: Box::new(profile), secrets, uid: 1000, confirm: false })
            .unwrap();
        let s = shared.queue("stop", |job| Cmd::Stop { job }).unwrap();
        let s2 = shared.clone();
        let t = std::thread::spawn(move || run(ex, s2, q, None, &|_| Ok(()), &|| false, false));
        assert_eq!(wait_job(&shared, s).state, "done");
        assert_eq!(wait_job(&shared, a).state, "done");
        let mut status: serde_json::Value = serde_json::Value::Null;
        for _ in 0..200 {
            status = serde_json::from_str(&shared.status_json()).unwrap();
            if !status["profile"].is_null() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(status["profile"], "lab", "the stop came first, the apply after it");
        shared.queue("shutdown", |_| Cmd::Shutdown).unwrap();
        t.join().unwrap();
    }

    /// L-d (review 2): no scan on a radio that runs our access point; a
    /// temporary interface only on our radios.
    #[test]
    fn scans_keep_off_our_access_points() {
        assert!(scan_access(1, "phy1", &[1, 2], &[1]).unwrap_err().contains("access point"));
        assert_eq!(scan_access(2, "phy2", &[1, 2], &[1]), Ok(true));
        assert_eq!(scan_access(0, "phy0", &[1, 2], &[1]), Ok(false), "not ours: no temporary interface");
    }

    #[test]
    fn scans_are_limited_and_private() {
        let (shared, _q, _ex) = setup();
        let (tx, rx) = std::sync::mpsc::sync_channel(SCAN_QUEUE);
        shared.set_scanner(tx);
        let a = shared.queue_scan(1000, "phy1".into(), true).unwrap();
        assert!(shared.queue_scan(1000, "phy2".into(), false).unwrap_err().contains("busy"), "one per caller");
        assert!(shared.queue_scan(1001, "phy1".into(), false).unwrap_err().contains("busy"), "one per radio");
        // the scan thread on the fake
        let fake = FakeSystem { caps: fixtures::caps3(), host: fixtures::host(), ..FakeSystem::default() };
        let s2 = shared.clone();
        let t = std::thread::spawn(move || scanner(fake, s2, rx));
        assert_eq!(wait_job(&shared, a).state, "done");
        // the result is not in the status, only for the caller, only once
        assert!(!shared.status_json().contains("survey"));
        assert!(shared.take_scan(a, 1001).unwrap_err().contains("not your"));
        assert!(shared.take_scan(a, 1000).unwrap().contains("survey"));
        assert!(shared.take_scan(a, 1000).is_err());
        // the same caller again within 10 s: refused
        assert!(shared.queue_scan(1000, "phy1".into(), false).unwrap_err().contains("every"));
        shared.set_scanner(std::sync::mpsc::sync_channel(1).0);
        drop(t);
    }
    /// A helper of its own on the files the one before left, driven command by command.
    fn helper(files: std::collections::BTreeMap<String, (String, u32)>) -> (Arc<Shared>, Executor<FakeSystem>) {
        let (shared, _q, mut ex) = setup();
        ex.sys.files = files;
        (shared, ex)
    }

    fn boot_profile() -> (Profile, Secrets) {
        let mut s = fixtures::secrets();
        s.0.insert("lab-sae".into(), "lab sae password".into());
        (Profile::from_toml(fixtures::PROFILE).unwrap(), s)
    }

    fn step(shared: &Shared, ex: &mut Executor<FakeSystem>, boot: &mut Boot, make: impl FnOnce(u64) -> Cmd) -> Job {
        let id = shared.new_job("test");
        // as `run` does: nothing follows a shutdown
        if handle(ex, shared, make(id), &|_| Ok(()), boot) {
            boot.sync(ex);
        }
        shared.snapshot.lock().unwrap().jobs[&id].clone()
    }

    fn enable(p: Profile, s: Secrets) -> impl FnOnce(u64) -> Cmd {
        move |job| Cmd::Autostart { job, profile: Some((Box::new(p), s)) }
    }

    fn up(p: Profile, s: Secrets) -> impl FnOnce(u64) -> Cmd {
        move |job| Cmd::Apply { job, profile: Box::new(p), secrets: s, uid: 1000, confirm: false }
    }

    type Files = std::collections::BTreeMap<String, (String, u32)>;

    const STOPS: &dyn Fn() -> bool = &|| false;
    const RESTARTS: &dyn Fn() -> bool = &|| true;

    /// A helper that ran the boot profile; returns the files it leaves. `end`: how it was
    /// stopped (`None`: killed, nothing of it runs).
    fn ran(end: Option<&dyn Fn() -> bool>, down: bool) -> Files {
        let (shared, mut ex) = helper(Default::default());
        ex.sys.boot = 100;
        let mut boot = Boot::new(&mut ex, end.unwrap_or(STOPS));
        let (p, s) = boot_profile();
        assert_eq!(step(&shared, &mut ex, &mut boot, enable(p.clone(), s.clone())).state, "done");
        let j = step(&shared, &mut ex, &mut boot, up(p, s));
        assert_eq!(j.state, "done", "{}", j.message);
        assert!(ex.sys.files.contains_key(BOOT_UP));
        if down {
            step(&shared, &mut ex, &mut boot, |job| Cmd::Stop { job });
        }
        if end.is_some() {
            step(&shared, &mut ex, &mut boot, |_| Cmd::Shutdown);
        }
        ex.sys.files.clone()
    }

    /// The next helper on these files, at `now`; returns it too.
    fn start(files: Files, now: u64, auto: bool, sessions: Vec<String>) -> (bool, Files) {
        let (shared, mut ex) = helper(files);
        ex.sys.boot = now;
        ex.sys.host.session_ifaces = sessions;
        let mut boot = Boot::new(&mut ex, STOPS);
        if boot.take_marker(&mut ex, auto) {
            step(&shared, &mut ex, &mut boot, |job| Cmd::Restore { job });
        }
        (ex.profile().is_some(), ex.sys.files.clone())
    }

    fn restored(files: Files, sessions: Vec<String>) -> bool {
        start(files, 106, true, sessions).0
    }

    #[test]
    fn the_boot_profile_comes_back_after_a_crash_or_a_restart_only() {
        assert!(start(ran(None, false), 106, true, vec![]).0, "killed, restarted by systemd");
        assert!(start(ran(Some(RESTARTS), false), 101, false, vec![]).0, "systemctl restart, needrestart");
        assert!(!start(ran(Some(STOPS), false), 101, true, vec![]).0, "systemctl stop");
        assert!(!start(ran(None, true), 106, true, vec![]).0, "taken down, then killed");
        assert!(!start(ran(Some(RESTARTS), true), 101, true, vec![]).0, "taken down, then restarted");
    }

    /// N1: stopped while it was dead (no code ran): whatever starts it later, it stays down.
    #[test]
    fn a_later_start_does_not_bring_the_profile_up() {
        let (up, files) = start(ran(None, false), 106, false, vec![]);
        assert!(!up, "started by a D-Bus call, not by systemd's restart");
        assert!(!files.contains_key(BOOT_UP), "and the mark is gone for good");
        assert!(!start(ran(None, false), 100 + FRESH_SECS + 1, true, vec![]).0, "an old mark");
        assert!(!start(ran(Some(RESTARTS), false), 3600, false, vec![]).0, "an old handover");
    }

    /// N1: the running helper keeps the mark fresh.
    #[test]
    fn the_mark_is_kept_fresh() {
        let (shared, mut ex) = helper(Default::default());
        let mut boot = Boot::new(&mut ex, STOPS);
        let (p, s) = boot_profile();
        step(&shared, &mut ex, &mut boot, enable(p.clone(), s.clone()));
        step(&shared, &mut ex, &mut boot, up(p, s));
        ex.sys.boot = 5000;
        boot.sync(&mut ex);
        assert_eq!(ex.sys.files[BOOT_UP].0, "up 5000");
    }

    /// N2: crash after crash, three restores, then it stays down.
    #[test]
    fn restores_are_limited() {
        let mut files = ran(None, false);
        let mut ups = Vec::new();
        for i in 0..6 {
            let now = 106 + i * 10;
            let (up, mut left) = start(files.clone(), now, true, vec![]);
            ups.push(up);
            // it crashed again: the mark it wrote while up (or would have)
            left.insert(BOOT_UP.into(), (format!("up {}", now + 5), 0o600));
            files = left;
        }
        assert_eq!(ups, [true, true, true, false, false, false]);
        files.insert(BOOT_UP.into(), ("up 2000".into(), 0o600));
        assert!(start(files, 2001, true, vec![]).0, "ten quiet minutes later");
    }

    /// N3: `down` right after a crash comes before the restore, also while polkit still asks.
    #[test]
    fn a_stop_under_way_holds_the_restore_back() {
        for stops in [false, true] {
            let (shared, q, ex) = setup();
            let mut ex = ex;
            ex.sys.files = ran(None, false);
            ex.sys.boot = 106;
            *shared.restore_delay.lock().unwrap() = Duration::from_millis(200);
            let hold = shared.hold_restore();
            let s2 = shared.clone();
            let t = std::thread::spawn(move || run(ex, s2, q, None, &|_| Ok(()), &|| false, true));
            std::thread::sleep(Duration::from_millis(600));
            assert!(shared.snapshot.lock().unwrap().jobs.is_empty(), "held: no restore yet");
            if stops {
                let j = shared.queue("stop", |job| Cmd::Stop { job }).unwrap();
                assert_eq!(wait_job(&shared, j).state, "done");
            }
            drop(hold);
            std::thread::sleep(Duration::from_millis(600));
            let restored = shared.snapshot.lock().unwrap().jobs.values().any(|j| j.what == "restore");
            assert_eq!(restored, !stops, "a stop cancels it; a refused one only delays it");
            shared.queue("shutdown", |_| Cmd::Shutdown).unwrap();
            t.join().unwrap();
        }
    }

    #[test]
    fn the_stop_call_holds_the_restore_before_polkit_is_asked() {
        let service = include_str!("service.rs");
        let stop = &service[service.find("async fn stop(").unwrap()..];
        assert!(stop.find("hold_restore()").unwrap() < stop.find("authorize(").unwrap());
    }

    /// N4: moving a node on the canvas is not another setup.
    #[test]
    fn a_moved_node_keeps_the_mark() {
        let (shared, mut ex) = helper(Default::default());
        let mut boot = Boot::new(&mut ex, STOPS);
        let (p, s) = boot_profile();
        step(&shared, &mut ex, &mut boot, enable(p.clone(), s.clone()));
        let mut moved = p;
        moved.layout.insert("net:guest".into(), [10.0, 20.0]);
        step(&shared, &mut ex, &mut boot, up(moved, s));
        assert!(ex.sys.files.contains_key(BOOT_UP));
    }

    #[test]
    fn a_card_with_a_remote_session_is_not_taken_back() {
        let mut p = boot_profile().0;
        p.radios[1].force_session_takeover = true;
        let (shared, mut ex) = helper(Default::default());
        ex.sys.boot = 100;
        let mut boot = Boot::new(&mut ex, STOPS);
        let s = boot_profile().1;
        step(&shared, &mut ex, &mut boot, enable(p.clone(), s.clone()));
        step(&shared, &mut ex, &mut boot, up(p, s));
        let files = ex.sys.files.clone();
        assert!(restored(files.clone(), vec![]));
        // the plan itself allows it (the flag): only the restore holds back
        assert!(!restored(files, vec!["wlan2".into()]));
    }

    #[test]
    fn the_marker_follows_what_is_confirmed() {
        let (shared, mut ex) = helper(Default::default());
        let mut boot = Boot::new(&mut ex, STOPS);
        let (p, s) = boot_profile();
        // up first, autostart switched on after it
        step(&shared, &mut ex, &mut boot, up(p.clone(), s.clone()));
        assert!(!ex.sys.files.contains_key(BOOT_UP));
        step(&shared, &mut ex, &mut boot, enable(p.clone(), s.clone()));
        assert!(ex.sys.files.contains_key(BOOT_UP));
        // another profile, not yet kept: the boot profile is still the confirmed state
        let mut other = p.clone();
        other.networks.truncate(1);
        let s2 = s.clone();
        let o2 = other.clone();
        step(&shared, &mut ex, &mut boot, move |job| Cmd::Apply {
            job,
            profile: Box::new(o2),
            secrets: s2,
            uid: 1000,
            confirm: true,
        });
        assert!(ex.sys.files.contains_key(BOOT_UP));
        // kept
        step(&shared, &mut ex, &mut boot, up(other, s.clone()));
        assert!(!ex.sys.files.contains_key(BOOT_UP), "the user runs something else");
        step(&shared, &mut ex, &mut boot, up(p, s));
        assert!(ex.sys.files.contains_key(BOOT_UP));
        step(&shared, &mut ex, &mut boot, |job| Cmd::Autostart { job, profile: None });
        assert!(!ex.sys.files.contains_key(BOOT_UP), "autostart off");
    }
}
