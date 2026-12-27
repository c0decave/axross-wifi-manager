//! Everything slow happens here, never on the window's thread: files,
//! netlink, the helper over D-Bus. The window sends a [`Req`] and gets a
//! [`Res`] back through a channel; each result asks for a repaint.
//!
//! Files and radios are read in order on one thread; every helper call
//! runs on a thread of its own with its own time budget, so a slow helper
//! never holds up a confirmation (review 1, H4).

use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use axross_wifi_client::helper::{Helper, Job};
use axross_wifi_client::store::Store;
use axross_wifi_client::{CapsSource, host_state, read_caps};
use axross_wifi_core::caps::SystemCaps;
use axross_wifi_core::host::HostState;
use axross_wifi_core::profile::{Profile, Secrets};
use axross_wifi_core::t;

pub enum Req {
    Caps,
    ListProfiles,
    Load(String),
    Save(Box<Profile>),
    Delete(String),
    Secrets,
    SetSecret(String, String),
    HelperStatus,
    Logs(u64),
    Apply(Box<Profile>),
    Stop,
    Confirm(String),
    Revert(String),
    Scan(String, bool),
    /// Remember the language (`auto` or a code).
    SetLanguage(String),
}

pub enum Res {
    Caps(Result<(SystemCaps, HostState), String>),
    Profiles(Vec<String>),
    Loaded(Result<Profile, String>),
    Saved(Result<Profile, String>),
    Deleted(Result<String, String>),
    Secrets(Result<Secrets, String>),
    HelperStatus(Result<serde_json::Value, String>),
    Logs(Result<(u64, Vec<String>), String>),
    /// A helper job finished (what, the job).
    Job(String, Result<Job, String>),
    /// A survey's result.
    Scan(Result<serde_json::Value, String>),
}

pub struct Worker {
    pub tx: Sender<Req>,
    pub rx: Receiver<Res>,
}

/// Where the radios come from: the kernel, a recording, or the built-in
/// demo (no hardware needed).
#[derive(Clone)]
pub enum Source {
    Kernel,
    Replay(String),
    Demo,
}

/// One connection to the helper for the whole window (its clones share
/// it), made again only when it broke.
static ONE: std::sync::Mutex<Option<Helper>> = std::sync::Mutex::new(None);

fn helper() -> Result<Helper, String> {
    let mut g = ONE.lock().map_err(|_| t!("worker.connection"))?;
    if let Some(h) = g.as_ref() {
        return Ok(h.clone());
    }
    let h = Helper::connect()?;
    *g = Some(h.clone());
    Ok(h)
}

/// A call's result; a broken connection (not a refusal, not "busy") is
/// made again next time.
fn checked<T>(r: Result<T, String>) -> Result<T, String> {
    if let Err(e) = &r
        && e.starts_with(axross_wifi_client::helper::HELPER_PREFIX)
        && let Ok(mut g) = ONE.lock()
    {
        *g = None;
    }
    r
}

fn job(what: &str, f: impl FnOnce(&Helper) -> Result<u64, String>, budget: Duration) -> Res {
    let r = helper().and_then(|h| {
        let id = f(&h)?;
        h.wait(id, budget)
    });
    Res::Job(what.into(), r)
}

pub fn start(ctx: egui::Context, source: Source, store: Store) -> Worker {
    let (tx, rx_req) = channel::<Req>();
    let (tx_res, rx) = channel::<Res>();
    let spawned = std::thread::Builder::new().name("worker".into()).spawn(move || {
        let secrets = |s: &Store| s.secrets();
        // the demo touches no files: its profile and secrets live here
        let mut demo: Option<(Profile, Secrets)> = matches!(source, Source::Demo).then(demo_profile);
        while let Ok(req) = rx_req.recv() {
            if let Some((dp, ds)) = demo.as_mut() {
                let res = match req {
                    Req::ListProfiles => Res::Profiles(vec![dp.name.clone()]),
                    Req::Load(_) => Res::Loaded(Ok(dp.clone())),
                    Req::Save(p) => {
                        *dp = *p;
                        Res::Saved(Ok(dp.clone()))
                    }
                    Req::Delete(_) => Res::Deleted(Err(t!("worker.demo_stays"))),
                    Req::Secrets => Res::Secrets(Ok(ds.clone())),
                    Req::SetSecret(name, value) => {
                        ds.0.insert(name, value);
                        Res::Secrets(Ok(ds.clone()))
                    }
                    Req::Caps => {
                        Res::Caps(Ok((axross_wifi_core::fixtures::caps3(), axross_wifi_core::fixtures::host())))
                    }
                    Req::HelperStatus | Req::Logs(_) => Res::HelperStatus(Err(t!("worker.demo_mode"))),
                    Req::SetLanguage(_) => continue,
                    Req::Apply(_) | Req::Stop | Req::Confirm(_) | Req::Revert(_) | Req::Scan(..) => {
                        Res::Job("demo".into(), Err(t!("gui.top.demo_hover")))
                    }
                };
                if tx_res.send(res).is_err() {
                    return;
                }
                ctx.request_repaint();
                continue;
            }
            // helper calls: a thread each (they have budgets of their own)
            let helper_call: Option<Box<dyn FnOnce() -> Res + Send>> = match req {
                Req::HelperStatus => Some(Box::new(|| Res::HelperStatus(checked(helper().and_then(|h| h.status()))))),
                Req::Logs(since) => Some(Box::new(move || Res::Logs(checked(helper().and_then(|h| h.logs(since)))))),
                Req::Apply(ref p) => {
                    let (p, st) = (p.clone(), store.clone());
                    Some(Box::new(move || match st.secrets() {
                        Ok(s) => job("apply", |h| h.apply(&p, &s, true), Duration::from_secs(600)),
                        Err(e) => Res::Job("apply".into(), Err(e)),
                    }))
                }
                Req::Stop => Some(Box::new(|| job("stop", |h| h.stop(), Duration::from_secs(120)))),
                Req::Confirm(ref id) => {
                    let id = id.clone();
                    Some(Box::new(move || job("confirm", |h| h.confirm(&id), Duration::from_secs(30))))
                }
                Req::Revert(ref id) => {
                    let id = id.clone();
                    Some(Box::new(move || job("revert", |h| h.revert(&id), Duration::from_secs(120))))
                }
                Req::Scan(ref phy, show) => {
                    let phy = phy.clone();
                    Some(Box::new(move || {
                        let r = helper().and_then(|h| {
                            let id = h.scan(&phy, show)?;
                            let j = h.wait(id, Duration::from_secs(60))?;
                            if j.state == "failed" {
                                return Err(j.message);
                            }
                            h.scan_result(id)
                        });
                        Res::Scan(r)
                    }))
                }
                _ => None,
            };
            if let Req::SetLanguage(l) = &req {
                // (best effort: the language is in use already, the file only remembers it)
                if let Err(e) = store.set_language(l) {
                    eprintln!("axross-wifi-manager: {e}");
                }
                continue;
            }
            if let Some(f) = helper_call {
                let (tx2, ctx2) = (tx_res.clone(), ctx.clone());
                let _ = std::thread::Builder::new().name("helper-call".into()).spawn(move || {
                    let _ = tx2.send(f());
                    ctx2.request_repaint();
                });
                continue;
            }
            let res = match req {
                Req::Caps => Res::Caps(match &source {
                    Source::Demo => Ok((axross_wifi_core::fixtures::caps3(), axross_wifi_core::fixtures::host())),
                    Source::Replay(json) => read_caps(&CapsSource::Replay(json.clone()), false)
                        .map(|(c, _)| (c, HostState::default()))
                        .map_err(|e| e.to_string()),
                    Source::Kernel => read_caps(&CapsSource::Kernel, false).map_err(|e| e.to_string()).map(|(c, _)| {
                        let h = host_state(&c);
                        (c, h)
                    }),
                }),
                Req::ListProfiles => Res::Profiles(store.list()),
                Req::Load(n) => Res::Loaded(store.load(&n)),
                Req::Save(mut p) => Res::Saved(store.save(&mut p).map(|_| *p)),
                Req::Delete(n) => Res::Deleted(store.remove(&n).map(|_| n)),
                Req::Secrets => Res::Secrets(secrets(&store)),
                // into the keyring when there is one
                Req::SetSecret(name, value) => {
                    let r = if value.is_empty() {
                        store.remove_secret(&name).map(|_| ())
                    } else {
                        store.set_secret(&name, &value)
                    };
                    Res::Secrets(r.and_then(|_| secrets(&store)))
                }
                _ => continue,
            };
            if tx_res.send(res).is_err() {
                return;
            }
            ctx.request_repaint();
        }
    });
    if let Err(e) = spawned {
        eprintln!("axross-wifi-manager: {}", t!("worker.no_thread", detail = e.to_string()));
    }
    Worker { tx, rx }
}

/// The demo: the example profile of the core with its secrets.
pub fn demo_profile() -> (Profile, Secrets) {
    let mut p = Profile::from_toml(axross_wifi_core::fixtures::PROFILE).unwrap_or_else(|_| Profile::new("demo"));
    p.name = "demo".into();
    let mut s = axross_wifi_core::fixtures::secrets();
    s.0.insert("lab-sae".into(), "lab sae password".into());
    (p, s)
}
