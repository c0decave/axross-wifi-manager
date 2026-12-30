//! axross-wifi-helper: the privileged part of axross-wifi-manager
//! (docs/DESIGN.md § 1.3). Runs as root under systemd, started on demand
//! over D-Bus; does only what its allowlist says, after polkit.
//!
//! ```text
//! axross-wifi-helper                      the D-Bus service (systemd starts it)
//! axross-wifi-helper --cleanup            remove what a crashed run left, hand cards back
//! axross-wifi-helper --run-profile P S [--until FILE] [--confirm]
//!                                         apply profile P with secrets S without D-Bus
//!                                         (tests, the hwsim CI); tears down when FILE
//!                                         appears or on SIGTERM/SIGINT
//! axross-wifi-helper --version
//! axross-wifi-helper --self-test            plan the built-in example (no root, changes nothing)
//! ```
#![deny(unsafe_code)]

mod exec;
#[cfg(test)]
mod fake;
mod log;
mod managers;
mod real;
#[cfg(test)]
mod review2;
#[cfg(test)]
mod review3;
mod service;
mod system;
mod worker;

use std::process::ExitCode;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axross_wifi_core::profile::{Profile, Secrets};

use crate::exec::Executor;
use crate::log::Log;
use crate::real::RealSystem;
use crate::worker::{Cmd, Shared};

const IDLE_EXIT: Duration = Duration::from_secs(300);

/// SIGTERM, SIGINT: tear down cleanly (SIGHUP is not a reason to stop).
fn on_signals(tx: Sender<Cmd>, abort: Arc<std::sync::atomic::AtomicBool>) {
    let signals = async_signal::Signals::new([async_signal::Signal::Term, async_signal::Signal::Int]);
    match signals {
        Ok(mut s) => {
            let _ = std::thread::Builder::new().name("signals".into()).spawn(move || {
                futures_lite::future::block_on(async {
                    use futures_lite::StreamExt;
                    if s.next().await.is_some() {
                        // a long apply (hostapd's radar check) stops waiting
                        abort.store(true, std::sync::atomic::Ordering::Relaxed);
                        let _ = tx.send(Cmd::Shutdown);
                    }
                });
            });
        }
        Err(e) => eprintln!("axross-wifi-helper: cannot catch signals: {e}"),
    }
}

fn read(path: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if meta.len() as usize > axross_wifi_core::profile::MAX_FILE_BYTES {
        return Err(format!("{path}: too large"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn service() -> Result<(), String> {
    let log = Arc::new(Mutex::new(Log::new(true)));
    let sys = RealSystem::new(log.clone())?;
    let mut ex = Executor::new(sys, log.clone());
    real::start_ra_guard();
    ex.cleanup_from_journal();
    real::RealSystem::remove_stale_leases(None);
    let (shared, queues) = Shared::new(log.clone());
    let shared = Arc::new(shared);
    if let Some(tx) = shared.urgent_sender() {
        on_signals(tx, ex.abort.clone());
    }
    // scans on a thread and netlink sockets of their own
    let (scan_tx, scan_rx) = std::sync::mpsc::sync_channel(worker::SCAN_QUEUE);
    shared.set_scanner(scan_tx);
    let scan_sys = RealSystem::new(log)?;
    let s2 = shared.clone();
    std::thread::Builder::new()
        .name("scans".into())
        .spawn(move || worker::scanner(scan_sys, s2, scan_rx))
        .map_err(|e| e.to_string())?;
    // queued before anyone can reach us: it runs first, unless a stop (urgent) comes before it
    if std::path::Path::new(worker::BOOT_UP).exists() {
        let _ = shared.queue("restore", |job| worker::Cmd::Restore { job });
    }
    let conn = zbus::blocking::connection::Builder::system()
        .and_then(|b| b.name(service::BUS_NAME))
        .and_then(|b| b.serve_at(service::OBJECT_PATH, service::Manager { shared: shared.clone() }))
        .and_then(|b| b.build())
        .map_err(|e| format!("D-Bus: {e}"))?;
    let managers = managers::Managers::new();
    let enable = |on: bool| managers.systemd_enable(worker::AUTOSTART_UNIT, on);
    let restarting = || managers.helper_is_restarting();
    worker::run(ex, shared, queues, Some(IDLE_EXIT), &enable, &restarting);
    drop(conn);
    Ok(())
}

fn cleanup() -> Result<(), String> {
    let log = Arc::new(Mutex::new(Log::new(true)));
    let sys = RealSystem::new(log.clone())?;
    let mut ex = Executor::new(sys, log);
    ex.cleanup_from_journal();
    real::RealSystem::remove_stale_leases(None);
    // (run by hand and by the removal scripts: nothing is to come back)
    let _ = std::fs::remove_file(worker::BOOT_UP);
    Ok(())
}

fn run_profile(args: &[String]) -> Result<(), String> {
    let (Some(p), Some(s)) = (args.first(), args.get(1)) else {
        return Err("--run-profile PROFILE SECRETS [--until FILE] [--confirm]".into());
    };
    let mut until = None;
    let mut confirm = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--until" => {
                i += 1;
                until = args.get(i).cloned();
            }
            "--confirm" => confirm = true,
            o => return Err(format!("unknown option {o}")),
        }
        i += 1;
    }
    let profile = Profile::from_toml(&read(p)?)?;
    let secrets = Secrets::from_toml(&read(s)?)?;
    let log = Arc::new(Mutex::new(Log::new(true)));
    let sys = RealSystem::new(log.clone())?;
    let mut ex = Executor::new(sys, log.clone());
    real::start_ra_guard();
    ex.cleanup_from_journal();
    real::RealSystem::remove_stale_leases(None);
    let (tx, rx) = std::sync::mpsc::channel();
    on_signals(tx, ex.abort.clone());
    let plan = worker::make_plan(&mut ex, &profile, &secrets)?;
    for d in &plan.diags {
        eprintln!("plan {:?} {}: {}", d.level, d.subject, d.message);
    }
    match ex.apply(plan, 0, confirm) {
        Ok(c) => {
            println!("{}", serde_json::json!({"applied": true, "confirm": c, "status": ex.status_value()}));
        }
        Err(e) => {
            println!("{}", serde_json::json!({"applied": false, "error": e}));
            return Err(e);
        }
    }
    loop {
        if rx.recv_timeout(Duration::from_millis(250)).is_ok() {
            break;
        }
        ex.tick();
        if let Some(f) = &until
            && std::path::Path::new(f).exists()
        {
            break;
        }
    }
    ex.stop_all();
    Ok(())
}

fn main() -> ExitCode {
    real::no_core_dumps();
    // Its log, its journal lines and the findings core builds here are English whatever the
    // locale of the session that started it: root has no language of the user's. The window and
    // the command line show what it says after a lead-in in their own language.
    axross_wifi_core::text::use_english();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("--version") => {
            println!("axross-wifi-helper {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--self-test") if args.len() == 1 => match axross_wifi_core::selftest::run() {
            Ok(()) => {
                println!("axross-wifi-helper {} ok", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Err(e) => Err(format!("self-test: {e}")),
        },
        Some("--help") | Some("-h") => {
            println!(
                "axross-wifi-helper [--cleanup | --run-profile PROFILE SECRETS [--until FILE] [--confirm] | --version | --self-test]"
            );
            return ExitCode::SUCCESS;
        }
        _ if !real::is_root() => Err("must run as root (systemd starts it; see docs/README-full.md)".to_string()),
        None => service(),
        Some("--cleanup") => cleanup(),
        Some("--run-profile") => run_profile(&args[1..]),
        Some(o) => Err(format!("unknown option {o}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("axross-wifi-helper: {e}");
            ExitCode::from(1)
        }
    }
}
