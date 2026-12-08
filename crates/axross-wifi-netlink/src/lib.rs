//! axross-wifi-manager's netlink layer: own, small and dependency-free
//! (only `libc` for the socket). nl80211 for the radios, rtnetlink for links,
//! addresses, routes and rules, sysfs for device facts.
//!
//! Every exchange goes through a [`Transport`]: the kernel's socket, a
//! [`transport::Recorder`] around it, or a [`transport::Replay`] of a
//! recording (tests, `axross-wifi caps --replay`).

pub mod attr;
pub mod genl;
pub mod msg;
pub mod nl80211;
#[rustfmt::skip]
pub mod nl80211_consts;
pub mod sysfs;
pub mod transport;

use std::path::Path;

use axross_wifi_core::caps::SystemCaps;

pub use transport::{Protocol, Socket, Transport};

/// What can go wrong talking to the kernel.
#[derive(Debug)]
pub enum Error {
    Io {
        what: String,
        source: std::io::Error,
    },
    /// The kernel refused: errno (positive) and its extended-ack text.
    Kernel { errno: i32, message: Option<String> },
    /// The answer did not parse.
    Malformed(String),
    /// No answer within the time budget.
    Timeout,
    /// A dump changed while it was read (`NLM_F_DUMP_INTR`).
    Interrupted,
}

impl Error {
    pub(crate) fn io(what: &str) -> Error {
        Error::Io {
            what: what.into(),
            source: std::io::Error::last_os_error(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io { what, source } => write!(f, "{what}: {source}"),
            Error::Kernel { errno, message } => {
                let text = std::io::Error::from_raw_os_error(*errno);
                match message {
                    Some(m) => write!(f, "kernel: {text} ({m})"),
                    None => write!(f, "kernel: {text}"),
                }
            }
            Error::Malformed(s) => write!(f, "malformed netlink data: {s}"),
            Error::Timeout => write!(f, "the kernel did not answer in time"),
            Error::Interrupted => write!(f, "the kernel's list changed while it was read"),
        }
    }
}

impl std::error::Error for Error {}

/// Everything about the machine's radios: wiphys, their interfaces, device
/// facts from sysfs (`sysfs_root`, normally `/sys`), the regulatory domains.
/// Read-only; needs no privileges.
pub fn system_caps(t: &mut dyn Transport, sysfs_root: Option<&Path>) -> Result<SystemCaps, Error> {
    let nl = match nl80211::Nl80211::resolve(t) {
        Ok(nl) => nl,
        Err(Error::Kernel { errno, .. }) if errno == libc::ENOENT => {
            return Ok(SystemCaps {
                phys: Vec::new(),
                regulatory: None,
                notes: vec![
                    "the kernel has no nl80211 (cfg80211 not loaded): no Wi-Fi radios".into(),
                ],
            });
        }
        Err(e) => return Err(e),
    };
    let mut notes = Vec::new();
    let mut phys = nl.wiphys(t)?;
    match nl.interfaces(t) {
        Ok(ifs) => {
            for (wiphy, i) in ifs {
                if let Some(p) = phys.iter_mut().find(|p| p.index == wiphy) {
                    p.interfaces.push(i);
                }
            }
        }
        Err(e) => notes.push(format!("interfaces: {e}")),
    }
    let regulatory = match nl.regulatory(t, None) {
        Ok(r) => r,
        Err(e) => {
            notes.push(format!("regulatory domain: {e}"));
            None
        }
    };
    for p in &mut phys {
        p.interfaces.sort_by_key(|i| i.ifindex);
        if p.self_managed_reg {
            match nl.regulatory(t, Some(p.index)) {
                Ok(r) => p.regulatory = r,
                Err(e) => notes.push(format!("{}: regulatory domain: {e}", p.name)),
            }
        }
        if let Some(root) = sysfs_root {
            p.device = sysfs::device_info(root, &p.name);
        }
    }
    Ok(SystemCaps {
        phys,
        regulatory,
        notes,
    })
}
