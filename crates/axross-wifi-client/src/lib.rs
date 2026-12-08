//! The client side used by the CLI and the GUI: capabilities read locally
//! (no privileges), and - from phase 2 on - the privileged helper over D-Bus.

use std::path::Path;

use axross_wifi_core::caps::SystemCaps;
use axross_wifi_netlink::transport::{Recorder, Recording, Replay};
use axross_wifi_netlink::{Error, Protocol, Socket};

/// Where the capabilities come from.
#[derive(Clone, Debug)]
pub enum CapsSource {
    /// The running kernel.
    Kernel,
    /// A recording made with `caps --record` (tests, bug reports).
    Replay(String),
}

/// Read every radio's capabilities. With `record`, also returns what the
/// kernel said, for a fixture.
pub fn read_caps(
    source: &CapsSource,
    record: bool,
) -> Result<(SystemCaps, Option<Recording>), Error> {
    match source {
        CapsSource::Kernel => {
            let sock = Socket::open(Protocol::Generic)?;
            let sys = Path::new("/sys");
            if record {
                let mut r = Recorder::new(sock, about());
                let caps = axross_wifi_netlink::system_caps(&mut r, Some(sys))?;
                Ok((caps, Some(r.recording)))
            } else {
                let mut s = sock;
                Ok((axross_wifi_netlink::system_caps(&mut s, Some(sys))?, None))
            }
        }
        CapsSource::Replay(json) => {
            let mut r = Replay::from_json(json)?;
            Ok((axross_wifi_netlink::system_caps(&mut r, None)?, None))
        }
    }
}

fn about() -> String {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    format!(
        "axross-wifi {} caps --record, Linux {}",
        env!("CARGO_PKG_VERSION"),
        release.trim()
    )
}

/// The JSON form of the capabilities (`caps --json`).
pub fn caps_json(caps: &SystemCaps) -> String {
    serde_json::to_string_pretty(caps).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}
