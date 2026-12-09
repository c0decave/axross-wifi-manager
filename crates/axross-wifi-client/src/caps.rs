//! Capabilities and host state read locally (no privileges), and the plan
//! preview built from them.

use std::path::Path;

use axross_wifi_core::caps::SystemCaps;
use axross_wifi_core::host::HostState;
use axross_wifi_core::plan::Plan;
use axross_wifi_core::profile::{Profile, Secrets};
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
pub fn read_caps(source: &CapsSource, record: bool) -> Result<(SystemCaps, Option<Recording>), Error> {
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
    format!("axross-wifi {} caps --record, Linux {}", env!("CARGO_PKG_VERSION"), release.trim())
}

/// The JSON form of the capabilities (`caps --json`).
pub fn caps_json(caps: &SystemCaps) -> String {
    serde_json::to_string_pretty(caps).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

/// The host's links, addresses and routes, read without privileges (the
/// helper also asks the network managers and the firewall). On a machine
/// or sandbox without netlink: empty, with a note.
pub fn host_state(caps: &SystemCaps) -> HostState {
    let wireless: Vec<(String, u32)> =
        caps.phys.iter().flat_map(|p| p.interfaces.iter().map(move |i| (i.name.clone(), p.index))).collect();
    let mut h = match Socket::open(Protocol::Route) {
        Ok(mut s) => match axross_wifi_netlink::rtnl::host_state(&mut s, &wireless) {
            Ok(h) => h,
            Err(e) => HostState { notes: vec![format!("host state: {e}")], ..HostState::default() },
        },
        Err(e) => HostState { notes: vec![format!("host state: {e}")], ..HostState::default() },
    };
    // the connections from other machines (an SSH session, mosh, a VPN's
    // underlay) - the helper checks again (it also sees WireGuard's peers)
    let peers = axross_wifi_netlink::tunnels::session_peers(&h);
    if let Ok(mut s) = Socket::open(Protocol::Route)
        && let Err(e) = axross_wifi_netlink::tunnels::sessions_and_tunnels(&mut s, None, &mut h, &peers)
    {
        h.notes.push(format!("sessions: {e}"));
    }
    h
}

/// The plan as the helper would make it, from what can be read here
/// (`secrets: None`: placeholders in the files).
pub fn preview(profile: &Profile, secrets: Option<&Secrets>, caps: &SystemCaps, host: &HostState) -> Plan {
    axross_wifi_core::plan::plan(profile, secrets, caps, host, &[])
}
