//! Everything the executor does to the machine goes through [`System`]:
//! netlink, files, sysctls, nftables, processes, the network managers. The
//! real implementation is [`crate::real::RealSystem`]; the tests use
//! [`crate::fake::FakeSystem`], which records every call.

use std::time::Duration;

use axross_wifi_core::caps::{IfType, SystemCaps};
use axross_wifi_core::host::HostState;
use axross_wifi_core::net::IfAddr;
use axross_wifi_core::plan::{Gateway, Takeover, Unit};

/// A running child process.
pub type Pid = u32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteOp {
    pub table: u32,
    pub dst: Option<String>,
    pub dev: String,
    pub gateway: Gateway,
    pub v6: bool,
    pub metric: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOp {
    pub priority: u32,
    pub src: String,
    pub table: u32,
    pub suppress_prefixlen: Option<u8>,
    pub v6: bool,
}

pub trait System: Send {
    fn caps(&mut self) -> Result<SystemCaps, String>;
    /// Links, addresses, routes, managers, other firewalls.
    fn host(&mut self, caps: &SystemCaps) -> Result<HostState, String>;

    fn new_interface(&mut self, phy: u32, name: &str, ty: IfType, four_addr: bool) -> Result<(), String>;
    /// Make a bridge of ours (`axwbr*`).
    fn new_bridge(&mut self, name: &str) -> Result<(), String>;
    /// Delete a bridge of ours.
    fn del_bridge(&mut self, name: &str) -> Result<(), String>;
    /// Put an interface into a bridge (`None`: out of it).
    fn set_master(&mut self, name: &str, bridge: Option<&str>) -> Result<(), String>;
    /// Every `axw*` interface that exists (crash cleanup).
    fn own_links(&mut self) -> Vec<String>;
    fn del_interface(&mut self, name: &str) -> Result<(), String>;
    fn set_mac(&mut self, name: &str, mac: &str) -> Result<(), String>;
    fn set_link(&mut self, name: &str, up: bool) -> Result<(), String>;
    fn link_up(&mut self, name: &str) -> Result<Option<bool>, String>;
    fn add_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String>;
    fn del_addr(&mut self, name: &str, a: &IfAddr) -> Result<(), String>;
    #[allow(clippy::too_many_arguments)]
    fn join(
        &mut self,
        mesh: bool,
        name: &str,
        id: &[u8],
        freq: u32,
        width: u32,
        center: u32,
        bi: Option<u32>,
    ) -> Result<(), String>;
    fn leave(&mut self, mesh: bool, name: &str) -> Result<(), String>;
    /// The gateway of the main table's default route on `dev`.
    fn gateway_of(&mut self, dev: &str, v6: bool) -> Result<Option<std::net::IpAddr>, String>;
    /// The DHCP lease on a Wi-Fi uplink of ours (dhcpcd's, or networkd's).
    fn lease(&mut self, dev: &str) -> Result<Option<axross_wifi_core::host::Lease>, String>;
    /// The addresses on an interface right now.
    fn addrs_of(&mut self, dev: &str) -> Vec<IfAddr>;
    /// The bridge (or bond) an interface is a port of.
    fn master_of(&mut self, name: &str) -> Option<String>;
    fn add_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String>;
    fn del_route(&mut self, r: &RouteOp, gw: Option<std::net::IpAddr>) -> Result<(), String>;
    fn add_rule(&mut self, r: &RuleOp) -> Result<(), String>;
    fn del_rule(&mut self, r: &RuleOp) -> Result<(), String>;
    /// Remove every route and rule with our protocol in our tables (cleanup
    /// after a crash).
    fn flush_ours(&mut self) -> Result<(), String>;

    /// Write a sysctl below /proc/sys; returns the old value.
    fn sysctl(&mut self, key: &str, value: &str) -> Result<String, String>;
    /// Read a sysctl the helper may write.
    fn sysctl_get(&mut self, key: &str) -> Result<String, String>;
    /// The global IPv4 switch `net.ipv4.ip_forward` (read only: the helper
    /// never writes it). `None` when it cannot be read.
    fn ip_forward(&mut self) -> Option<String>;
    /// `net.ipv6.conf.IF.accept_ra` of every interface (not all/default).
    fn accept_ra(&mut self) -> Vec<(String, String)>;

    /// `nft -j -f` with this ruleset (`check`: `nft -c`, nothing applied).
    fn nft(&mut self, ruleset: &serde_json::Value, check: bool) -> Result<(), String>;

    fn write_file(&mut self, path: &str, content: &str, mode: u32) -> Result<(), String>;
    fn remove_file(&mut self, path: &str) -> Result<(), String>;
    fn read_file(&mut self, path: &str) -> Result<Option<String>, String>;
    fn make_dir(&mut self, path: &str) -> Result<(), String>;
    fn remove_dir(&mut self, path: &str) -> Result<(), String>;
    /// The files in a directory the helper may write to (full paths of
    /// those it may remove).
    fn list_dir(&mut self, dir: &str) -> Vec<String>;

    /// Start a unit's program (its files are written already) in `dir`.
    fn spawn(&mut self, unit: &Unit, dir: &str) -> Result<Pid, String>;
    /// Stop: SIGTERM, then SIGKILL after the grace time.
    fn stop(&mut self, pid: Pid, grace: Duration) -> Result<(), String>;
    /// `Some(code)` once the process has exited.
    fn exited(&mut self, pid: Pid) -> Option<i32>;
    /// Ask a hostapd/wpa_supplicant control socket.
    fn ctrl(&mut self, socket: &str, cmd: &str) -> Result<String, String>;

    fn release(&mut self, t: &Takeover) -> Result<(), String>;
    fn hand_back(&mut self, t: &Takeover) -> Result<(), String>;
    /// Reload udev rules / networkd after runtime files changed.
    fn reload_udev(&mut self) -> Result<(), String>;
    fn reload_networkd(&mut self) -> Result<(), String>;

    /// Scan and survey the channels of a phy (SSIDs only with `show`):
    /// through an interface of it that is up; a temporary one of ours only
    /// when `may_create` (a card that is ours).
    fn survey(&mut self, phy: u32, show: bool, may_create: bool) -> Result<axross_wifi_core::plan::Survey, String>;

    fn sleep(&mut self, d: Duration);
    /// Milliseconds since some fixed point.
    fn now_ms(&mut self) -> u64;
    /// Seconds since the boot, suspend included (the same for every process); `None`: unknown.
    fn boot_secs(&mut self) -> Option<u64>;
}
