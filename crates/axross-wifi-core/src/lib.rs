//! axross-wifi-manager's core: the model of radios, networks, zones and
//! policies; the checks that a plan fits the hardware; the generation of
//! hostapd, wpa_supplicant and dnsmasq configurations and of the nftables
//! ruleset. Pure: no I/O, no processes, no sockets - everything here is
//! tested without hardware or privileges.
#![forbid(unsafe_code)]

pub mod caps;
pub mod combo;
pub mod crypto;
pub mod firewall;
pub mod fixtures;
pub(crate) mod generate;
pub mod host;
pub mod net;
pub mod plan;
pub mod profile;
pub mod redact;
pub mod report;
#[cfg(test)]
mod review2;
#[cfg(test)]
mod review3;
pub mod secrets_check;
pub mod suggest;
