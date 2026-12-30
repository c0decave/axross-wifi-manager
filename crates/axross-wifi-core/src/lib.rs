//! axross-wifi-manager's core: the model of radios, networks, zones and
//! policies; the checks that a plan fits the hardware; the generation of
//! hostapd, wpa_supplicant and dnsmasq configurations and of the nftables
//! ruleset. Pure: no I/O, no processes, no sockets - everything here is
//! tested without hardware or privileges.
// (deny, not forbid: the shared i18n kit file declares its Windows locale calls
// `unsafe`; the allow sits on its module declaration only)
#![deny(unsafe_code)]

// The texts the user reads come from `i18n/*.tsv` (de, en, pl, es): the kit's
// runtime, kept byte-identical to axross-shared (kit.lock). The one catalog set
// lives here because core is the one crate every other crate that shows text
// (client, cli, gui) already depends on: their `t!` calls, and the findings and
// reports core builds itself, read the same files and the same language.
#[macro_use]
#[allow(clippy::manual_range_contains, unsafe_code)]
#[rustfmt::skip]
pub mod i18n;
pub mod text;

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
pub mod selftest;
pub mod suggest;
