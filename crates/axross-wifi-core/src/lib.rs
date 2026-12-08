//! axross-wifi-manager's core: the model of radios, networks, zones and
//! policies; the checks that a plan fits the hardware; the generation of
//! hostapd, wpa_supplicant and dnsmasq configurations and of the nftables
//! ruleset. Pure: no I/O, no processes, no sockets - everything here is
//! tested without hardware or privileges.

pub mod caps;
pub mod combo;
pub mod report;
