//! The client side used by the CLI and the GUI: capabilities and host state
//! read locally (no privileges), profiles and secrets on disk, the
//! privileged helper over D-Bus.
#![forbid(unsafe_code)]

mod caps;
pub mod helper;
pub mod keyring;
pub mod store;

pub use caps::{CapsSource, caps_json, host_state, preview, read_caps};
