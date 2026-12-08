//! Generic netlink: a family's id by name (`CTRL_CMD_GETFAMILY` to
//! `nlctrl`, Linux `include/uapi/linux/genetlink.h`).

use crate::Error;
use crate::attr::{AttrWriter, Attrs};
use crate::msg::{self, NLM_F_ACK, NLM_F_REQUEST};
use crate::transport::Transport;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

pub fn family_request(name: &str) -> Vec<u8> {
    let mut w = AttrWriter::new();
    w.string(CTRL_ATTR_FAMILY_NAME, name);
    msg::build(
        GENL_ID_CTRL,
        NLM_F_REQUEST | NLM_F_ACK,
        0,
        0,
        &msg::genl_payload(CTRL_CMD_GETFAMILY, 1, w.as_slice()),
    )
}

/// The id of a generic netlink family; [`Error::Kernel`] with `ENOENT` when
/// the kernel has no such family (no cfg80211 loaded).
pub fn family_id(t: &mut dyn Transport, name: &str) -> Result<u16, Error> {
    for m in t.exchange(&family_request(name))? {
        let (_, attrs) = m.genl()?;
        for a in Attrs::new(attrs) {
            let a = a?;
            if a.kind == CTRL_ATTR_FAMILY_ID {
                return a.u16();
            }
        }
    }
    Err(Error::Malformed(format!(
        "no id for the generic netlink family {name}"
    )))
}
