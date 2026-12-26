//! The SSH outbound: one client session, `direct-tcpip` channels, and the userauth and
//! transport code they need.

mod keys;
mod packet;
pub(crate) mod recording;
pub(crate) mod server;
mod session;
mod wire;

pub(crate) use session::{SshChannel, SshFrame, SshOut, outbound};
