//! DNSTT: a KCP, Noise NK and smux tunnel carried in DNS queries.
#![allow(
    dead_code,
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_const_for_fn,
    clippy::unreadable_literal,
    clippy::too_many_lines
)]

use std::io;

pub(crate) mod client;
pub(crate) mod dns;
pub(crate) mod kcp;
pub(crate) mod noise;
pub(crate) mod queue;
pub(crate) mod server;
pub(crate) mod smux;

pub(crate) use server::DnsttServer;

pub(crate) type Res<T> = std::result::Result<T, String>;

/// The outbound server-side lane, or a direct TCP dial in tests.
pub(crate) type DnsttDial =
    std::sync::Arc<dyn Fn(&str) -> Option<crate::conn::Connection> + Send + Sync>;

/// The DNSTT outbound: the zone, the server's Noise key and the resolver candidates.
#[derive(Debug, Clone)]
pub(crate) struct DnsttOut {
    pub(crate) zone: String,
    pub(crate) key: [u8; 32],
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) link: std::sync::Arc<client::DnsttLink>,
}

pub(crate) trait ByteIo: Send + Sync {
    fn read_exact(&self, buf: &mut [u8]) -> io::Result<()>;
    fn write_all(&self, buf: &[u8]) -> io::Result<()>;
    fn close(&self);
}
