//! SlipStream: TCP streams over a small-packet QUIC connection carried by DNS.
#![allow(
    dead_code,
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_const_for_fn,
    clippy::unreadable_literal,
    clippy::too_many_lines
)]

mod client;
mod dns;
mod engine;
mod server;

pub(crate) use client::SlipstreamLink;
#[cfg(not(unix))]
pub(crate) use client::Waker;
pub(crate) use server::SlipstreamServer;

/// The SlipStream outbound: the zone queries ride under and the resolver candidates.
#[derive(Clone, Debug)]
pub(crate) struct SlipstreamOut {
    pub(crate) zone: String,
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) link: std::sync::Arc<SlipstreamLink>,
}

pub(crate) type Res<T> = std::result::Result<T, String>;
pub(crate) type SlipstreamDial =
    std::sync::Arc<dyn Fn(&str) -> Option<crate::conn::Connection> + Send + Sync>;

pub(crate) fn check_zone(zone: &str) -> Res<()> {
    dns::Zone::parse(zone).map(|_| ())
}

pub(crate) const ALPN: &[u8] = b"picoquic_sample";
pub(crate) const SNI: &str = "test.example.com";
