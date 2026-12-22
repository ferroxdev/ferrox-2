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
pub(crate) use dns::Encoding;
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

/// Client-side congestion control policy selected by the outbound settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Congestion {
    Dcubic,
    Bbr,
}

impl Congestion {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "dcubic" | "cubic" => Some(Self::Dcubic),
            "bbr" | "bbr1" => Some(Self::Bbr),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Dcubic => "dcubic",
            Self::Bbr => "bbr",
        }
    }
}

/// Outbound transport and UX options beyond the zone and resolver list.
#[derive(Clone, Debug)]
pub(crate) struct SlipstreamOptions {
    pub(crate) congestion: Congestion,
    pub(crate) multipath: bool,
    pub(crate) zero_rtt: bool,
    pub(crate) per_stream_destinations: bool,
    pub(crate) source_port: u16,
    pub(crate) server_name: Option<String>,
    pub(crate) ca_cert: Option<Vec<u8>>,
    pub(crate) encoding: Encoding,
    pub(crate) batch: bool,
    pub(crate) tcp_batch: bool,
}

impl Default for SlipstreamOptions {
    fn default() -> Self {
        Self {
            congestion: Congestion::Dcubic,
            multipath: true,
            zero_rtt: true,
            per_stream_destinations: true,
            source_port: 0,
            server_name: None,
            ca_cert: None,
            encoding: Encoding::Base32,
            batch: false,
            tcp_batch: false,
        }
    }
}

pub(crate) const ALPN: &[u8] = b"picoquic_sample";
pub(crate) const SNI: &str = "test.example.com";
