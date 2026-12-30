//! The toolkit-independent half of the client: document, import, config
//! generation, engine supervision, the metering front, latency probes, OS
//! integration and the service thread every GUI talks to.
//!
//! There is no async runtime here. The service thread blocks on an `mpsc`
//! receiver, the engine is a child process, and the front is one thread per
//! flow. A GUI builds [`bus::Command`] values and reads [`bus::Event`] values;
//! it never opens a socket or touches a config file itself.

pub mod bus;
pub mod config;
pub mod engine;
pub mod front;
pub mod i18n;
pub mod import;
pub mod latency;
pub mod model;
pub mod qr;
pub mod service;
pub mod share;
pub mod storage;
pub mod system;

pub use bus::{ClientHandle, Command, CommandReceiver, Event, EventSink};
pub use model::{
    ConnectionStat, ConnectionState, DnsSettings, FoxyAccount, LaneKind, LaneRegion, LaneSettings,
    Language, LogEntry, LogLevel, Profile, Protocol, ProxyMode, RouteAction, RouteKind,
    RoutingRule, Settings, Stats, Store, Subscription, SubscriptionFormat, Theme, ToastLevel,
};
pub use service::Client;

pub(crate) fn ureq_tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(ferrox_core::tls::ring_provider()))
        .build()
}

/// Human-readable byte count with one decimal place, for either GUI.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Human-readable rate, `format_bytes` plus `/s`.
#[must_use]
pub fn format_speed(bytes_per_second: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_second))
}

/// A short duration for a latency cell.
#[must_use]
pub fn format_latency(ms: Option<u32>) -> String {
    match ms {
        Some(ms) => format!("{ms} ms"),
        None => "—".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
    }

    #[test]
    fn latency_is_dash_when_unknown() {
        assert_eq!(format_latency(None), "—");
        assert_eq!(format_latency(Some(42)), "42 ms");
    }
}
