use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;

pub mod auth;
pub mod ip;
pub mod ppp;
pub mod wire;

use crate::tls::RecordAlignment;
use wire::{
    CALL_ABORT, CALL_CONNECT_ACK, CALL_CONNECT_NAK, CALL_CONNECT_REQUEST, CALL_CONNECTED,
    CALL_DISCONNECT, CALL_DISCONNECT_ACK, DATA, ECHO_REQUEST, ECHO_RESPONSE,
};

const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(60);
const HELLO_INTERVAL: Duration = Duration::from_secs(60);
const DISCONNECT_POLLS: usize = 100;
const DATA_BATCH: usize = 64;

#[derive(Debug)]
pub enum Setup {
    Client {
        mppe: bool,
    },
    Server {
        pool: Arc<Mutex<ip::Pool>>,
        mppe: bool,
        dns: Vec<IpAddr>,
        wins: Vec<IpAddr>,
        routes: Vec<(IpAddr, u8)>,
        search_domains: Vec<String>,
    },
}

enum Discovery {
    Host(Box<ip::Host>),
    Router(Box<ip::Router>),
}

impl Discovery {
    fn update(
        &mut self,
        local4: Option<Ipv4Addr>,
        peer4: Option<Ipv4Addr>,
        local6: Option<Ipv6Addr>,
        peer6: Option<Ipv6Addr>,
        now: Instant,
    ) {
        match self {
            Self::Host(host) => host.update(local4, peer4, local6, peer6, now),
            Self::Router(router) => router.update(local4, peer4, local6, peer6, now),
        }
    }

    fn tick(&mut self, now: Instant) -> (Option<Vec<u8>>, bool) {
        match self {
            Self::Host(host) => host.tick(now),
            Self::Router(router) => (router.tick(now), false),
        }
    }

    fn handle(&mut self, packet: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        match self {
            Self::Host(host) => host.handle(packet, now),
            Self::Router(router) => router.handle(packet, now),
        }
    }

    fn configuration(&self) -> ip::DiscoveryConfig {
        match self {
            Self::Host(host) => host.configuration(),
            Self::Router(router) => router.configuration(),
        }
    }

    fn pending(&self) -> bool {
        match self {
            Self::Host(host) => host.pending(),
            Self::Router(_) => false,
        }
    }
}

pub fn should_disconnect(error: &str) -> bool {
    error.contains("PPP link terminated")
        || error.contains(auth::ERR_AUTHENTICATION_FAILED)
        || error.contains("peer rejected PPP authentication protocol")
        || error.contains("no common authentication method")
}

#[allow(clippy::struct_excessive_bools)]
pub struct Call<S: Read + Write> {
    conn: wire::Conn<S>,
    link: ppp::Link,
    setup: Setup,
    server: bool,
    mtu: u32,
    certificate: Vec<u8>,
    network_started: bool,
    connected: bool,
    username: String,
    lease: Option<ip::Lease>,
    discovery: Option<Discovery>,
    link_mtu: u32,
    configuration: ip::DiscoveryConfig,
    deadline: Instant,
    echo_pending: bool,
}

impl<S: Read + Write> std::fmt::Debug for Call<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("server", &self.server)
            .field("mtu", &self.mtu)
            .field("network_started", &self.network_started)
            .field("connected", &self.connected)
            .field("username", &self.username)
            .field("lease", &self.lease)
            .field("configuration", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write + RecordAlignment> Call<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        stream: S,
        server: bool,
        host: &str,
        authentication: auth::AuthConfig,
        mtu: u32,
        certificate: Vec<u8>,
        setup: Setup,
        now: Instant,
    ) -> Result<Self, String> {
        let mut conn = if server {
            wire::Conn::server_handshake(stream)?
        } else {
            wire::Conn::client_handshake(stream, host)?
        };
        if server {
            connect_server(&mut conn)?;
        } else {
            connect_client(&mut conn)?;
        }
        let mut link = ppp::Link::new(authentication, mtu, now);
        link.start()?;
        let mut call = Self {
            conn,
            link,
            setup,
            server,
            mtu,
            certificate,
            network_started: false,
            connected: false,
            username: String::new(),
            lease: None,
            discovery: None,
            link_mtu: 0,
            configuration: ip::DiscoveryConfig::default(),
            deadline: now + NEGOTIATION_TIMEOUT,
            echo_pending: false,
        };
        call.poll_output()?;
        Ok(call)
    }

    pub fn stream_mut(&mut self) -> &mut S {
        self.conn.stream_mut()
    }

    pub fn read_packet(&mut self) -> Result<(u16, Bytes), String> {
        match self.conn.read_packet() {
            Ok(packet) => Ok(packet),
            Err(wire::Error::InvalidControl(message)) => {
                let _ = self
                    .conn
                    .write_status(CALL_ABORT, 0, wire::STATUS_INVALID_FRAME);
                Err(message)
            }
            Err(error) => Err(error.to_string()),
        }
    }

    pub fn poll_packet(&mut self) -> Result<Option<(u16, Bytes)>, String> {
        match self.conn.poll_packet() {
            Ok(packet) => Ok(packet),
            Err(wire::Error::InvalidControl(message)) => {
                let _ = self
                    .conn
                    .write_status(CALL_ABORT, 0, wire::STATUS_INVALID_FRAME);
                Err(message)
            }
            Err(error) => Err(error.to_string()),
        }
    }

    pub fn terminate(&mut self) {
        let _ = self.link.terminate();
        let _ = self.poll_output();
    }

    pub fn disconnect(&mut self) {
        if self.conn.write_control(CALL_DISCONNECT).is_err() {
            return;
        }
        for _ in 0..DISCONNECT_POLLS {
            match self.conn.poll_packet() {
                Ok(Some((CALL_DISCONNECT, _))) => {
                    let _ = self.conn.write_control(CALL_DISCONNECT_ACK);
                    return;
                }
                Ok(Some((CALL_DISCONNECT_ACK | CALL_ABORT, _))) | Err(_) => return,
                Ok(Some(_) | None) => {}
            }
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn lease(&self) -> Option<&ip::Lease> {
        self.lease.as_ref()
    }

    pub fn connected(&self) -> bool {
        self.connected
    }

    pub fn authenticated(&self) -> Option<&auth::AuthResult> {
        self.link.authenticated()
    }

    pub fn configuration(&self) -> &ip::DiscoveryConfig {
        &self.configuration
    }

    pub fn discovery_pending(&self) -> bool {
        self.discovery.as_ref().is_some_and(Discovery::pending)
    }

    pub fn send_ip(&mut self, packet: &[u8]) -> Result<(), String> {
        self.send_ips([packet])
    }

    pub fn send_ips<'a>(
        &mut self,
        packets: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), String> {
        if !self.connected || self.discovery.is_none() {
            return Ok(());
        }
        let encrypted = self.link.sends_encrypted();
        let framing = self.link.peer_framing();
        let (local4, local6, mtu) = self.link.send_state();
        let Self { conn, link, .. } = self;
        if encrypted {
            conn.begin_data();
            for packet in packets {
                let Some(destination) = ip::packet_destination(packet) else {
                    continue;
                };
                let allowed = match destination {
                    IpAddr::V4(_) => local4 != [0; 4],
                    IpAddr::V6(_) => local6.is_some(),
                };
                if !allowed || u32::try_from(packet.len()).is_ok_and(|length| length > mtu) {
                    continue;
                }
                let protocol = if destination.is_ipv4() {
                    ppp::IPV4
                } else {
                    ppp::IPV6
                };
                conn.push_data(|out| link.encode_packet_into(protocol, packet, out))?;
            }
            conn.flush_data()?;
            return Ok(());
        }
        let mut headers = [[0u8; 8]; DATA_BATCH];
        let mut header_lengths = [0usize; DATA_BATCH];
        let mut payloads: [&[u8]; DATA_BATCH] = [&[]; DATA_BATCH];
        let mut count = 0;
        for packet in packets {
            let Some(destination) = ip::packet_destination(packet) else {
                continue;
            };
            let allowed = match destination {
                IpAddr::V4(_) => local4 != [0; 4],
                IpAddr::V6(_) => local6.is_some(),
            };
            if !allowed || u32::try_from(packet.len()).is_ok_and(|length| length > mtu) {
                continue;
            }
            let protocol = if destination.is_ipv4() {
                ppp::IPV4
            } else {
                ppp::IPV6
            };
            let (ppp_header, ppp_length) = framing.header_bytes(protocol);
            let total = wire::HEADER_SIZE + ppp_length + packet.len();
            if total > wire::MAX_PACKET_SIZE {
                return Err(format!("SSTP data packet exceeds maximum length: {total}"));
            }
            let header = &mut headers[count];
            header[0] = wire::VERSION;
            header[1] = 0;
            header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            header[4..4 + ppp_length].copy_from_slice(&ppp_header[..ppp_length]);
            header_lengths[count] = wire::HEADER_SIZE + ppp_length;
            payloads[count] = packet;
            count += 1;
            if count == DATA_BATCH {
                write_data_parts(
                    conn.stream_mut(),
                    &headers,
                    &header_lengths,
                    &payloads,
                    count,
                )?;
                count = 0;
            }
        }
        if count > 0 {
            write_data_parts(
                conn.stream_mut(),
                &headers,
                &header_lengths,
                &payloads,
                count,
            )?;
        }
        Ok(())
    }

    pub fn handle_packet(
        &mut self,
        message: u16,
        packet: Bytes,
        now: Instant,
    ) -> Result<Option<(Bytes, usize)>, String> {
        if self.connected {
            self.reset_echo(now);
        }
        match message {
            DATA => self.receive_data(packet, now),
            CALL_ABORT => {
                let _ = self.conn.write_control(CALL_ABORT);
                Err(wire::status_error(&packet).err().map_or_else(
                    || "SSTP peer aborted the call".to_owned(),
                    |error| error.to_string(),
                ))
            }
            CALL_DISCONNECT => {
                let _ = self.conn.write_control(CALL_DISCONNECT_ACK);
                if let Err(error) = wire::status_error(&packet) {
                    return Err(error.to_string());
                }
                Err("SSTP peer disconnected".to_owned())
            }
            ECHO_REQUEST => {
                self.conn.write_control(ECHO_RESPONSE)?;
                Ok(None)
            }
            ECHO_RESPONSE => Ok(None),
            CALL_CONNECTED if self.server && self.network_started && !self.connected => {
                let Some(result) = self.link.authenticated() else {
                    let _ = self
                        .conn
                        .write_status(CALL_ABORT, 0, wire::STATUS_UNSUPPORTED_VALUE);
                    return Err("SSTP CallConnected before authentication".to_owned());
                };
                if let Err(error) =
                    self.conn
                        .verify_connected(&packet, &self.certificate, &result.hlak)
                {
                    let _ = self.conn.write_status(
                        CALL_ABORT,
                        wire::ATTRIBUTE_CRYPTO_BINDING,
                        wire::STATUS_UNSUPPORTED_VALUE,
                    );
                    return Err(error.to_string());
                }
                self.connected = true;
                self.reset_echo(now);
                self.update_network(now)?;
                Ok(None)
            }
            _ => {
                let _ = self
                    .conn
                    .write_status(CALL_ABORT, 0, wire::STATUS_UNEXPECTED_FRAME);
                Err(format!("unexpected SSTP message: {message}"))
            }
        }
    }

    pub fn tick(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, String> {
        if now >= self.deadline {
            if !self.connected {
                let _ = self.conn.write_status(CALL_ABORT, 0, wire::STATUS_TIMEOUT);
                return Err("SSTP call negotiation timed out".to_owned());
            }
            if self.echo_pending {
                return Err("SSTP echo timed out".to_owned());
            }
            self.echo_pending = true;
            self.deadline = now + HELLO_INTERVAL;
            self.conn.write_control(ECHO_REQUEST)?;
            return Ok(Vec::new());
        }
        if self.link.deadline().is_some_and(|due| due <= now) {
            self.link.tick(now)?;
            self.update_network(now)?;
            self.poll_output()?;
            return Ok(Vec::new());
        }
        let pending_before = self.discovery.as_ref().is_some_and(Discovery::pending);
        let (reply, changed) = if self.connected {
            self.discovery
                .as_mut()
                .map_or((None, false), |discovery| discovery.tick(now))
        } else {
            (None, false)
        };
        let pending_after = self.discovery.as_ref().is_some_and(Discovery::pending);
        let changed = changed || reply.is_some() || pending_before != pending_after;
        if let Some(reply) = reply {
            self.send_ip(&reply)?;
        }
        self.poll_output()?;
        if changed {
            self.update_configuration();
        }
        Ok(Vec::new())
    }

    fn reset_echo(&mut self, now: Instant) {
        self.deadline = now + HELLO_INTERVAL;
        self.echo_pending = false;
    }

    pub fn poll_output(&mut self) -> Result<(), String> {
        while let Some(frame) = self.link.poll_output() {
            self.conn.write_data(&frame)?;
        }
        Ok(())
    }

    fn receive_data(
        &mut self,
        packet: Bytes,
        now: Instant,
    ) -> Result<Option<(Bytes, usize)>, String> {
        let Some((protocol, frame, offset)) = self.link.decode_frame(packet)? else {
            return Ok(None);
        };
        let payload = &frame[offset..];
        if protocol == ppp::IPV4 || protocol == ppp::IPV6 {
            if !self.connected || self.discovery.is_none() {
                return Ok(None);
            }
            let (local4, local6, _) = self.link.send_state();
            let ready = if protocol == ppp::IPV4 {
                local4 != [0; 4]
            } else {
                local6.is_some()
            };
            let source = ip::packet_source(payload);
            let Some(source) = source else {
                return Ok(None);
            };
            if !ready || source.is_ipv4() != (protocol == ppp::IPV4) {
                return Ok(None);
            }
            let outcome = self
                .discovery
                .as_mut()
                .map(|discovery| discovery.handle(payload, now));
            if let Some((reply, true)) = outcome {
                if let Some(reply) = reply {
                    self.send_ip(&reply)?;
                }
                self.update_configuration();
                return Ok(None);
            }
            if !self.accept_source(source) {
                return Ok(None);
            }
            return Ok(Some((frame, offset)));
        }
        self.link.handle(protocol, payload, now)?;
        self.poll_output()?;
        self.update_network(now)?;
        Ok(None)
    }

    fn accept_source(&mut self, source: IpAddr) -> bool {
        if !self.server {
            return true;
        }
        let Some((peer4, peer6)) = self.lease.as_ref().map(|lease| (lease.peer4, lease.peer6))
        else {
            return false;
        };
        match source {
            IpAddr::V4(source) => peer4 == Some(source),
            IpAddr::V6(source) => {
                if peer6 == Some(source) {
                    return true;
                }
                let Setup::Server { pool, .. } = &self.setup else {
                    return false;
                };
                let Ok(mut pool) = pool.lock() else {
                    return false;
                };
                let Some(lease) = &self.lease else {
                    return false;
                };
                pool.claim6(lease, source)
            }
        }
    }

    fn make_discovery(&self, mtu: u32) -> Result<Discovery, String> {
        match &self.setup {
            Setup::Client { .. } => Ok(Discovery::Host(Box::new(ip::Host::new(mtu)))),
            Setup::Server {
                pool,
                dns,
                wins,
                routes,
                search_domains,
                ..
            } => {
                let lease = self
                    .lease
                    .clone()
                    .ok_or_else(|| "SSTP server has no lease".to_owned())?;
                Ok(Discovery::Router(Box::new(ip::Router::new(
                    Arc::clone(pool),
                    lease,
                    mtu,
                    dns,
                    wins,
                    routes,
                    search_domains,
                ))))
            }
        }
    }

    fn update_network(&mut self, now: Instant) -> Result<(), String> {
        if !self.network_started {
            let Some(result) = self.link.authenticated().cloned() else {
                return Ok(());
            };
            self.username.clone_from(&result.username);
            if !self.server {
                self.conn.send_connected(&self.certificate, &result.hlak)?;
                self.connected = true;
                self.reset_echo(now);
            }
            let options = match &self.setup {
                Setup::Client { mppe } => ppp::NetworkOptions {
                    ipv4: true,
                    ipv6: true,
                    mppe: *mppe,
                    local4: [0; 4],
                    peer4: [0; 4],
                    local6: None,
                    peer6: None,
                    dns: Vec::new(),
                    wins: Vec::new(),
                    routes: Vec::new(),
                },
                Setup::Server {
                    pool,
                    mppe,
                    dns,
                    wins,
                    ..
                } => {
                    let mut guard = pool
                        .lock()
                        .map_err(|_| "SSTP address pool is poisoned".to_owned())?;
                    let lease = guard
                        .acquire(&self.username)
                        .ok_or_else(|| "SSTP address pool exhausted".to_owned())?;
                    let options = ppp::NetworkOptions {
                        ipv4: lease.peer4.is_some(),
                        ipv6: lease.peer6.is_some(),
                        mppe: *mppe,
                        local4: lease.local4.map_or([0; 4], |address| address.octets()),
                        peer4: lease.peer4.map_or([0; 4], |address| address.octets()),
                        local6: lease.local6.map(|address| address.octets()),
                        peer6: lease.peer6.map(|address| address.octets()),
                        dns: dns
                            .iter()
                            .filter_map(|address| match address {
                                IpAddr::V4(address) => Some(address.octets()),
                                IpAddr::V6(_) => None,
                            })
                            .collect(),
                        wins: wins
                            .iter()
                            .filter_map(|address| match address {
                                IpAddr::V4(address) => Some(address.octets()),
                                IpAddr::V6(_) => None,
                            })
                            .collect(),
                        routes: Vec::new(),
                    };
                    self.lease = Some(lease);
                    options
                }
            };
            self.link.start_network(&options)?;
            self.network_started = true;
            self.poll_output()?;
        }
        if !self.connected {
            self.update_configuration();
            return Ok(());
        }
        let config = self.link.configuration();
        if self.discovery.is_none() && config.local4 == [0; 4] && config.local6.is_none() {
            self.update_configuration();
            self.poll_output()?;
            return Ok(());
        }
        if self.discovery.is_none() || config.mtu != self.link_mtu {
            self.link_mtu = config.mtu;
            let discovery = self.make_discovery(config.mtu)?;
            self.discovery = Some(discovery);
        }
        let local4 = (config.local4 != [0; 4]).then(|| Ipv4Addr::from(config.local4));
        let peer4 = (config.peer4 != [0; 4]).then(|| Ipv4Addr::from(config.peer4));
        let local6 = config.local6.map(Ipv6Addr::from);
        let peer6 = config.peer6.map(Ipv6Addr::from);
        if let Some(discovery) = &mut self.discovery {
            discovery.update(local4, peer4, local6, peer6, now);
        }
        self.update_configuration();
        self.poll_output()
    }

    fn update_configuration(&mut self) {
        let link = self.link.configuration();
        let mut configuration = match &self.discovery {
            Some(discovery) => discovery.configuration(),
            None => ip::DiscoveryConfig::default(),
        };
        if self.discovery.is_none() {
            configuration.mtu = link.mtu;
        }
        configuration.ipv4_pending = link.ipv4_pending;
        configuration.ipv6_pending |= link.ipv6_pending;
        configuration.dns_pending =
            link.ipv4_pending || link.ipv6_pending || configuration.dns_pending;
        let discovered_dns = std::mem::take(&mut configuration.dns);
        let mut dns = Vec::with_capacity(link.dns.len() + discovered_dns.len());
        for address in link.dns {
            dns.push(IpAddr::V4(Ipv4Addr::from(address)));
        }
        for address in discovered_dns {
            if !dns.contains(&address) {
                dns.push(address);
            }
        }
        configuration.dns = dns;
        self.configuration = configuration;
    }
}

impl<S: Read + Write> Drop for Call<S> {
    fn drop(&mut self) {
        if let (Some(lease), Setup::Server { pool, .. }) = (&self.lease, &self.setup)
            && let Ok(mut pool) = pool.lock()
        {
            pool.release(lease);
        }
    }
}

fn write_data_parts<S: Write + RecordAlignment>(
    stream: &mut S,
    headers: &[[u8; 8]; DATA_BATCH],
    header_lengths: &[usize; DATA_BATCH],
    payloads: &[&[u8]; DATA_BATCH],
    count: usize,
) -> Result<(), String> {
    let mut parts: [&[u8]; 2 * DATA_BATCH] = [&[]; 2 * DATA_BATCH];
    for index in 0..count {
        parts[2 * index] = &headers[index][..header_lengths[index]];
        parts[2 * index + 1] = payloads[index];
    }
    stream
        .write_all_slices(&parts[..2 * count])
        .map_err(|error| error.to_string())
}

fn connect_packet<S: Read + Write>(conn: &mut wire::Conn<S>) -> Result<(u16, Bytes), String> {
    match conn.read_packet() {
        Ok(packet) => Ok(packet),
        Err(wire::Error::InvalidControl(message)) => {
            let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_INVALID_FRAME);
            Err(message)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn connect_client<S: Read + Write>(conn: &mut wire::Conn<S>) -> Result<(), String> {
    conn.write_control(CALL_CONNECT_REQUEST)?;
    let (message, packet) = connect_packet(conn)?;
    match message {
        CALL_CONNECT_ACK => {
            if let Err(error) = conn.check_ack(&packet) {
                let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_INVALID_FRAME);
                return Err(error.to_string());
            }
            Ok(())
        }
        CALL_CONNECT_NAK => {
            let error = wire::status_error(&packet);
            let _ = conn.write_control(CALL_ABORT);
            Err(error.err().map_or_else(
                || "SSTP connect request rejected".to_owned(),
                |error| error.to_string(),
            ))
        }
        CALL_ABORT => {
            let _ = conn.write_control(CALL_ABORT);
            Err(wire::status_error(&packet)
                .err()
                .map_or_else(|| "SSTP peer aborted".to_owned(), |error| error.to_string()))
        }
        CALL_DISCONNECT => {
            let _ = conn.write_control(CALL_DISCONNECT_ACK);
            Err(wire::status_error(&packet).err().map_or_else(
                || "SSTP peer disconnected".to_owned(),
                |error| error.to_string(),
            ))
        }
        _ => {
            let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_UNEXPECTED_FRAME);
            Err(format!("unexpected SSTP connect message: {message}"))
        }
    }
}

fn connect_server<S: Read + Write>(conn: &mut wire::Conn<S>) -> Result<(), String> {
    let mut retries = 0;
    loop {
        let (message, packet) = connect_packet(conn)?;
        match message {
            CALL_CONNECT_REQUEST => match conn.check_request(&packet) {
                Ok(()) => {
                    conn.write_control(CALL_CONNECT_ACK)?;
                    return Ok(());
                }
                Err(wire::Error::RequestRejected) if retries < 3 => {
                    retries += 1;
                }
                Err(wire::Error::RequestRejected) => {
                    let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_RETRY_COUNT_EXCEEDED);
                    return Err("SSTP connect request rejected".to_owned());
                }
                Err(error @ wire::Error::InvalidControl(_)) => {
                    let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_INVALID_FRAME);
                    return Err(error.to_string());
                }
                Err(error) => return Err(error.to_string()),
            },
            CALL_ABORT => {
                let _ = conn.write_control(CALL_ABORT);
                return Err(wire::status_error(&packet)
                    .err()
                    .map_or_else(|| "SSTP peer aborted".to_owned(), |error| error.to_string()));
            }
            CALL_DISCONNECT => {
                let _ = conn.write_control(CALL_DISCONNECT_ACK);
                return Err(wire::status_error(&packet).err().map_or_else(
                    || "SSTP peer disconnected".to_owned(),
                    |error| error.to_string(),
                ));
            }
            _ => {
                let _ = conn.write_status(CALL_ABORT, 0, wire::STATUS_UNEXPECTED_FRAME);
                return Err(format!("unexpected SSTP connect message: {message}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn tick_refreshes_configuration_after_search_domain_expiry() {
        let now = Instant::now();
        let mut call = Call {
            conn: wire::Conn::test(Cursor::new(Vec::new())),
            link: ppp::Link::new(auth::AuthConfig::default(), 1500, now),
            setup: Setup::Client { mppe: false },
            server: false,
            mtu: 1500,
            certificate: Vec::new(),
            network_started: true,
            connected: true,
            username: String::new(),
            lease: None,
            discovery: Some(Discovery::Host(Box::new(
                ip::Host::expiring_search_domain(now),
            ))),
            link_mtu: 1500,
            configuration: ip::DiscoveryConfig::default(),
            deadline: now + Duration::from_secs(120),
            echo_pending: false,
        };
        call.update_configuration();
        assert_eq!(call.configuration().search_domains.len(), 1);
        assert_eq!(call.configuration().search_domains[0], "corp.example");
        call.tick(now + Duration::from_secs(11)).unwrap();
        assert!(call.configuration().search_domains.is_empty());
    }
}
