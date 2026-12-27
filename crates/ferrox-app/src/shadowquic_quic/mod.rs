#![allow(
    dead_code,
    clippy::assigning_clones,
    clippy::borrow_deref_ref,
    clippy::cast_precision_loss,
    clippy::clone_on_ref_ptr,
    clippy::collapsible_if,
    clippy::explicit_auto_deref,
    clippy::explicit_iter_loop,
    clippy::field_reassign_with_default,
    clippy::if_not_else,
    clippy::items_after_statements,
    clippy::manual_clamp,
    clippy::manual_is_multiple_of,
    clippy::manual_let_else,
    clippy::manual_memcpy,
    clippy::manual_range_contains,
    clippy::many_single_char_names,
    clippy::match_like_matches_macro,
    clippy::match_same_arms,
    clippy::missing_const_for_fn,
    clippy::needless_collect,
    clippy::needless_continue,
    clippy::needless_pass_by_value,
    clippy::needless_range_loop,
    clippy::option_if_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::redundant_else,
    clippy::ref_option,
    clippy::return_self_not_must_use,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names,
    clippy::single_match,
    clippy::single_match_else,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::suboptimal_flops,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::type_complexity,
    clippy::unchecked_time_subtraction,
    clippy::unnested_or_patterns,
    clippy::unnecessary_lazy_evaluations,
    clippy::unnecessary_wraps,
    clippy::unused_self
)]

pub mod congestion;
mod core;
pub mod crypto;
pub mod transport_parameters;
pub(crate) mod types;
mod wire;

pub use core::{Chunk, Chunks, Connection, Datagrams, RecvStream, SendStream, Streams};
pub use types::*;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use bytes::BytesMut;
use ring::rand::{SecureRandom, SystemRandom};

const LOCAL_CID_LEN: usize = 8;

pub struct Endpoint {
    config: Arc<EndpointConfig>,
    server_config: Option<Arc<ServerConfig>>,
    connections: HashMap<Vec<u8>, ConnectionHandle>,
    next_handle: usize,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("connections", &self.connections.len())
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    pub fn new(
        config: Arc<EndpointConfig>,
        server_config: Option<Arc<ServerConfig>>,
        _allow_mtud: bool,
    ) -> Self {
        Self {
            config,
            server_config,
            connections: HashMap::new(),
            next_handle: 0,
        }
    }

    pub fn set_server_config(&mut self, config: Option<Arc<ServerConfig>>) {
        self.server_config = config;
    }

    pub(crate) fn supports_version(&self, version: u32) -> bool {
        self.config.supported_versions.contains(&version)
    }

    pub(crate) fn max_udp_payload(&self) -> usize {
        usize::try_from(self.config.max_udp_payload_size.into_inner())
            .unwrap_or(1200)
            .max(usize::from(INITIAL_MTU))
    }

    fn allocate_handle(&mut self) -> ConnectionHandle {
        let handle = ConnectionHandle(self.next_handle);
        self.next_handle = self.next_handle.wrapping_add(1);
        handle
    }

    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if !self.supports_version(config.version) {
            return Err(ConnectError::UnsupportedVersion);
        }
        let local_cid = random_bytes(LOCAL_CID_LEN);
        let remote_cid = random_bytes(LOCAL_CID_LEN);
        let conn = Connection::new_client(
            now,
            &config,
            server_name,
            remote,
            None,
            self,
            local_cid.clone(),
            remote_cid,
        )?;
        let handle = self.allocate_handle();
        self.connections.insert(local_cid, handle);
        Ok((handle, conn))
    }

    pub fn accept(
        &mut self,
        incoming: Incoming,
        now: Instant,
        out: &mut Vec<u8>,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<(ConnectionHandle, Connection), Box<AcceptError>> {
        let Some(config) = server_config.or_else(|| self.server_config.clone()) else {
            return Err(Box::new(AcceptError {
                cause: ConnectionError::TransportError(TransportError::new(
                    TransportErrorCode::CONNECTION_REFUSED,
                    "no server config".to_owned(),
                )),
                response: Vec::new(),
            }));
        };
        let local_cid = random_bytes(LOCAL_CID_LEN);
        let handle = self.allocate_handle();
        match Connection::new_server(now, &config, &incoming, local_cid.clone(), self) {
            Ok(conn) => {
                self.connections.insert(local_cid, handle);
                Ok((handle, conn))
            }
            Err(error) => {
                if !error.response.is_empty() {
                    out.clear();
                    out.extend_from_slice(&incoming.datagram);
                }
                Err(error)
            }
        }
    }

    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<u8>,
        data: BytesMut,
        out: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        if data.is_empty() {
            return None;
        }
        if data[0] & 0x80 != 0 {
            let header = wire::parse_long_header(&data)?;
            if header.version == 0 {
                let handle = *self.connections.get(header.dcid.as_bytes())?;
                return Some(DatagramEvent::ConnectionEvent(
                    handle,
                    datagram_event(now, remote, local_ip, data),
                ));
            }
            if let Some(handle) = self.connections.get(header.dcid.as_bytes()).copied() {
                return Some(DatagramEvent::ConnectionEvent(
                    handle,
                    datagram_event(now, remote, local_ip, data),
                ));
            }
            if self.server_config.is_some() && !self.supports_version(header.version) {
                build_version_negotiation(&self.config, &header, out);
                return Some(DatagramEvent::Response(Transmit {
                    destination: remote,
                    ecn,
                    size: out.len(),
                    segment_size: None,
                    src_ip: local_ip,
                }));
            }
            if self.server_config.is_some()
                && header.packet_type == 0
                && self.supports_version(header.version)
            {
                return Some(DatagramEvent::NewConnection(Incoming {
                    remote,
                    local_ip,
                    datagram: data,
                    version: header.version,
                    dst_cid: header.dcid,
                    src_cid: header.scid,
                }));
            }
            return None;
        }
        let end = 1usize.checked_add(LOCAL_CID_LEN)?;
        let key = data.get(1..end)?;
        let handle = *self.connections.get(key)?;
        Some(DatagramEvent::ConnectionEvent(
            handle,
            datagram_event(now, remote, local_ip, data),
        ))
    }

    pub fn handle_event(
        &mut self,
        _handle: ConnectionHandle,
        _event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        None
    }
}

fn datagram_event(
    now: Instant,
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    datagram: BytesMut,
) -> ConnectionEvent {
    ConnectionEvent(Some(ConnectionEventInner::Datagram(
        DatagramConnectionEvent {
            now,
            remote,
            local_ip,
            datagram,
        },
    )))
}

fn build_version_negotiation(
    config: &EndpointConfig,
    header: &wire::LongHeader,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.push(0x80);
    out.extend_from_slice(&[0u8; 4]);
    out.push(u8::try_from(header.scid.len()).unwrap_or(0));
    out.extend_from_slice(header.scid.as_bytes());
    out.push(u8::try_from(header.dcid.len()).unwrap_or(0));
    out.extend_from_slice(header.dcid.as_bytes());
    for version in &config.supported_versions {
        out.extend_from_slice(&version.to_be_bytes());
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; len];
    let _ = rng.fill(&mut bytes);
    bytes
}
