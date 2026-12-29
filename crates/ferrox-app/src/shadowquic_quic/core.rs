use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rustls::quic::{DirectionalKeys, HeaderProtectionKey, Keys, PacketKey, PacketKeySet};

use super::congestion::Controller;
use super::crypto::{self, Session};
use super::transport_parameters::TransportParameters;
use super::types::{
    AcceptError, ApplicationClose, ClosedStream, ConnectionClose, ConnectionError, ConnectionEvent,
    ConnectionEventInner, ConnectionStats, DatagramConnectionEvent, Dir, EndpointEvent, Event,
    INITIAL_MTU, Incoming, JlsAuthInner, PathStats, ReadError, ReadableError, RttEstimator,
    SendDatagramError, Side, StreamEvent, StreamId, Transmit, TransportConfig, TransportError,
    TransportErrorCode, UdpStats, VarInt, WriteError, build_transport_parameters,
};
use super::wire::{self, Frame, Space};

const PRE_PTO: Duration = Duration::from_millis(1);

pub struct Connection {
    side: Side,
    version: u32,
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    local_cid: Vec<u8>,
    remote_cid: Vec<u8>,
    original_dst_cid: Vec<u8>,
    remote_cid_updated: bool,
    transport: Arc<TransportConfig>,
    crypto: Box<dyn Session>,
    keys: KeyState,
    highest_space: Space,
    spaces: [SpaceState; 3],
    streams: BTreeMap<StreamId, StreamState>,
    accept_bidi: VecDeque<StreamId>,
    accept_uni: VecDeque<StreamId>,
    next_local_bidi: u64,
    next_local_uni: u64,
    next_remote_bidi: u64,
    next_remote_uni: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    peer_max_stream_data_bidi_local: u64,
    peer_max_stream_data_bidi_remote: u64,
    peer_max_stream_data_uni: u64,
    peer_max_data: u64,
    conn_tx_reserved: u64,
    local_max_data: u64,
    conn_rx_consumed: u64,
    conn_rx_received: u64,
    conn_window: u64,
    stream_window: u64,
    peer_ack_delay_exponent: u64,
    peer_max_datagram_frame_size: Option<u64>,
    datagrams_send: VecDeque<Bytes>,
    datagrams_send_len: usize,
    datagrams_recv: VecDeque<Bytes>,
    datagrams_recv_len: usize,
    datagram_recv_limit: Option<usize>,
    params_applied: bool,
    connected: bool,
    handshake_done_sent: bool,
    close: Option<CloseState>,
    closed: bool,
    lost_emitted: bool,
    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEvent>,
    rtt: RttEstimator,
    congestion: Box<dyn Controller>,
    bytes_in_flight: u64,
    pto_count: u32,
    loss_time: Option<Instant>,
    pto_probe: bool,
    idle_timeout: Option<Duration>,
    keep_alive: Option<Duration>,
    last_activity: Instant,
    last_send: Instant,
    current_mtu: u16,
    stats_lost_packets: u64,
    stats_sent_packets: u64,
    stats_congestion_events: u64,
    app_limited: bool,
    generation: u64,
}

struct KeyState {
    initial: Option<Keys>,
    handshake: Option<Keys>,
    data: Option<Keys>,
    data_phase: bool,
    data_next: Option<PacketKeySet>,
    data_prev: Option<Box<dyn PacketKey>>,
}

struct CloseState {
    transport: bool,
    error_code: u64,
    frame_type: Option<u64>,
    reason: String,
    sent: bool,
}

struct CryptoRecv {
    next: u64,
    out_of_order: BTreeMap<u64, Bytes>,
    ready: Vec<u8>,
}

struct CryptoState {
    send_buf: Vec<u8>,
    send_offset: u64,
    retransmit: VecDeque<(u64, u64)>,
    recv: CryptoRecv,
}

#[derive(Clone)]
struct SentPacket {
    time_sent: Instant,
    size: u64,
    ack_eliciting: bool,
    in_flight: bool,
    frames: Vec<SentFrame>,
}

#[derive(Clone)]
enum SentFrame {
    Crypto {
        offset: u64,
        len: u64,
    },
    Stream {
        id: StreamId,
        offset: u64,
        len: u64,
        fin: bool,
    },
    Control(Frame),
}

struct SpaceState {
    sent: BTreeMap<u64, SentPacket>,
    next_pn: u64,
    largest_acked: Option<u64>,
    largest_recv_pn: Option<u64>,
    received: BTreeSet<u64>,
    ack_pending: bool,
    crypto: CryptoState,
    control: VecDeque<Frame>,
    discarded: bool,
}

impl SpaceState {
    fn new() -> Self {
        Self {
            sent: BTreeMap::new(),
            next_pn: 0,
            largest_acked: None,
            largest_recv_pn: None,
            received: BTreeSet::new(),
            ack_pending: false,
            crypto: CryptoState {
                send_buf: Vec::new(),
                send_offset: 0,
                retransmit: VecDeque::new(),
                recv: CryptoRecv {
                    next: 0,
                    out_of_order: BTreeMap::new(),
                    ready: Vec::new(),
                },
            },
            control: VecDeque::new(),
            discarded: false,
        }
    }

    fn build_ack(&self) -> Option<Frame> {
        let largest = self.largest_recv_pn?;
        let mut iter = self.received.iter().rev();
        let &top = iter.next()?;
        let first_high = top;
        let mut block_high = top;
        let mut block_low = top;
        let mut first_low = None;
        let mut prev_low = 0;
        let mut completed = 0usize;
        let mut ranges = Vec::new();
        for &pn in iter {
            if pn + 1 == block_low {
                block_low = pn;
                continue;
            }
            if first_low.is_none() {
                first_low = Some(block_low);
            } else {
                ranges.push((prev_low - block_high - 2, block_high - block_low));
            }
            prev_low = block_low;
            completed += 1;
            if completed >= 32 {
                break;
            }
            block_high = pn;
            block_low = pn;
        }
        if completed < 32 {
            if first_low.is_none() {
                first_low = Some(block_low);
            } else {
                ranges.push((prev_low - block_high - 2, block_high - block_low));
            }
        }
        let first_low = first_low?;
        Some(Frame::Ack {
            largest: largest.max(first_high),
            delay: 0,
            first_range: first_high - first_low,
            ranges,
            ecn: None,
        })
    }
}

struct Retransmit {
    offset: u64,
    len: usize,
    fin: bool,
}

struct StreamTx {
    next_offset: u64,
    sent_offset: u64,
    send_base: u64,
    buffer: VecDeque<u8>,
    acked: BTreeMap<u64, u64>,
    retransmit: VecDeque<Retransmit>,
    fin_requested: bool,
    fin_sent: bool,
    fin_acked: bool,
    reset: Option<(u64, u64)>,
    max_data: u64,
}

struct StreamRx {
    buffered: VecDeque<Bytes>,
    read_offset: u64,
    buffered_end: u64,
    highest: u64,
    out_of_order: BTreeMap<u64, Bytes>,
    final_size: Option<u64>,
    reset: Option<u64>,
    stopped: Option<u64>,
    max_data: u64,
    window: u64,
}

struct StreamState {
    tx: Option<StreamTx>,
    rx: Option<StreamRx>,
}

fn random_bytes(len: usize) -> Vec<u8> {
    let rng = ring::rand::SystemRandom::new();
    let mut out = vec![0u8; len];
    let _ = ring::rand::SecureRandom::fill(&rng, &mut out);
    out
}

fn unreachable_crypto() -> TransportError {
    TransportError::new(
        TransportErrorCode::AEAD_LIMIT_REACHED,
        "crypto failure".to_owned(),
    )
}

fn encode_packet(
    keys: &DirectionalKeys,
    space: Space,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    key_phase: bool,
    mut payload: Vec<u8>,
    target_size: Option<usize>,
) -> Result<Vec<u8>, TransportError> {
    const PN_LEN: usize = 4;
    const TAG_LEN: usize = 16;
    let long = space != Space::Data;
    let pn_bytes = (pn as u32).to_be_bytes();
    let fixed = if long {
        let mut fixed = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
        if space == Space::Initial {
            fixed += VarInt(token.len() as u64).size() + token.len();
        }
        fixed
    } else {
        1 + dcid.len()
    };
    if let Some(target) = target_size {
        let overhead = fixed + PN_LEN + TAG_LEN;
        if target > overhead {
            let mut capacity = target - overhead;
            while capacity > 0
                && fixed
                    + VarInt((PN_LEN + capacity + TAG_LEN) as u64).size()
                    + PN_LEN
                    + capacity
                    + TAG_LEN
                    > target
            {
                capacity -= 1;
            }
            if payload.len() <= capacity {
                payload.resize(capacity, 0);
            }
        }
    }
    let payload_len = payload.len();
    let length_len = if long {
        VarInt((PN_LEN + payload_len + TAG_LEN) as u64).size()
    } else {
        0
    };
    let mut packet = Vec::with_capacity(fixed + length_len + PN_LEN + payload_len + TAG_LEN);
    if long {
        let packet_type = wire::long_packet_type(space);
        packet.push(0xc0 | (packet_type << 4) | ((PN_LEN - 1) as u8));
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(dcid.len() as u8);
        packet.extend_from_slice(dcid);
        packet.push(scid.len() as u8);
        packet.extend_from_slice(scid);
        if space == Space::Initial {
            VarInt(token.len() as u64).encode(&mut packet);
            packet.extend_from_slice(token);
        }
        VarInt((PN_LEN + payload_len + TAG_LEN) as u64).encode(&mut packet);
    } else {
        packet.push(0x40 | ((PN_LEN - 1) as u8) | if key_phase { 0x04 } else { 0 });
        packet.extend_from_slice(dcid);
    }
    let pn_offset = packet.len();
    packet.extend_from_slice(&pn_bytes);
    let payload_start = packet.len();
    packet.extend_from_slice(&payload);
    let tag = {
        let (head, tail) = packet.split_at_mut(payload_start);
        keys.packet
            .encrypt_in_place(pn, head, &mut tail[..payload_len])
            .map_err(|_| unreachable_crypto())?
    };
    packet.truncate(payload_start + payload_len);
    packet.extend_from_slice(tag.as_ref());
    let sample_start = pn_offset + 4;
    let sample_len = keys.header.sample_len();
    if sample_start + sample_len > packet.len() {
        return Err(TransportError::new(
            TransportErrorCode::INTERNAL_ERROR,
            "packet too short for header protection".to_owned(),
        ));
    }
    let mut sample = [0u8; 32];
    sample[..sample_len].copy_from_slice(&packet[sample_start..sample_start + sample_len]);
    let (head, tail) = packet.split_at_mut(pn_offset);
    let first = &mut head[0];
    let pn_slice = &mut tail[..PN_LEN];
    keys.header
        .encrypt_in_place(&sample[..sample_len], first, pn_slice)
        .map_err(|_| unreachable_crypto())?;
    Ok(packet)
}

fn reconstruct_pn(truncated: u64, pn_len: usize, largest: Option<u64>) -> u64 {
    let expected = largest.map_or(0, |value| value.wrapping_add(1));
    let bits = pn_len * 8;
    let window = 1u64 << bits;
    let half = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + half <= expected && candidate < (1u64 << 62).wrapping_sub(window) {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

struct UnprotectedPacket {
    header: Vec<u8>,
    payload: Vec<u8>,
    pn: u64,
    key_phase: bool,
}

fn unprotect_packet(
    header_key: &dyn HeaderProtectionKey,
    space: Space,
    packet: &[u8],
    pn_offset: usize,
    packet_end: usize,
    largest_recv: Option<u64>,
) -> Option<UnprotectedPacket> {
    if packet_end > packet.len() || pn_offset + 4 > packet_end {
        return None;
    }
    let sample_len = header_key.sample_len();
    let sample_start = pn_offset + 4;
    if sample_start + sample_len > packet_end {
        return None;
    }
    let sample = &packet[sample_start..sample_start + sample_len];
    let mut first = packet[0];
    let mut pn_buf = [
        packet[pn_offset],
        packet[pn_offset + 1],
        packet[pn_offset + 2],
        packet[pn_offset + 3],
    ];
    header_key
        .decrypt_in_place(sample, &mut first, &mut pn_buf)
        .ok()?;
    let pn_len = usize::from(first & 0x03) + 1;
    let payload_start = pn_offset + pn_len;
    if payload_start > packet_end {
        return None;
    }
    let mut truncated = 0u64;
    for byte in &pn_buf[..pn_len] {
        truncated = (truncated << 8) | u64::from(*byte);
    }
    let pn = reconstruct_pn(truncated, pn_len, largest_recv);
    let mut header = Vec::with_capacity(payload_start);
    header.push(first);
    header.extend_from_slice(&packet[1..pn_offset]);
    header.extend_from_slice(&pn_buf[..pn_len]);
    let payload = packet[payload_start..packet_end].to_vec();
    Some(UnprotectedPacket {
        header,
        payload,
        pn,
        key_phase: space == Space::Data && (first & 0x04) != 0,
    })
}

fn open_packet(key: &dyn PacketKey, pn: u64, header: &[u8], payload: &mut Vec<u8>) -> bool {
    let Ok(plain) = key.decrypt_in_place(pn, header, payload) else {
        return false;
    };
    let len = plain.len();
    payload.truncate(len);
    true
}

fn receive_crypto(recv: &mut CryptoRecv, offset: u64, data: Bytes) {
    let Some(end) = offset.checked_add(data.len() as u64) else {
        return;
    };
    if end <= recv.next {
        return;
    }
    let mut start = offset;
    let mut slice = data;
    if start < recv.next {
        let skip = usize::try_from(recv.next - start).unwrap_or(usize::MAX);
        if skip >= slice.len() {
            return;
        }
        slice = slice.slice(skip..);
        start = recv.next;
    }
    if start == recv.next {
        recv.ready.extend_from_slice(&slice);
        recv.next = end;
        while let Some((&ooo_offset, _)) = recv.out_of_order.first_key_value() {
            if ooo_offset > recv.next {
                break;
            }
            let Some(ooo_data) = recv.out_of_order.remove(&ooo_offset) else {
                break;
            };
            let ooo_end = ooo_offset + ooo_data.len() as u64;
            if ooo_end > recv.next {
                let skip = usize::try_from(recv.next - ooo_offset).unwrap_or(usize::MAX);
                recv.ready.extend_from_slice(&ooo_data[skip..]);
                recv.next = ooo_end;
            }
        }
    } else {
        recv.out_of_order.insert(start, slice);
    }
}

fn remove_acked(
    sent: &mut BTreeMap<u64, SentPacket>,
    high: u64,
    low: u64,
    acked: &mut Vec<(u64, SentPacket)>,
) {
    while let Some((&pn, _)) = sent.range(low..=high).next() {
        let Some(packet) = sent.remove(&pn) else {
            break;
        };
        acked.push((pn, packet));
    }
}

impl Connection {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_client(
        now: Instant,
        config: &super::types::ClientConfig,
        server_name: &str,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        endpoint: &super::Endpoint,
        local_cid: Vec<u8>,
        initial_dst_cid: Vec<u8>,
    ) -> Result<Self, super::types::ConnectError> {
        let transport = Arc::clone(&config.transport);
        let mut conn = Self::base(
            now,
            Side::Client,
            config.version,
            remote,
            local_ip,
            local_cid.clone(),
            initial_dst_cid.clone(),
            initial_dst_cid.clone(),
            transport,
            endpoint.max_udp_payload(),
        )?;
        let params = build_transport_parameters(
            &conn.transport,
            Side::Client,
            &super::types::ConnectionId::new(&local_cid),
            None,
            None,
            endpoint.max_udp_payload() as u64,
        );
        let session = config
            .crypto
            .clone()
            .start_session(config.version, server_name, &params)?;
        conn.install_session(session);
        conn.pump_tls(now)
            .map_err(super::types::ConnectError::TransportError)?;
        Ok(conn)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_server(
        now: Instant,
        config: &super::types::ServerConfig,
        incoming: &Incoming,
        local_cid: Vec<u8>,
        endpoint: &super::Endpoint,
    ) -> Result<Self, Box<AcceptError>> {
        let transport = Arc::clone(&config.transport);
        let mut conn = match Self::base(
            now,
            Side::Server,
            incoming.version,
            incoming.remote,
            incoming.local_ip,
            local_cid.clone(),
            incoming.src_cid.as_bytes().to_vec(),
            incoming.dst_cid.as_bytes().to_vec(),
            transport,
            endpoint.max_udp_payload(),
        ) {
            Ok(conn) => conn,
            Err(error) => {
                return Err(Box::new(AcceptError {
                    cause: ConnectionError::from(error),
                    response: Vec::new(),
                }));
            }
        };
        let reset_token = {
            let token = random_bytes(16);
            let mut out = [0u8; 16];
            out.copy_from_slice(&token);
            out
        };
        let params = build_transport_parameters(
            &conn.transport,
            Side::Server,
            &super::types::ConnectionId::new(&local_cid),
            Some(super::types::ConnectionId::new(incoming.dst_cid.as_bytes())),
            Some(reset_token),
            endpoint.max_udp_payload() as u64,
        );
        let session = config
            .crypto
            .clone()
            .start_session(incoming.version, &params);
        conn.install_session(session);
        conn.handle_datagram(
            now,
            incoming.remote,
            incoming.local_ip,
            incoming.datagram.clone(),
        );
        if conn.crypto.is_jls_enabled() && conn.crypto.is_jls() == Some(false) {
            let upstream = conn.crypto.jls_upstream_addr();
            let size = incoming.datagram.len();
            let mut response = Vec::new();
            if size > 0 {
                response.push(Transmit {
                    destination: incoming.remote,
                    ecn: None,
                    size,
                    segment_size: None,
                    src_ip: None,
                });
            }
            let error = AcceptError {
                cause: ConnectionError::JlsAuthFailed(JlsAuthInner {
                    upstream_addr: upstream,
                    remote_addr: incoming.remote,
                }),
                response,
            };
            return Err(Box::new(error));
        }
        Ok(conn)
    }

    #[allow(clippy::too_many_arguments)]
    fn base(
        now: Instant,
        side: Side,
        version: u32,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        local_cid: Vec<u8>,
        remote_cid: Vec<u8>,
        original_dst_cid: Vec<u8>,
        transport: Arc<TransportConfig>,
        max_udp_payload: usize,
    ) -> Result<Self, TransportError> {
        let configured_initial = transport.initial_mtu.max(transport.min_mtu);
        let mtu_upper = transport
            .mtu_discovery_config
            .as_ref()
            .map_or(configured_initial, |config| {
                config.upper_bound.max(configured_initial)
            });
        let initial_mtu = configured_initial
            .max(INITIAL_MTU)
            .min(mtu_upper)
            .min(u16::try_from(max_udp_payload).unwrap_or(u16::MAX));
        let current_mtu = initial_mtu.max(INITIAL_MTU);
        let controller =
            Arc::clone(&transport.congestion_controller_factory).build(now, current_mtu);
        let local_window = transport.stream_receive_window.into_inner();
        let conn_window = transport.receive_window.into_inner();
        let idle_timeout = transport
            .max_idle_timeout
            .map(VarInt::into_inner)
            .filter(|value| *value > 0)
            .map(Duration::from_millis);
        Ok(Self {
            side,
            version,
            remote,
            local_ip,
            local_cid,
            remote_cid,
            original_dst_cid,
            remote_cid_updated: side == Side::Server,
            transport: Arc::clone(&transport),
            crypto: Box::new(NoSession),
            keys: KeyState {
                initial: None,
                handshake: None,
                data: None,
                data_phase: false,
                data_next: None,
                data_prev: None,
            },
            highest_space: Space::Initial,
            spaces: [SpaceState::new(), SpaceState::new(), SpaceState::new()],
            streams: BTreeMap::new(),
            accept_bidi: VecDeque::new(),
            accept_uni: VecDeque::new(),
            next_local_bidi: 0,
            next_local_uni: 0,
            next_remote_bidi: 0,
            next_remote_uni: 0,
            local_max_streams_bidi: transport.max_concurrent_bidi_streams.into_inner(),
            local_max_streams_uni: transport.max_concurrent_uni_streams.into_inner(),
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            peer_max_stream_data_bidi_local: 0,
            peer_max_stream_data_bidi_remote: 0,
            peer_max_stream_data_uni: 0,
            peer_max_data: 0,
            conn_tx_reserved: 0,
            local_max_data: conn_window,
            conn_rx_consumed: 0,
            conn_rx_received: 0,
            conn_window,
            stream_window: local_window,
            peer_ack_delay_exponent: 3,
            peer_max_datagram_frame_size: None,
            datagrams_send: VecDeque::new(),
            datagrams_send_len: 0,
            datagrams_recv: VecDeque::new(),
            datagrams_recv_len: 0,
            datagram_recv_limit: transport.datagram_receive_buffer_size,
            params_applied: false,
            connected: false,
            handshake_done_sent: false,
            close: None,
            closed: false,
            lost_emitted: false,
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            rtt: RttEstimator::new(transport.initial_rtt),
            congestion: controller,
            bytes_in_flight: 0,
            pto_count: 0,
            loss_time: None,
            pto_probe: false,
            idle_timeout,
            keep_alive: transport.keep_alive_interval,
            last_activity: now,
            last_send: now,
            current_mtu,
            stats_lost_packets: 0,
            stats_sent_packets: 0,
            stats_congestion_events: 0,
            app_limited: false,
            generation: 0,
        })
    }

    fn install_session(&mut self, session: Box<dyn Session>) {
        let initial = session.initial_keys(
            super::types::ConnectionId::new(&self.original_dst_cid),
            self.side,
        );
        self.keys.initial = Some(initial);
        self.crypto = session;
    }

    pub fn handle_event(&mut self, event: ConnectionEvent) {
        if let Some(ConnectionEventInner::Datagram(DatagramConnectionEvent {
            now,
            remote,
            local_ip,
            datagram,
        })) = event.0
        {
            self.handle_datagram(now, remote, local_ip, datagram);
        }
    }

    pub fn poll_endpoint_events(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front()
    }

    pub fn poll(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn is_closed(&self) -> bool {
        self.closed || self.close.is_some()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn crypto_session(&self) -> &dyn Session {
        &*self.crypto
    }

    fn rotate_data_keys(&mut self, phase: bool) {
        let Some(next) = self.keys.data_next.take() else {
            return;
        };
        let Some(old) = self.keys.data.take() else {
            return;
        };
        let Keys { local, remote } = old;
        let DirectionalKeys {
            header: local_header,
            packet: _,
        } = local;
        let DirectionalKeys {
            header: remote_header,
            packet: remote_packet,
        } = remote;
        self.keys.data_prev = Some(remote_packet);
        self.keys.data = Some(Keys {
            local: DirectionalKeys {
                header: local_header,
                packet: next.local,
            },
            remote: DirectionalKeys {
                header: remote_header,
                packet: next.remote,
            },
        });
        self.keys.data_phase = phase;
        self.keys.data_next = self.crypto.next_1rtt_keys();
    }

    pub fn stats(&self) -> ConnectionStats {
        let metrics = self.congestion.metrics();
        ConnectionStats {
            path: PathStats {
                current_mtu: self.current_mtu,
                rtt: self.rtt.get(),
                min_rtt: self.rtt.min(),
                lost_packets: self.stats_lost_packets,
                sent_packets: self.stats_sent_packets,
                congestion_events: self.stats_congestion_events,
                cwnd: metrics.congestion_window,
                bandwidth_estimate: metrics.bandwidth_estimate,
            },
            udp_tx: UdpStats::default(),
            udp_rx: UdpStats::default(),
        }
    }

    pub fn close(&mut self, _now: Instant, error_code: VarInt, reason: Bytes) {
        if self.close.is_some() || self.closed {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.close = Some(CloseState {
            transport: false,
            error_code: error_code.into_inner(),
            frame_type: None,
            reason: String::from_utf8_lossy(&reason).into_owned(),
            sent: false,
        });
        self.closed = true;
        if !self.lost_emitted {
            self.lost_emitted = true;
            self.events.push_back(Event::ConnectionLost {
                reason: ConnectionError::LocallyClosed,
            });
        }
    }

    fn fail(&mut self, now: Instant, error: ConnectionError, send_close: bool) {
        self.generation = self.generation.wrapping_add(1);
        if send_close && self.close.is_none() {
            let (transport, code, frame_type, reason) = match &error {
                ConnectionError::TransportError(error) => {
                    (true, error.code.0, error.frame, error.reason.clone())
                }
                ConnectionError::ApplicationClosed(close) => (
                    false,
                    close.error_code.into_inner(),
                    None,
                    close.reason.clone(),
                ),
                _ => (true, TransportErrorCode::NO_ERROR.0, None, String::new()),
            };
            self.close = Some(CloseState {
                transport,
                error_code: code,
                frame_type,
                reason,
                sent: false,
            });
        }
        self.closed = true;
        self.last_activity = now;
        if !self.lost_emitted {
            self.lost_emitted = true;
            self.events
                .push_back(Event::ConnectionLost { reason: error });
        }
    }

    fn pump_tls(&mut self, now: Instant) -> Result<(), TransportError> {
        loop {
            let mut progressed = false;
            for index in 0..3 {
                if self.spaces[index].discarded {
                    continue;
                }
                let data = std::mem::take(&mut self.spaces[index].crypto.recv.ready);
                if !data.is_empty() {
                    let space = match index {
                        0 => rustls::quic::Space::Initial,
                        1 => rustls::quic::Space::Handshake,
                        _ => rustls::quic::Space::ApplicationData,
                    };
                    self.crypto.read_handshake(&data, space)?;
                    progressed = true;
                }
            }
            loop {
                let space = self.highest_space;
                let index = space.index();
                let mut outgoing = Vec::new();
                let keys = self.crypto.write_handshake(&mut outgoing);
                if !outgoing.is_empty() {
                    self.spaces[index]
                        .crypto
                        .send_buf
                        .extend_from_slice(&outgoing);
                    progressed = true;
                }
                if let Some(keys) = keys {
                    match space {
                        Space::Initial => {
                            self.keys.handshake = Some(keys);
                            self.highest_space = Space::Handshake;
                        }
                        Space::Handshake => {
                            self.keys.data = Some(keys);
                            self.keys.data_phase = false;
                            self.keys.data_prev = None;
                            self.keys.data_next = self.crypto.next_1rtt_keys();
                            self.highest_space = Space::Data;
                        }
                        Space::Data => {}
                    }
                    progressed = true;
                }
                if outgoing.is_empty() && self.highest_space == space {
                    break;
                }
            }
            if !self.params_applied {
                if let Some(params) = self.crypto.transport_parameters()? {
                    self.apply_peer_params(params)?;
                    self.params_applied = true;
                    progressed = true;
                }
            }
            if self.params_applied && !self.connected && !self.crypto.is_handshaking() {
                self.connected = true;
                self.events.push_back(Event::Connected);
                if self.side == Side::Server && !self.handshake_done_sent {
                    self.handshake_done_sent = true;
                    self.spaces[Space::Data.index()]
                        .control
                        .push_back(Frame::HandshakeDone);
                }
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        self.last_activity = now;
        Ok(())
    }

    fn apply_peer_params(&mut self, params: TransportParameters) -> Result<(), TransportError> {
        let invalid = |reason: &str| {
            TransportError::new(
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                reason.to_owned(),
            )
        };
        match &params.initial_src_cid {
            Some(cid) if cid.as_bytes() == self.remote_cid.as_slice() => {}
            _ => return Err(invalid("initial_source_connection_id mismatch")),
        }
        if self.side == Side::Server {
            if params.original_dst_cid.is_some() {
                return Err(invalid(
                    "server received original_destination_connection_id",
                ));
            }
        } else {
            match &params.original_dst_cid {
                Some(cid) if cid.as_bytes() == self.original_dst_cid.as_slice() => {}
                _ => return Err(invalid("original_destination_connection_id mismatch")),
            }
            if params.retry_src_cid.is_some() {
                return Err(invalid("client received retry_source_connection_id"));
            }
        }
        self.peer_max_data = params.initial_max_data;
        self.peer_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
        self.peer_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.peer_max_stream_data_uni = params.initial_max_stream_data_uni;
        self.peer_max_streams_bidi = params.initial_max_streams_bidi;
        self.peer_max_streams_uni = params.initial_max_streams_uni;
        self.peer_ack_delay_exponent = params.ack_delay_exponent;
        self.peer_max_datagram_frame_size =
            params.max_datagram_frame_size.filter(|value| *value > 0);
        let peer_idle =
            (params.max_idle_timeout > 0).then(|| Duration::from_millis(params.max_idle_timeout));
        let local_idle = self
            .transport
            .max_idle_timeout
            .map(VarInt::into_inner)
            .filter(|value| *value > 0)
            .map(Duration::from_millis);
        self.idle_timeout = match (local_idle, peer_idle) {
            (Some(local), Some(peer)) => Some(local.min(peer)),
            (Some(local), None) => Some(local),
            (None, Some(peer)) => Some(peer),
            (None, None) => None,
        };
        Ok(())
    }

    fn receive_crypto(&mut self, space_index: usize, offset: u64, data: Bytes) {
        receive_crypto(&mut self.spaces[space_index].crypto.recv, offset, data);
    }

    fn handle_datagram(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        datagram: BytesMut,
    ) {
        if self.closed && self.close.is_none() {
            return;
        }
        let data = datagram.freeze();
        if data.is_empty() {
            return;
        }
        let mut authenticated = false;
        let mut offset = 0usize;
        while offset < data.len() {
            let slice = &data[offset..];
            if slice[0] & 0x80 != 0 {
                let Some(header) = wire::parse_long_header(slice) else {
                    break;
                };
                if header.version == 0 {
                    if self.side == Side::Client {
                        self.handle_version_negotiation(now, slice);
                    }
                    break;
                }
                if header.packet_type == 3 {
                    break;
                }
                if header.version != self.version {
                    break;
                }
                if self.side == Side::Client
                    && header.packet_type == 0
                    && !header.scid.is_empty()
                    && !self.remote_cid_updated
                {
                    self.remote_cid = header.scid.as_bytes().to_vec();
                    self.remote_cid_updated = true;
                }
                if self.side == Side::Server && header.packet_type == 2 {
                    self.discard_space(0);
                }
                let Some(space) = wire::space_from_type(header.packet_type) else {
                    break;
                };
                if space == Space::Data {
                    break;
                }
                authenticated |=
                    self.process_packet(now, space, slice, header.pn_offset, header.packet_end);
                let next = header.packet_end;
                if next == 0 || next > slice.len() {
                    break;
                }
                offset += next;
            } else {
                let pn_offset = 1 + self.local_cid.len();
                if pn_offset > slice.len() {
                    break;
                }
                authenticated |=
                    self.process_packet(now, Space::Data, slice, pn_offset, slice.len());
                break;
            }
        }
        if authenticated {
            self.remote = remote;
            self.local_ip = local_ip;
        }
    }

    fn process_packet(
        &mut self,
        now: Instant,
        space: Space,
        packet: &[u8],
        pn_offset: usize,
        packet_end: usize,
    ) -> bool {
        let index = space.index();
        if self.spaces[index].discarded {
            return false;
        }
        let largest = self.spaces[index].largest_recv_pn;
        let Some(unprotected) = ({
            let keys = match space {
                Space::Initial => self.keys.initial.as_ref(),
                Space::Handshake => self.keys.handshake.as_ref(),
                Space::Data => self.keys.data.as_ref(),
            };
            let Some(keys) = keys else {
                return false;
            };
            unprotect_packet(
                keys.remote.header.as_ref(),
                space,
                packet,
                pn_offset,
                packet_end,
                largest,
            )
        }) else {
            return false;
        };
        let UnprotectedPacket {
            header,
            mut payload,
            pn,
            key_phase,
        } = unprotected;
        let mut rotate = false;
        let opened = if space == Space::Data {
            if key_phase == self.keys.data_phase {
                let Some(keys) = self.keys.data.as_ref() else {
                    return false;
                };
                open_packet(keys.remote.packet.as_ref(), pn, &header, &mut payload)
            } else {
                let mut next_payload = payload.clone();
                let next = self.keys.data_next.as_ref().is_some_and(|next| {
                    open_packet(next.remote.as_ref(), pn, &header, &mut next_payload)
                });
                if next {
                    rotate = true;
                    payload = next_payload;
                    true
                } else {
                    self.keys
                        .data_prev
                        .as_ref()
                        .is_some_and(|prev| open_packet(prev.as_ref(), pn, &header, &mut payload))
                }
            }
        } else {
            let keys = match space {
                Space::Initial => self.keys.initial.as_ref(),
                Space::Handshake => self.keys.handshake.as_ref(),
                Space::Data => None,
            };
            keys.is_some_and(|keys| {
                open_packet(keys.remote.packet.as_ref(), pn, &header, &mut payload)
            })
        };
        if !opened {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        if rotate {
            self.rotate_data_keys(key_phase);
        }
        let plaintext = Bytes::from(payload);
        let frames = match wire::decode_frames(plaintext) {
            Ok(frames) => frames,
            Err(error) => {
                self.fail(now, ConnectionError::TransportError(error), true);
                return true;
            }
        };
        self.last_activity = now;
        if self.spaces[index].received.contains(&pn) {
            self.spaces[index].ack_pending = true;
            return true;
        }
        self.spaces[index].received.insert(pn);
        if self.spaces[index].received.len() > 4096 {
            if let Some(first) = self.spaces[index].received.iter().next().copied() {
                self.spaces[index].received.remove(&first);
            }
        }
        match self.spaces[index].largest_recv_pn {
            Some(largest) if largest >= pn => {}
            _ => {
                self.spaces[index].largest_recv_pn = Some(pn);
            }
        }
        let mut ack_eliciting = false;
        let mut failed = None;
        for frame in frames {
            if frame.is_ack_eliciting() {
                ack_eliciting = true;
            }
            if let Err(error) = self.handle_frame(now, index, frame) {
                failed = Some(error);
                break;
            }
        }
        if ack_eliciting {
            self.spaces[index].ack_pending = true;
        }
        if let Some(error) = failed {
            self.fail(now, ConnectionError::TransportError(error), true);
            return true;
        }
        if let Err(error) = self.pump_tls(now) {
            self.fail(now, ConnectionError::TransportError(error), true);
        }
        true
    }

    fn handle_version_negotiation(&mut self, now: Instant, packet: &[u8]) {
        if self.connected || self.side != Side::Client || packet.len() < 7 {
            return;
        }
        let mut pos = 5usize;
        let Some(&dcid_len) = packet.get(pos) else {
            return;
        };
        pos += 1 + usize::from(dcid_len);
        let Some(&scid_len) = packet.get(pos) else {
            return;
        };
        pos += 1 + usize::from(scid_len);
        let mut supported = false;
        while pos + 4 <= packet.len() {
            let version = u32::from_be_bytes([
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            ]);
            if version == self.version {
                supported = true;
                break;
            }
            pos += 4;
        }
        if !supported {
            self.fail(now, ConnectionError::VersionMismatch, false);
        }
    }

    fn handle_frame(
        &mut self,
        now: Instant,
        space_index: usize,
        frame: Frame,
    ) -> Result<(), TransportError> {
        match frame {
            Frame::Padding | Frame::Ping | Frame::NewConnectionId | Frame::RetireConnectionId => {}
            Frame::Ack {
                largest,
                delay,
                first_range,
                ranges,
                ..
            } => {
                self.on_ack(now, space_index, largest, delay, first_range, &ranges);
            }
            Frame::Crypto { offset, data } => {
                self.receive_crypto(space_index, offset, data);
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                if space_index != 2 {
                    return Err(protocol_violation("STREAM in handshake space"));
                }
                self.on_stream_frame(id, offset, data, fin)?;
            }
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                if space_index != 2 {
                    return Err(protocol_violation("RESET_STREAM in handshake space"));
                }
                self.on_reset_stream(id, error_code, final_size)?;
            }
            Frame::StopSending { id, error_code } => {
                if space_index != 2 {
                    return Err(protocol_violation("STOP_SENDING in handshake space"));
                }
                self.on_stop_sending(id, error_code);
            }
            Frame::MaxData(max) => {
                self.peer_max_data = self.peer_max_data.max(max);
            }
            Frame::MaxStreamData { id, maximum } => {
                if let Some(tx) = self.streams.get_mut(&id).and_then(|s| s.tx.as_mut()) {
                    tx.max_data = tx.max_data.max(maximum);
                }
            }
            Frame::MaxStreams { bidi, maximum } => {
                if bidi {
                    self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(maximum);
                } else {
                    self.peer_max_streams_uni = self.peer_max_streams_uni.max(maximum);
                }
            }
            Frame::PathChallenge(data) => {
                if space_index != 2 {
                    return Err(protocol_violation("PATH_CHALLENGE in handshake space"));
                }
                self.spaces[2].control.push_back(Frame::PathResponse(data));
            }
            Frame::PathResponse(_) => {}
            Frame::ConnectionClose {
                transport,
                error_code,
                reason,
                ..
            } => {
                let error = if transport {
                    ConnectionError::ConnectionClosed(ConnectionClose {
                        error_code: TransportErrorCode(error_code),
                        frame_type: None,
                        reason,
                    })
                } else {
                    ConnectionError::ApplicationClosed(ApplicationClose {
                        error_code: VarInt(error_code),
                        reason,
                    })
                };
                self.fail(now, error, false);
            }
            Frame::HandshakeDone => {
                if space_index != 2 {
                    return Err(protocol_violation("HANDSHAKE_DONE in handshake space"));
                }
                if self.side == Side::Server {
                    return Err(protocol_violation("server received HANDSHAKE_DONE"));
                }
                self.discard_space(0);
                self.discard_space(1);
            }
            Frame::Datagram(data) => {
                if space_index != 2 {
                    return Err(protocol_violation("DATAGRAM in handshake space"));
                }
                let Some(limit) = self.datagram_recv_limit else {
                    return Err(protocol_violation("DATAGRAM received but not enabled"));
                };
                if data.len() <= limit {
                    while self.datagrams_recv_len + data.len() > limit {
                        if let Some(old) = self.datagrams_recv.pop_front() {
                            self.datagrams_recv_len -= old.len();
                        } else {
                            break;
                        }
                    }
                    self.datagrams_recv_len += data.len();
                    self.datagrams_recv.push_back(data);
                    self.events.push_back(Event::DatagramReceived);
                }
            }
            Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::NewToken => {}
        }
        Ok(())
    }

    fn discard_space(&mut self, index: usize) {
        let space = &mut self.spaces[index];
        if space.discarded {
            return;
        }
        let in_flight: u64 = space
            .sent
            .values()
            .filter(|packet| packet.in_flight)
            .map(|packet| packet.size)
            .sum();
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(in_flight);
        space.discarded = true;
        space.sent.clear();
        space.control.clear();
        space.crypto.send_buf.clear();
        space.crypto.retransmit.clear();
        space.crypto.recv.out_of_order.clear();
        space.crypto.recv.ready.clear();
        match index {
            0 => self.keys.initial = None,
            1 => self.keys.handshake = None,
            _ => {}
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        space_index: usize,
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: &[(u64, u64)],
    ) {
        if first_range > largest {
            return;
        }
        let mut acked: Vec<(u64, SentPacket)> = Vec::new();
        let first_low = largest - first_range;
        remove_acked(
            &mut self.spaces[space_index].sent,
            largest,
            first_low,
            &mut acked,
        );
        let mut prev_low = first_low;
        for &(gap, range) in ranges {
            let Some(high) = prev_low.checked_sub(gap + 2) else {
                break;
            };
            if range > high {
                break;
            }
            let low = high - range;
            remove_acked(&mut self.spaces[space_index].sent, high, low, &mut acked);
            prev_low = low;
        }
        if acked.is_empty() {
            return;
        }
        self.pto_count = 0;
        let largest_new = acked.iter().map(|(pn, _)| *pn).max().unwrap_or(0);
        let largest_time = acked
            .iter()
            .find(|(pn, _)| *pn == largest_new)
            .map(|(_, packet)| packet.time_sent);
        if let Some(sent_time) = largest_time {
            let sample = now.saturating_duration_since(sent_time);
            let scale = 1u64.checked_shl(u32::try_from(self.peer_ack_delay_exponent).unwrap_or(3));
            let ack_delay = Duration::from_micros(delay.saturating_mul(scale.unwrap_or(1)));
            self.rtt.update(ack_delay, sample);
        }
        let previous_largest = self.spaces[space_index].largest_acked;
        self.spaces[space_index].largest_acked =
            Some(previous_largest.map_or(largest, |old| old.max(largest)));
        for (_, packet) in &acked {
            if packet.in_flight {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(packet.size);
                self.congestion.on_ack(
                    now,
                    packet.time_sent,
                    packet.size,
                    self.app_limited,
                    &self.rtt,
                );
            }
            for sent_frame in &packet.frames {
                if let SentFrame::Stream {
                    id,
                    offset,
                    len,
                    fin,
                } = sent_frame
                {
                    let drained =
                        if let Some(tx) = self.streams.get_mut(id).and_then(|s| s.tx.as_mut()) {
                            mark_stream_acked(tx, *offset, *len, *fin)
                        } else {
                            0
                        };
                    self.conn_tx_reserved = self.conn_tx_reserved.saturating_sub(drained as u64);
                }
            }
        }
        self.congestion.on_end_acks(
            now,
            self.bytes_in_flight,
            self.app_limited,
            Some(largest_new),
        );
        self.detect_lost(now, space_index);
    }

    fn detect_lost(&mut self, now: Instant, space_index: usize) {
        let Some(largest_acked) = self.spaces[space_index].largest_acked else {
            return;
        };
        let threshold = u64::from(self.transport.packet_threshold);
        let loss_delay =
            (self.rtt.get().as_secs_f64() * f64::from(self.transport.time_threshold)).max(0.001);
        let loss_delay = Duration::from_secs_f64(loss_delay);
        let mut lost_pns = Vec::new();
        let mut earliest_time: Option<Instant> = None;
        for (&pn, packet) in self.spaces[space_index].sent.range(..=largest_acked) {
            if largest_acked >= pn.saturating_add(threshold) || packet.time_sent + loss_delay <= now
            {
                lost_pns.push(pn);
            } else if earliest_time.is_none_or(|time| packet.time_sent + loss_delay < time) {
                earliest_time = Some(packet.time_sent + loss_delay);
            }
        }
        match self.spaces[space_index].sent.keys().next_back() {
            Some(&max_pn) if max_pn > largest_acked => {
                if let Some(packet) = self.spaces[space_index].sent.get(&max_pn) {
                    let candidate = packet.time_sent + loss_delay;
                    if earliest_time.is_none_or(|time| candidate < time) {
                        earliest_time = Some(candidate);
                    }
                }
            }
            _ => {}
        }
        self.loss_time = earliest_time;
        if lost_pns.is_empty() {
            return;
        }
        let mut total_lost_bytes = 0u64;
        let mut latest_sent = now;
        for pn in lost_pns {
            let Some(packet) = self.spaces[space_index].sent.remove(&pn) else {
                continue;
            };
            self.stats_lost_packets += 1;
            latest_sent = latest_sent.max(packet.time_sent);
            if packet.in_flight {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(packet.size);
                total_lost_bytes += packet.size;
            }
            for frame in packet.frames {
                if !matches!(frame, SentFrame::Control(Frame::Ping)) {
                    let _ = self.requeue(space_index, frame);
                }
            }
        }
        if total_lost_bytes > 0 {
            self.stats_congestion_events += 1;
            self.congestion
                .on_congestion_event(now, latest_sent, false, false, total_lost_bytes);
        }
    }

    fn requeue(&mut self, space_index: usize, frame: SentFrame) -> bool {
        match frame {
            SentFrame::Crypto { offset, len } => {
                if self.spaces[space_index].discarded {
                    return false;
                }
                self.spaces[space_index]
                    .crypto
                    .retransmit
                    .push_back((offset, len));
                true
            }
            SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } => {
                let Some(tx) = self.streams.get_mut(&id).and_then(|s| s.tx.as_mut()) else {
                    return false;
                };
                if tx.reset.is_some() || (tx.fin_acked && fin) {
                    return false;
                }
                tx.retransmit.push_back(Retransmit {
                    offset,
                    len: usize::try_from(len).unwrap_or(0),
                    fin,
                });
                true
            }
            SentFrame::Control(frame) => {
                if self.spaces[space_index].discarded {
                    return false;
                }
                self.spaces[space_index].control.push_back(frame);
                true
            }
        }
    }

    fn create_stream(&mut self, id: StreamId, local: bool) -> Option<()> {
        if self.streams.contains_key(&id) {
            return Some(());
        }
        let dir = id.dir();
        let has_tx = dir == Dir::Bi || local;
        let has_rx = dir == Dir::Bi || !local;
        let tx = has_tx.then(|| {
            let max_data = match (dir, local, self.side) {
                (Dir::Uni, _, _) => self.peer_max_stream_data_uni,
                (Dir::Bi, true, _) => self.peer_max_stream_data_bidi_remote,
                (Dir::Bi, false, _) => self.peer_max_stream_data_bidi_local,
            };
            StreamTx {
                next_offset: 0,
                sent_offset: 0,
                send_base: 0,
                buffer: VecDeque::new(),
                acked: BTreeMap::new(),
                retransmit: VecDeque::new(),
                fin_requested: false,
                fin_sent: false,
                fin_acked: false,
                reset: None,
                max_data,
            }
        });
        let rx = has_rx.then(|| StreamRx {
            buffered: VecDeque::new(),
            read_offset: 0,
            buffered_end: 0,
            highest: 0,
            out_of_order: BTreeMap::new(),
            final_size: None,
            reset: None,
            stopped: None,
            max_data: self.stream_window,
            window: self.stream_window,
        });
        self.streams.insert(id, StreamState { tx, rx });
        Some(())
    }

    fn ensure_remote_stream(&mut self, id: StreamId) -> Result<(), TransportError> {
        let dir = id.dir();
        let peer = match self.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        if id.initiator() != peer {
            if !self.streams.contains_key(&id) {
                return Err(protocol_violation("frame on unknown local stream"));
            }
            return Ok(());
        }
        let (limit, start) = match dir {
            Dir::Bi => (self.local_max_streams_bidi, self.next_remote_bidi),
            Dir::Uni => (self.local_max_streams_uni, self.next_remote_uni),
        };
        let index = id.index();
        if index >= limit {
            return Err(TransportError::new(
                TransportErrorCode::STREAM_LIMIT_ERROR,
                "peer exceeded stream limit".to_owned(),
            ));
        }
        if index < start {
            return Ok(());
        }
        for next_index in start..=index {
            let next_id = StreamId::new(peer, dir, next_index);
            let _ = self.create_stream(next_id, false);
            match dir {
                Dir::Bi => self.accept_bidi.push_back(next_id),
                Dir::Uni => self.accept_uni.push_back(next_id),
            }
        }
        match dir {
            Dir::Bi => self.next_remote_bidi = index + 1,
            Dir::Uni => self.next_remote_uni = index + 1,
        }
        self.events
            .push_back(Event::Stream(StreamEvent::Opened { dir }));
        Ok(())
    }

    fn on_stream_frame(
        &mut self,
        id: StreamId,
        offset: u64,
        data: Bytes,
        fin: bool,
    ) -> Result<(), TransportError> {
        let side = self.side;
        let peer = match side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        if id.initiator() == side && id.dir() == Dir::Uni {
            return Err(protocol_violation("received STREAM on send-only stream"));
        }
        if id.initiator() == peer {
            self.ensure_remote_stream(id)?;
        } else if !self.streams.contains_key(&id) {
            return Err(protocol_violation("STREAM frame for unknown stream"));
        }
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return Err(protocol_violation("stream offset overflow"));
        };
        if end > VarInt::MAX.into_inner() {
            return Err(protocol_violation("stream offset exceeds varint"));
        }
        let local_max_data = self.local_max_data;
        let conn_rx_received = &mut self.conn_rx_received;
        let state = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| protocol_violation("unknown stream"))?;
        let Some(rx) = state.rx.as_mut() else {
            return Err(protocol_violation("received data on send-only stream"));
        };
        if rx.reset.is_some() || rx.stopped.is_some() {
            return Ok(());
        }
        if let Some(final_size) = rx.final_size {
            if end > final_size || (fin && end != final_size) {
                return Err(TransportError::new(
                    TransportErrorCode::FINAL_SIZE_ERROR,
                    "stream final size mismatch".to_owned(),
                ));
            }
        }
        if end > rx.max_data {
            return Err(TransportError::new(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "stream flow control limit exceeded".to_owned(),
            ));
        }
        if end > rx.highest {
            let delta = end - rx.highest;
            rx.highest = end;
            *conn_rx_received += delta;
            if *conn_rx_received > local_max_data {
                return Err(TransportError::new(
                    TransportErrorCode::FLOW_CONTROL_ERROR,
                    "connection flow control limit exceeded".to_owned(),
                ));
            }
        }
        if fin {
            rx.final_size = Some(end);
        }
        if !data.is_empty() {
            rx.out_of_order.insert(offset, data);
            assemble_rx(rx);
        }
        Ok(())
    }

    fn on_reset_stream(
        &mut self,
        id: StreamId,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        self.ensure_remote_stream(id)?;
        let local_max_data = self.local_max_data;
        let conn_rx_received = &mut self.conn_rx_received;
        let state = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| protocol_violation("RESET_STREAM unknown stream"))?;
        let Some(rx) = state.rx.as_mut() else {
            return Err(protocol_violation("RESET_STREAM on send-only stream"));
        };
        if let Some(existing) = rx.final_size {
            if existing != final_size {
                return Err(TransportError::new(
                    TransportErrorCode::FINAL_SIZE_ERROR,
                    "reset final size mismatch".to_owned(),
                ));
            }
        }
        if final_size < rx.highest {
            return Err(TransportError::new(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "reset final size below received data".to_owned(),
            ));
        }
        if final_size > rx.max_data {
            return Err(TransportError::new(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "reset flow control violation".to_owned(),
            ));
        }
        if final_size > rx.highest {
            let delta = final_size - rx.highest;
            rx.highest = final_size;
            *conn_rx_received += delta;
            if *conn_rx_received > local_max_data {
                return Err(TransportError::new(
                    TransportErrorCode::FLOW_CONTROL_ERROR,
                    "reset connection flow control violation".to_owned(),
                ));
            }
        }
        if rx.reset.is_some() {
            return Ok(());
        }
        rx.final_size = Some(final_size);
        rx.reset = Some(error_code);
        rx.out_of_order.clear();
        rx.buffered.clear();
        rx.buffered_end = final_size;
        Ok(())
    }

    fn on_stop_sending(&mut self, id: StreamId, error_code: u64) {
        let Some(state) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(tx) = state.tx.as_mut() else {
            return;
        };
        if tx.reset.is_some() {
            return;
        }
        let final_size = tx.next_offset;
        tx.reset = Some((error_code, final_size));
        let cleared = tx.buffer.len() as u64;
        tx.buffer.clear();
        tx.retransmit.clear();
        tx.acked.clear();
        self.conn_tx_reserved = self.conn_tx_reserved.saturating_sub(cleared);
        self.spaces[2].control.push_back(Frame::ResetStream {
            id,
            error_code,
            final_size,
        });
    }

    fn max_datagram_payload(&self) -> usize {
        let header = 1 + self.remote_cid.len() + 4 + 16 + 17;
        usize::from(self.current_mtu).saturating_sub(header)
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        let mut consider = |time: Instant| {
            if deadline.is_none_or(|current| time < current) {
                deadline = Some(time);
            }
        };
        if let Some(close) = &self.close {
            if close.sent {
                return None;
            }
            consider(self.last_activity);
        }
        if self.closed {
            return deadline;
        }
        if let Some(keep_alive) = self.keep_alive {
            consider(self.last_send + keep_alive);
        }
        if let Some(idle) = self.idle_timeout {
            consider(self.last_activity + idle);
        }
        if let Some(loss_time) = self.loss_time {
            consider(loss_time);
        }
        let pto_base = self.rtt.pto_base();
        for space in &self.spaces {
            if space.discarded {
                continue;
            }
            let last_ack_eliciting = space
                .sent
                .values()
                .filter(|packet| packet.ack_eliciting)
                .map(|packet| packet.time_sent)
                .max();
            if let Some(last) = last_ack_eliciting {
                let multiplier = 1u32 << self.pto_count.min(16);
                let pto = pto_base.saturating_mul(multiplier);
                consider(last + pto.max(PRE_PTO));
            }
        }
        deadline
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(close) = &self.close {
            if !close.sent {
                return;
            }
        }
        if self.closed && self.close.is_none() {
            return;
        }
        if let Some(idle) = self.idle_timeout {
            if now >= self.last_activity + idle {
                self.fail(now, ConnectionError::TimedOut, false);
                return;
            }
        }
        if let Some(keep_alive) = self.keep_alive {
            if now >= self.last_send + keep_alive && self.keys.data.is_some() {
                self.last_send = now;
                self.spaces[2].control.push_back(Frame::Ping);
            }
        }
        for index in 0..3 {
            if self.spaces[index].discarded {
                continue;
            }
            self.detect_lost(now, index);
            let last = self.spaces[index]
                .sent
                .iter()
                .filter(|(_, packet)| packet.ack_eliciting)
                .max_by_key(|&(&pn, _)| pn)
                .map(|(&pn, packet)| (pn, packet.clone()));
            let Some((_, packet)) = last else {
                continue;
            };
            let multiplier = 1u32 << self.pto_count.min(16);
            if now < packet.time_sent + self.rtt.pto_base().saturating_mul(multiplier).max(PRE_PTO)
            {
                continue;
            }
            let mut requeued = false;
            for frame in packet.frames {
                if matches!(frame, SentFrame::Control(Frame::Ping)) {
                    continue;
                }
                requeued |= self.requeue(index, frame);
            }
            if !requeued {
                self.spaces[index].control.push_back(Frame::Ping);
            }
            self.pto_probe = true;
            self.pto_count = self.pto_count.saturating_add(1);
            break;
        }
    }

    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_datagrams: usize,
        out: &mut Vec<u8>,
    ) -> Option<Transmit> {
        out.clear();
        if max_datagrams == 0 {
            return None;
        }
        if let Some(close) = &self.close {
            if close.sent {
                return None;
            }
            let (transport, error_code, frame_type) =
                (close.transport, close.error_code, close.frame_type);
            let mut reason = close.reason.clone();
            if reason.len() > 256 {
                reason.truncate(256);
            }
            let space = if self.keys.data.is_some() && !self.spaces[2].discarded {
                Space::Data
            } else if self.keys.handshake.is_some() && !self.spaces[1].discarded {
                Space::Handshake
            } else {
                Space::Initial
            };
            let payload = wire::encode_frames(&[Frame::ConnectionClose {
                transport,
                error_code,
                frame_type,
                reason,
            }]);
            let keys = match space {
                Space::Initial => self.keys.initial.as_ref(),
                Space::Handshake => self.keys.handshake.as_ref(),
                Space::Data => self.keys.data.as_ref(),
            };
            if let Some(keys) = keys {
                if let Ok(packet) = encode_packet(
                    &keys.local,
                    space,
                    self.version,
                    &self.remote_cid,
                    &self.local_cid,
                    &[],
                    self.spaces[space.index()].next_pn,
                    space == Space::Data && self.keys.data_phase,
                    payload,
                    (space == Space::Initial).then_some(usize::from(self.current_mtu).max(1200)),
                ) {
                    if let Some(close) = &mut self.close {
                        close.sent = true;
                    }
                    out.extend_from_slice(&packet);
                    return Some(Transmit {
                        destination: self.remote,
                        ecn: None,
                        size: out.len(),
                        segment_size: self
                            .transport
                            .enable_segmentation_offload
                            .then_some(out.len()),
                        src_ip: None,
                    });
                }
            }
            if let Some(close) = &mut self.close {
                close.sent = true;
            }
            return None;
        }
        if self.closed {
            return None;
        }
        for space in [Space::Initial, Space::Handshake, Space::Data] {
            let index = space.index();
            if self.spaces[index].discarded {
                continue;
            }
            let keys = match space {
                Space::Initial => self.keys.initial.as_ref(),
                Space::Handshake => self.keys.handshake.as_ref(),
                Space::Data => self.keys.data.as_ref(),
            };
            if keys.is_none() {
                continue;
            }
            let has_ack = self.spaces[index].ack_pending && !self.spaces[index].received.is_empty();
            let has_crypto = self.spaces[index].crypto.send_offset
                < self.spaces[index].crypto.send_buf.len() as u64
                || !self.spaces[index].crypto.retransmit.is_empty();
            let has_control = !self.spaces[index].control.is_empty();
            let has_stream = space == Space::Data && self.has_stream_work();
            let has_datagram = space == Space::Data && !self.datagrams_send.is_empty();
            if !has_ack && !has_crypto && !has_control && !has_stream && !has_datagram {
                continue;
            }
            let ack_eliciting_work = has_crypto || has_control || has_stream || has_datagram;
            let blocked = space == Space::Data
                && ack_eliciting_work
                && !self.pto_probe
                && self.bytes_in_flight >= self.congestion.window();
            if blocked && !has_ack {
                continue;
            }
            let capacity = self.packet_capacity(space, &self.remote_cid, &self.local_cid, &[]);
            let mut payload = Vec::new();
            let mut sent_frames = Vec::new();
            let mut ack_eliciting = false;
            if has_ack {
                if let Some(ack) = self.spaces[index].build_ack() {
                    if payload.len() + ack.encoded_len() <= capacity {
                        ack.encode(&mut payload);
                        self.spaces[index].ack_pending = false;
                    }
                }
            }
            if !blocked {
                while let Some(frame) = self.spaces[index].control.front() {
                    if payload.len() + frame.encoded_len() > capacity {
                        break;
                    }
                    let frame = self.spaces[index]
                        .control
                        .pop_front()
                        .unwrap_or(Frame::Ping);
                    if frame.is_ack_eliciting() {
                        ack_eliciting = true;
                    }
                    frame.encode(&mut payload);
                    if !matches!(frame, Frame::Ping) {
                        sent_frames.push(SentFrame::Control(frame));
                    }
                }
            }
            if !blocked && (space != Space::Data || (has_crypto && payload.len() + 32 <= capacity))
            {
                loop {
                    if payload.len() + 32 > capacity {
                        break;
                    }
                    let available = capacity - payload.len() - 24;
                    if available == 0 {
                        break;
                    }
                    let (offset, take) = {
                        let crypt = &mut self.spaces[index].crypto;
                        if let Some((offset, len)) = crypt.retransmit.pop_front() {
                            let take = usize::try_from(len)
                                .unwrap_or(0)
                                .min(available)
                                .min(crypt.send_buf.len().saturating_sub(offset as usize));
                            if take == 0 {
                                continue;
                            }
                            if take < usize::try_from(len).unwrap_or(0) {
                                crypt
                                    .retransmit
                                    .push_front((offset + take as u64, len - take as u64));
                            }
                            (offset, take)
                        } else {
                            let remaining = crypt
                                .send_buf
                                .len()
                                .saturating_sub(crypt.send_offset as usize);
                            let take = remaining.min(available);
                            if take == 0 {
                                break;
                            }
                            let offset = crypt.send_offset;
                            crypt.send_offset += take as u64;
                            (offset, take)
                        }
                    };
                    let encoded_len = wire::crypto_frame_len(offset, take);
                    if payload.len() + encoded_len > capacity {
                        if take > 1 {
                            let shrink = payload.len() + encoded_len - capacity;
                            let new_take = take.saturating_sub(shrink);
                            if new_take > 0 {
                                self.spaces[index].crypto.retransmit.push_front((
                                    offset + new_take as u64,
                                    (take - new_take) as u64,
                                ));
                                wire::encode_crypto_frame(
                                    &mut payload,
                                    offset,
                                    &self.spaces[index].crypto.send_buf
                                        [offset as usize..offset as usize + new_take],
                                );
                                sent_frames.push(SentFrame::Crypto {
                                    offset,
                                    len: new_take as u64,
                                });
                                ack_eliciting = true;
                            } else {
                                self.spaces[index]
                                    .crypto
                                    .retransmit
                                    .push_front((offset, take as u64));
                            }
                        }
                        break;
                    }
                    wire::encode_crypto_frame(
                        &mut payload,
                        offset,
                        &self.spaces[index].crypto.send_buf
                            [offset as usize..offset as usize + take],
                    );
                    sent_frames.push(SentFrame::Crypto {
                        offset,
                        len: take as u64,
                    });
                    ack_eliciting = true;
                }
            }
            if space == Space::Data && !blocked {
                while let Some(front) = self.datagrams_send.front() {
                    let front_len = front.len();
                    if payload.len() + wire::datagram_frame_len(front_len) > capacity {
                        if payload.is_empty() {
                            self.datagrams_send.pop_front();
                            self.datagrams_send_len =
                                self.datagrams_send_len.saturating_sub(front_len);
                            continue;
                        }
                        break;
                    }
                    let data = self.datagrams_send.pop_front().unwrap_or_default();
                    self.datagrams_send_len = self.datagrams_send_len.saturating_sub(data.len());
                    wire::encode_datagram_frame(&mut payload, &data);
                    ack_eliciting = true;
                }
                self.fill_stream_frames(
                    &mut payload,
                    &mut sent_frames,
                    &mut ack_eliciting,
                    capacity,
                );
            }
            if payload.is_empty() {
                continue;
            }
            let target = if space == Space::Initial {
                Some(usize::from(self.current_mtu).max(1200))
            } else {
                None
            };
            let pn = self.spaces[index].next_pn;
            let keys_ref = match space {
                Space::Initial => self.keys.initial.as_ref(),
                Space::Handshake => self.keys.handshake.as_ref(),
                Space::Data => self.keys.data.as_ref(),
            };
            let Some(keys) = keys_ref else {
                continue;
            };
            let packet = match encode_packet(
                &keys.local,
                space,
                self.version,
                &self.remote_cid,
                &self.local_cid,
                &[],
                pn,
                space == Space::Data && self.keys.data_phase,
                payload,
                target,
            ) {
                Ok(packet) => packet,
                Err(_) => continue,
            };
            let size = packet.len();
            self.spaces[index].next_pn += 1;
            let in_flight = space == Space::Data && ack_eliciting;
            self.spaces[index].sent.insert(
                pn,
                SentPacket {
                    time_sent: now,
                    size: size as u64,
                    ack_eliciting,
                    in_flight,
                    frames: sent_frames,
                },
            );
            self.stats_sent_packets += 1;
            if in_flight {
                self.bytes_in_flight += size as u64;
                self.congestion.on_sent(now, size as u64, pn);
            }
            if self.pto_probe && space == Space::Data {
                self.pto_probe = false;
            }
            self.last_send = now;
            self.last_activity = now;
            out.extend_from_slice(&packet);
            return Some(Transmit {
                destination: self.remote,
                ecn: None,
                size: out.len(),
                segment_size: self
                    .transport
                    .enable_segmentation_offload
                    .then_some(out.len()),
                src_ip: None,
            });
        }
        None
    }

    fn packet_capacity(&self, space: Space, dcid: &[u8], scid: &[u8], token: &[u8]) -> usize {
        let long = space != Space::Data;
        let fixed = if long {
            let mut len = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
            if space == Space::Initial {
                len += VarInt(token.len() as u64).size() + token.len();
            }
            len + 4 + 4 + 16
        } else {
            1 + dcid.len() + 4 + 16
        };
        usize::from(self.current_mtu).saturating_sub(fixed).max(64)
    }

    fn has_stream_work(&self) -> bool {
        self.streams.values().any(|state| {
            state.tx.as_ref().is_some_and(|tx| {
                tx.reset.is_none()
                    && (!tx.retransmit.is_empty()
                        || tx.sent_offset < tx.next_offset
                        || (tx.fin_requested && !tx.fin_sent))
            })
        })
    }

    fn fill_stream_frames(
        &mut self,
        payload: &mut Vec<u8>,
        sent_frames: &mut Vec<SentFrame>,
        ack_eliciting: &mut bool,
        capacity: usize,
    ) {
        loop {
            if payload.len() + 32 > capacity {
                break;
            }
            let Some(id) = self.next_stream_with_work() else {
                break;
            };
            let available = capacity - payload.len() - 28;
            if available == 0 {
                break;
            }
            let Some(tx) = self
                .streams
                .get_mut(&id)
                .and_then(|state| state.tx.as_mut())
            else {
                break;
            };
            if tx.reset.is_some() {
                break;
            }
            if let Some(retransmit) = tx.retransmit.pop_front() {
                let mut offset = retransmit.offset;
                if offset < tx.send_base {
                    let skip = tx.send_base - offset;
                    if skip >= retransmit.len as u64 {
                        if retransmit.fin && !tx.fin_acked {
                            tx.retransmit.push_back(Retransmit {
                                offset: tx.send_base,
                                len: 0,
                                fin: true,
                            });
                        }
                        continue;
                    }
                    offset = tx.send_base;
                }
                let max_len = (retransmit.len as u64 - (offset - retransmit.offset))
                    .min(available as u64) as usize;
                let buffer_offset = (offset - tx.send_base) as usize;
                let take = max_len.min(tx.buffer.len().saturating_sub(buffer_offset));
                if take == 0 && max_len > 0 {
                    tx.retransmit.push_front(Retransmit {
                        offset,
                        len: max_len,
                        fin: retransmit.fin,
                    });
                    break;
                }
                if take == 0 && !retransmit.fin {
                    continue;
                }
                let fin = retransmit.fin && take == max_len;
                if take < max_len || (retransmit.fin && !fin) {
                    tx.retransmit.push_front(Retransmit {
                        offset: offset + take as u64,
                        len: max_len - take,
                        fin: retransmit.fin,
                    });
                }
                if payload.len() + wire::stream_frame_len(id, offset, take) > capacity {
                    if take > 0 {
                        tx.retransmit.push_front(Retransmit {
                            offset,
                            len: take,
                            fin,
                        });
                    } else if fin {
                        tx.fin_sent = false;
                    }
                    break;
                }
                let data = if take == 0 {
                    &[][..]
                } else {
                    let buf = tx.buffer.make_contiguous();
                    &buf[buffer_offset..buffer_offset + take]
                };
                wire::encode_stream_frame(payload, id, offset, data, fin);
                sent_frames.push(SentFrame::Stream {
                    id,
                    offset,
                    len: take as u64,
                    fin,
                });
                *ack_eliciting = true;
            } else if tx.sent_offset < tx.next_offset {
                let buffer_offset = (tx.sent_offset - tx.send_base) as usize;
                let remaining = tx.buffer.len().saturating_sub(buffer_offset);
                let take = remaining
                    .min(available)
                    .min((tx.next_offset - tx.sent_offset) as usize);
                if take == 0 {
                    break;
                }
                let offset = tx.sent_offset;
                tx.sent_offset += take as u64;
                let fin = tx.fin_requested && !tx.fin_sent && tx.sent_offset == tx.next_offset;
                if fin {
                    tx.fin_sent = true;
                }
                if payload.len() + wire::stream_frame_len(id, offset, take) > capacity {
                    tx.retransmit.push_front(Retransmit {
                        offset,
                        len: take,
                        fin,
                    });
                    break;
                }
                let data = {
                    let buf = tx.buffer.make_contiguous();
                    &buf[buffer_offset..buffer_offset + take]
                };
                wire::encode_stream_frame(payload, id, offset, data, fin);
                sent_frames.push(SentFrame::Stream {
                    id,
                    offset,
                    len: take as u64,
                    fin,
                });
                *ack_eliciting = true;
            } else if tx.fin_requested && !tx.fin_sent {
                tx.fin_sent = true;
                let offset = tx.next_offset;
                if payload.len() + wire::stream_frame_len(id, offset, 0) > capacity {
                    tx.fin_sent = false;
                    break;
                }
                wire::encode_stream_frame(payload, id, offset, &[], true);
                sent_frames.push(SentFrame::Stream {
                    id,
                    offset,
                    len: 0,
                    fin: true,
                });
                *ack_eliciting = true;
            } else {
                continue;
            }
            if payload.len() + 32 > capacity {
                break;
            }
        }
    }

    fn next_stream_with_work(&mut self) -> Option<StreamId> {
        self.streams.iter().find_map(|(&id, state)| {
            state.tx.as_ref().and_then(|tx| {
                (tx.reset.is_none()
                    && (!tx.retransmit.is_empty()
                        || tx.sent_offset < tx.next_offset
                        || (tx.fin_requested && !tx.fin_sent)))
                    .then_some(id)
            })
        })
    }

    pub fn streams(&mut self) -> Streams<'_> {
        Streams { conn: self }
    }

    pub fn recv_stream(&mut self, id: StreamId) -> RecvStream<'_> {
        RecvStream { conn: self, id }
    }

    pub fn send_stream(&mut self, id: StreamId) -> SendStream<'_> {
        SendStream { conn: self, id }
    }

    pub fn datagrams(&mut self) -> Datagrams<'_> {
        Datagrams { conn: self }
    }
}

fn protocol_violation(reason: &str) -> TransportError {
    TransportError::new(TransportErrorCode::PROTOCOL_VIOLATION, reason.to_owned())
}

fn mark_stream_acked(tx: &mut StreamTx, offset: u64, len: u64, fin: bool) -> usize {
    if len > 0 {
        let start = offset.max(tx.send_base);
        let end = offset + len;
        if end > start {
            merge_acked(&mut tx.acked, start, end);
        }
    }
    if fin {
        tx.fin_acked = true;
    }
    let mut drained = 0usize;
    while let Some((&start, &end)) = tx.acked.first_key_value() {
        if start > tx.send_base {
            break;
        }
        tx.acked.remove(&start);
        if end > tx.send_base {
            let drain = usize::try_from(end - tx.send_base)
                .unwrap_or(usize::MAX)
                .min(tx.buffer.len());
            tx.buffer.drain(..drain);
            tx.send_base += drain as u64;
            drained += drain;
        }
    }
    drained
}

fn merge_acked(map: &mut BTreeMap<u64, u64>, start: u64, end: u64) {
    let mut start = start;
    let mut end = end;
    loop {
        let previous = map.range(..=start).next_back().map(|(&s, &e)| (s, e));
        if let Some((s, e)) = previous {
            if e.saturating_add(1) >= start {
                map.remove(&s);
                start = s;
                end = end.max(e);
                continue;
            }
        }
        break;
    }
    loop {
        let next = map.range(start..).next().map(|(&s, &e)| (s, e));
        if let Some((s, e)) = next {
            if s <= end.saturating_add(1) {
                map.remove(&s);
                end = end.max(e);
                continue;
            }
        }
        break;
    }
    map.insert(start, end);
}

fn assemble_rx(rx: &mut StreamRx) {
    while let Some((&start, _)) = rx.out_of_order.first_key_value() {
        if start > rx.buffered_end {
            break;
        }
        let Some(data) = rx.out_of_order.remove(&start) else {
            break;
        };
        let end = start + data.len() as u64;
        if end > rx.buffered_end {
            let skip = usize::try_from(rx.buffered_end - start).unwrap_or(usize::MAX);
            if skip < data.len() {
                rx.buffered.push_back(data.slice(skip..));
                rx.buffered_end = end;
            }
        }
    }
}

struct NoSession;

impl Session for NoSession {
    fn initial_keys(&self, _dst_cid: super::types::ConnectionId, _side: Side) -> Keys {
        panic!("no session")
    }
    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderProtectionKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        None
    }
    fn is_handshaking(&self) -> bool {
        true
    }
    fn read_handshake(
        &mut self,
        _buf: &[u8],
        _space: rustls::quic::Space,
    ) -> Result<bool, TransportError> {
        Ok(false)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(None)
    }
    fn write_handshake(&mut self, _buf: &mut Vec<u8>) -> Option<Keys> {
        None
    }
    fn next_1rtt_keys(&mut self) -> Option<rustls::quic::PacketKeySet> {
        None
    }
    fn is_valid_retry(
        &self,
        _orig_dst_cid: super::types::ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }
    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), crypto::ExportKeyingMaterialError> {
        Err(crypto::ExportKeyingMaterialError)
    }
    fn is_jls(&self) -> Option<bool> {
        None
    }
    fn is_jls_enabled(&self) -> bool {
        false
    }
    fn jls_upstream_addr(&self) -> Option<String> {
        None
    }
    fn jls_chosen_user(&self) -> Option<String> {
        None
    }
}

pub struct Streams<'a> {
    conn: &'a mut Connection,
}

impl Streams<'_> {
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        let side = self.conn.side;
        let (index, limit) = match dir {
            Dir::Bi => (self.conn.next_local_bidi, self.conn.peer_max_streams_bidi),
            Dir::Uni => (self.conn.next_local_uni, self.conn.peer_max_streams_uni),
        };
        if index >= limit {
            return None;
        }
        let id = StreamId::new(side, dir, index);
        match dir {
            Dir::Bi => self.conn.next_local_bidi += 1,
            Dir::Uni => self.conn.next_local_uni += 1,
        }
        self.conn.create_stream(id, true)?;
        Some(id)
    }

    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        match dir {
            Dir::Bi => self.conn.accept_bidi.pop_front(),
            Dir::Uni => self.conn.accept_uni.pop_front(),
        }
    }
}

pub struct RecvStream<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

impl RecvStream<'_> {
    pub fn read(&mut self, _ordered: bool) -> Result<Chunks<'_>, ReadableError> {
        let Some(state) = self.conn.streams.get(&self.id) else {
            return Err(ReadableError::ClosedStream);
        };
        if state.rx.is_none() {
            return Err(ReadableError::ClosedStream);
        }
        Ok(Chunks {
            conn: &mut *self.conn,
            id: self.id,
        })
    }

    pub fn stop(&mut self, code: VarInt) -> Result<(), ClosedStream> {
        let Some(state) = self.conn.streams.get_mut(&self.id) else {
            return Ok(());
        };
        let Some(rx) = state.rx.as_mut() else {
            return Ok(());
        };
        if rx.stopped.is_some() {
            return Err(ClosedStream);
        }
        rx.stopped = Some(code.into_inner());
        rx.buffered.clear();
        rx.out_of_order.clear();
        rx.buffered_end = rx.read_offset;
        self.conn.spaces[2].control.push_back(Frame::StopSending {
            id: self.id,
            error_code: code.into_inner(),
        });
        Ok(())
    }
}

pub struct Chunks<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

impl Chunks<'_> {
    pub fn next(&mut self, max_len: usize) -> Result<Option<Chunk>, ReadError> {
        let Some(rx) = self
            .conn
            .streams
            .get_mut(&self.id)
            .and_then(|state| state.rx.as_mut())
        else {
            return Ok(None);
        };
        if let Some(code) = rx.reset {
            return Err(ReadError::Reset(VarInt(code)));
        }
        if rx.stopped.is_some() {
            return Ok(None);
        }
        let Some(front) = rx.buffered.front() else {
            if rx.final_size == Some(rx.read_offset) {
                return Ok(None);
            }
            return Err(ReadError::Blocked);
        };
        let take = max_len.min(front.len());
        if take == 0 {
            return Err(ReadError::Blocked);
        }
        let mut bytes = rx.buffered.pop_front().unwrap_or_default();
        if take < bytes.len() {
            rx.buffered.push_front(bytes.split_off(take));
        }
        rx.read_offset += take as u64;
        let new_max = rx.read_offset.saturating_add(rx.window);
        let threshold = (rx.window / 2).max(1);
        let should_advance = new_max > rx.max_data
            && rx.max_data.saturating_sub(rx.read_offset) <= threshold
            && rx.max_data < VarInt::MAX.into_inner();
        let mut advertise = None;
        if should_advance {
            let limit = new_max.min(VarInt::MAX.into_inner());
            rx.max_data = limit;
            advertise = Some(limit);
        }
        let id = self.id;
        self.conn.conn_rx_consumed += take as u64;
        let conn_window = self.conn.conn_window;
        let threshold = (conn_window / 2).max(1);
        if self.conn.conn_window < VarInt::MAX.into_inner()
            && self.conn.local_max_data < VarInt::MAX.into_inner()
            && self
                .conn
                .local_max_data
                .saturating_sub(self.conn.conn_rx_consumed)
                <= threshold
        {
            let new_limit = self
                .conn
                .conn_rx_consumed
                .saturating_add(conn_window)
                .min(VarInt::MAX.into_inner());
            if new_limit > self.conn.local_max_data {
                self.conn.local_max_data = new_limit;
                self.conn.spaces[2]
                    .control
                    .push_back(Frame::MaxData(new_limit));
            }
        }
        if let Some(limit) = advertise {
            self.conn.spaces[2]
                .control
                .push_back(Frame::MaxStreamData { id, maximum: limit });
        }
        Ok(Some(Chunk { bytes }))
    }

    pub fn finalize(&mut self) -> Result<(), ClosedStream> {
        Ok(())
    }
}

pub struct Chunk {
    pub bytes: Bytes,
}

pub struct SendStream<'a> {
    conn: &'a mut Connection,
    id: StreamId,
}

impl SendStream<'_> {
    pub fn write(&mut self, buf: &[u8]) -> Result<usize, WriteError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let send_room = self
            .conn
            .transport
            .send_window
            .saturating_sub(self.conn.conn_tx_reserved);
        let Some(state) = self.conn.streams.get_mut(&self.id) else {
            return Err(WriteError::ClosedStream);
        };
        let Some(tx) = state.tx.as_mut() else {
            return Err(WriteError::ClosedStream);
        };
        if tx.reset.is_some() || tx.fin_requested {
            return Err(WriteError::ClosedStream);
        }
        let stream_room = tx.max_data.saturating_sub(tx.next_offset);
        let conn_room = self
            .conn
            .peer_max_data
            .saturating_sub(self.conn.conn_tx_reserved);
        let allowed = buf
            .len()
            .min(usize::try_from(stream_room.min(conn_room).min(send_room)).unwrap_or(usize::MAX));
        if allowed == 0 {
            return Err(WriteError::Blocked);
        }
        tx.buffer.extend(buf[..allowed].iter().copied());
        tx.next_offset += allowed as u64;
        self.conn.conn_tx_reserved += allowed as u64;
        Ok(allowed)
    }

    pub fn finish(&mut self) -> Result<(), ClosedStream> {
        let Some(state) = self.conn.streams.get_mut(&self.id) else {
            return Err(ClosedStream);
        };
        let Some(tx) = state.tx.as_mut() else {
            return Err(ClosedStream);
        };
        if tx.reset.is_some() {
            return Err(ClosedStream);
        }
        tx.fin_requested = true;
        Ok(())
    }

    pub fn reset(&mut self, code: VarInt) -> Result<(), ClosedStream> {
        let Some(state) = self.conn.streams.get_mut(&self.id) else {
            return Err(ClosedStream);
        };
        let Some(tx) = state.tx.as_mut() else {
            return Err(ClosedStream);
        };
        if tx.reset.is_some() {
            return Ok(());
        }
        let final_size = tx.next_offset;
        tx.reset = Some((code.into_inner(), final_size));
        let cleared = tx.buffer.len() as u64;
        tx.buffer.clear();
        tx.retransmit.clear();
        tx.acked.clear();
        self.conn.conn_tx_reserved = self.conn.conn_tx_reserved.saturating_sub(cleared);
        self.conn.spaces[2].control.push_back(Frame::ResetStream {
            id: self.id,
            error_code: code.into_inner(),
            final_size,
        });
        Ok(())
    }
}

pub struct Datagrams<'a> {
    conn: &'a mut Connection,
}

impl Datagrams<'_> {
    pub fn send(&mut self, data: Bytes, drop_old: bool) -> Result<(), SendDatagramError> {
        if self.conn.is_closed() {
            return Err(SendDatagramError::ConnectionClosed("closed".to_owned()));
        }
        let Some(peer_max) = self.conn.peer_max_datagram_frame_size else {
            return Err(SendDatagramError::Unsupported);
        };
        if data.len() as u64 > peer_max || data.len() > self.conn.max_datagram_payload() {
            return Err(SendDatagramError::TooLarge);
        }
        let limit = self.conn.transport.datagram_send_buffer_size;
        if self.conn.datagrams_send_len + data.len() > limit {
            if drop_old {
                while self.conn.datagrams_send_len + data.len() > limit {
                    let Some(old) = self.conn.datagrams_send.pop_front() else {
                        break;
                    };
                    self.conn.datagrams_send_len =
                        self.conn.datagrams_send_len.saturating_sub(old.len());
                }
            } else {
                return Err(SendDatagramError::TooLarge);
            }
        }
        if self.conn.datagrams_send_len + data.len() > limit {
            return Err(SendDatagramError::TooLarge);
        }
        self.conn.datagrams_send_len += data.len();
        self.conn.datagrams_send.push_back(data);
        Ok(())
    }

    pub fn recv(&mut self) -> Option<Bytes> {
        let data = self.conn.datagrams_recv.pop_front()?;
        self.conn.datagrams_recv_len = self.conn.datagrams_recv_len.saturating_sub(data.len());
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_receive_shares_out_of_order_payload() {
        let mut recv = CryptoRecv {
            next: 0,
            out_of_order: BTreeMap::new(),
            ready: Vec::new(),
        };
        let data = Bytes::copy_from_slice(b"abcdefgh");
        let base = data.as_ptr() as usize;
        receive_crypto(&mut recv, 4, data.slice(4..8));
        let stored = recv.out_of_order.get(&4).expect("buffered crypto");
        assert_eq!(stored.as_ptr() as usize, base + 4);
        receive_crypto(&mut recv, 0, data.slice(0..4));
        assert_eq!(recv.ready, b"abcdefgh");
        assert_eq!(recv.next, 8);
        assert!(recv.out_of_order.is_empty());
    }

    #[test]
    fn stream_assembly_shares_payload() {
        let mut rx = StreamRx {
            buffered: VecDeque::new(),
            read_offset: 0,
            buffered_end: 0,
            highest: 0,
            out_of_order: BTreeMap::new(),
            final_size: None,
            reset: None,
            stopped: None,
            max_data: 0,
            window: 0,
        };
        let data = Bytes::copy_from_slice(b"0123456789");
        let base = data.as_ptr() as usize;
        rx.out_of_order.insert(0, data.slice(0..4));
        assemble_rx(&mut rx);
        let first = rx.buffered.front().expect("assembled bytes");
        assert_eq!(first.as_ptr() as usize, base);
        assert_eq!(first.as_ref(), b"0123");
        rx.out_of_order.insert(4, data.slice(4..8));
        assemble_rx(&mut rx);
        assert_eq!(rx.buffered_end, 8);
        let second = rx.buffered.back().expect("shared contiguous bytes");
        assert_eq!(second.as_ptr() as usize, base + 4);
        assert_eq!(second.as_ref(), b"4567");
        rx.out_of_order.insert(6, data.slice(6..10));
        assemble_rx(&mut rx);
        assert_eq!(rx.buffered_end, 10);
        let tail = rx.buffered.back().expect("overlapping tail");
        assert_eq!(tail.as_ptr() as usize, base + 8);
        assert_eq!(tail.as_ref(), b"89");
    }

    #[test]
    #[ignore = "shadowquic benchmark"]
    fn shadowquic_bench_stream_assembly() {
        use std::hint::black_box;
        use std::time::Instant;
        const CHUNKS: usize = 64;
        const CHUNK: usize = 1_200;
        const ITERS: usize = 2_048;
        let data = Bytes::from(vec![0x3c; CHUNKS * CHUNK]);
        let mut best = [f64::MAX; 2];
        for round in 0..7 {
            let order = if round % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            };
            for shared in order {
                let slot = usize::from(shared);
                let start = Instant::now();
                for _ in 0..ITERS {
                    let mut total = 0usize;
                    if shared {
                        let mut rx = StreamRx {
                            buffered: VecDeque::new(),
                            read_offset: 0,
                            buffered_end: 0,
                            highest: 0,
                            out_of_order: BTreeMap::new(),
                            final_size: None,
                            reset: None,
                            stopped: None,
                            max_data: 0,
                            window: 0,
                        };
                        for index in 0..CHUNKS {
                            let start = index * CHUNK;
                            rx.out_of_order
                                .insert(start as u64, data.slice(start..start + CHUNK));
                        }
                        assemble_rx(&mut rx);
                        let mut ptr = 0usize;
                        for chunk in &rx.buffered {
                            total += chunk.len();
                            ptr ^= chunk.as_ptr() as usize;
                        }
                        black_box(ptr);
                    } else {
                        let mut rx: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
                        for index in 0..CHUNKS {
                            let start = index * CHUNK;
                            rx.insert(start as u64, data[start..start + CHUNK].to_vec());
                        }
                        let mut buffered: VecDeque<u8> = VecDeque::new();
                        let mut buffered_end = 0u64;
                        while let Some((&start, _)) = rx.first_key_value() {
                            if start > buffered_end {
                                break;
                            }
                            let Some(chunk) = rx.remove(&start) else {
                                break;
                            };
                            let end = start + chunk.len() as u64;
                            if end > buffered_end {
                                let skip = (buffered_end - start) as usize;
                                if skip < chunk.len() {
                                    buffered.extend(chunk[skip..].iter().copied());
                                    buffered_end = end;
                                }
                            }
                        }
                        total += buffered.len();
                        black_box(buffered.make_contiguous().as_ptr());
                        black_box(buffered.len());
                    }
                    black_box(total);
                }
                best[slot] = best[slot].min(start.elapsed().as_nanos() as f64 / ITERS as f64);
            }
        }
        println!(
            "BENCH shadowquic-stream-assembly-shared {:.1} {:.1}",
            best[0], best[1]
        );
    }
}
