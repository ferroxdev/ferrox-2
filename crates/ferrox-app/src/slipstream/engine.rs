//! A small-packet QUIC v1 engine for the SlipStream DNS carrier.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::Side;
use rustls::client::ClientConfig;
use rustls::pki_types::ServerName;
use rustls::quic::{Connection, DirectionalKeys, KeyChange, Keys, Version};
use rustls::server::ServerConfig;

use super::{Congestion, Res};

pub(super) const INITIAL: usize = 0;
pub(super) const HANDSHAKE: usize = 1;
pub(super) const ONE_RTT: usize = 2;
const EARLY: usize = 3;
pub(super) const CID_LEN: usize = 8;
const WINDOW: u64 = 8 * 1024 * 1024;
const MAX_STREAMS: u64 = 256;
const MAX_INFLIGHT: usize = 32;
const SEND_QUEUE: usize = 256 * 1024;
const COMPACT_FLOOR: usize = 32 * 1024;
const ACK_WINDOW: u64 = 1024;
const MIN_INITIAL_DATAGRAM: usize = 129;
const TP_STREAM_DEST: u64 = 0x3f00;
const TP_MULTIPATH: u64 = 0x0f73_9bbc_1b66_6d11;
const LOCAL_MAX_PATH_ID: u64 = 4;
const FRAME_PATH_ACK: u64 = 0x1522_8c00;
const FRAME_PATH_ACK_ECN: u64 = 0x1522_8c01;
const FRAME_PATH_ABANDON: u64 = 0x1522_8c05;
const FRAME_PATH_BACKUP: u64 = 0x1522_8c07;
const FRAME_PATH_AVAILABLE: u64 = 0x1522_8c08;
const FRAME_PATH_NEW_CID: u64 = 0x1522_8c09;
const FRAME_PATH_RETIRE_CID: u64 = 0x1522_8c0a;
const FRAME_MAX_PATH_ID: u64 = 0x1522_8c0c;
const FRAME_PATH_BLOCKED: u64 = 0x1522_8c0d;
const INITIAL_CWND: u64 = 128 * 1024;
const MIN_CWND: u64 = 8 * 1024;
const MAX_CWND: u64 = 8 * 1024 * 1024;

struct CongestionState {
    mode: Congestion,
    enabled: bool,
    cwnd: u64,
    ssthresh: u64,
    min_rtt: Option<Duration>,
    max_bw: u64,
}

impl CongestionState {
    fn new(mode: Congestion, enabled: bool) -> Self {
        Self {
            mode,
            enabled,
            cwnd: if enabled { INITIAL_CWND } else { u64::MAX },
            ssthresh: if enabled { 2 * 1024 * 1024 } else { u64::MAX },
            min_rtt: None,
            max_bw: 0,
        }
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn on_loss(&mut self) {
        if !self.enabled {
            return;
        }
        self.cwnd = match self.mode {
            Congestion::Dcubic => {
                self.ssthresh = (self.cwnd / 2).max(MIN_CWND);
                self.ssthresh
            }
            Congestion::Bbr => (self.cwnd * 3 / 4).max(MIN_CWND),
        };
    }

    fn on_ack(&mut self, bytes: u64, rtt: Duration) {
        if !self.enabled || bytes == 0 {
            return;
        }
        match self.mode {
            Congestion::Dcubic => {
                if self.cwnd < self.ssthresh {
                    self.cwnd = self.cwnd.saturating_add(bytes.min(64 * 1024));
                } else {
                    let increase = (bytes.saturating_mul(1024) / self.cwnd.max(1)).max(1);
                    self.cwnd = self.cwnd.saturating_add(increase);
                }
                self.cwnd = self.cwnd.min(MAX_CWND);
            }
            Congestion::Bbr => {
                let rtt_ns = u64::try_from(rtt.as_nanos()).unwrap_or(u64::MAX).max(1);
                let bandwidth = bytes.saturating_mul(1_000_000_000) / rtt_ns;
                self.max_bw = self.max_bw.max(bandwidth);
                let min_rtt = self.min_rtt.map_or(rtt, |current| current.min(rtt));
                self.min_rtt = Some(min_rtt);
                let min_ns = u64::try_from(min_rtt.as_nanos()).unwrap_or(u64::MAX).max(1);
                let target = self.max_bw.saturating_mul(min_ns).saturating_mul(2) / 1_000_000_000;
                self.cwnd = target.clamp(MIN_CWND, MAX_CWND);
            }
        }
    }
}

struct Stream {
    send: Vec<u8>,
    send_start: usize,
    send_offset: u64,
    send_limit: u64,
    fin_queued: bool,
    fin_sent: bool,
    write_closed: bool,
    recv: Vec<u8>,
    recv_start: usize,
    read_offset: u64,
    recv_map: BTreeMap<u64, Vec<u8>>,
    recv_max: u64,
    fin_at: Option<u64>,
    eof: bool,
    reset: bool,
    local_limit: u64,
}

impl Stream {
    fn new(send_limit: u64) -> Self {
        Stream {
            send: Vec::new(),
            send_start: 0,
            send_offset: 0,
            send_limit,
            fin_queued: false,
            fin_sent: false,
            write_closed: false,
            recv: Vec::new(),
            recv_start: 0,
            read_offset: 0,
            recv_map: BTreeMap::new(),
            recv_max: 0,
            fin_at: None,
            eof: false,
            reset: false,
            local_limit: WINDOW,
        }
    }

    fn send_pending(&self) -> usize {
        self.send.len() - self.send_start
    }

    fn recv_pending(&self) -> usize {
        self.recv.len() - self.recv_start
    }

    fn compact_send(&mut self) {
        let start = self.send_start;
        if start == self.send.len() {
            self.send.clear();
            self.send_start = 0;
        } else if start >= COMPACT_FLOOR && start * 2 >= self.send.len() {
            self.send.copy_within(start.., 0);
            let remaining = self.send.len() - start;
            self.send.truncate(remaining);
            self.send_start = 0;
        }
    }

    fn compact_recv(&mut self) {
        let start = self.recv_start;
        if start == self.recv.len() {
            self.recv.clear();
            self.recv_start = 0;
        } else if start >= COMPACT_FLOOR && start * 2 >= self.recv.len() {
            self.recv.copy_within(start.., 0);
            let remaining = self.recv.len() - start;
            self.recv.truncate(remaining);
            self.recv_start = 0;
        }
    }

    fn finish_check(&mut self) {
        if let Some(fin) = self.fin_at
            && self.read_offset + self.recv_pending() as u64 >= fin
            && self.recv_map.is_empty()
        {
            self.eof = true;
        }
    }
}

struct InFlight {
    pn: u64,
    space: usize,
    path: u64,
    sent_at: Instant,
    size: usize,
    frames: Vec<u8>,
}

struct PathState {
    next_pn: u64,
    largest: u64,
    ack_seen: Vec<u64>,
    ack_pending: bool,
    remote: Option<Vec<u8>>,
    validated: bool,
    challenge: Option<[u8; 8]>,
    challenge_pending: bool,
}

impl PathState {
    fn new(remote: Option<Vec<u8>>, validated: bool) -> Self {
        PathState {
            next_pn: 0,
            largest: 0,
            ack_seen: Vec::new(),
            ack_pending: false,
            remote,
            validated,
            challenge: None,
            challenge_pending: false,
        }
    }
}

enum Control {
    MaxData(u64),
    MaxStreamData(u64, u64),
    ResetStream(u64, u64),
    StopSending(u64, u64),
    Raw(Vec<u8>),
}

pub(super) struct Engine {
    tls: Connection,
    side: Side,
    keys: [Option<Keys>; 3],
    early_local: Option<DirectionalKeys>,
    early_remote: Option<DirectionalKeys>,
    early_captured: bool,
    early_replay: VecDeque<Vec<u8>>,
    level: usize,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    dcid_locked: bool,
    send_limit: usize,
    peer_params: bool,
    peer_max_data: u64,
    peer_bidi_local: u64,
    peer_bidi_remote: u64,
    peer_max_bidi: u64,
    next_pn: [u64; 3],
    largest: [u64; 3],
    ack_seen: [Vec<u64>; 3],
    ack_pending: [bool; 3],
    paths: BTreeMap<u64, PathState>,
    local_cids: BTreeMap<Vec<u8>, u64>,
    multipath: bool,
    peer_max_path_id: u64,
    enabled_paths: u64,
    path_rr: usize,
    path_responses: Vec<(u64, [u8; 8])>,
    crypto_send: [Vec<u8>; 3],
    crypto_offset: [u64; 3],
    crypto_recv: [BTreeMap<u64, Vec<u8>>; 3],
    crypto_next: [u64; 3],
    streams: BTreeMap<u64, Stream>,
    send_ready: BTreeSet<u64>,
    new_streams: Vec<u64>,
    next_stream: u64,
    sent_data: u64,
    local_data_limit: u64,
    local_consumed: u64,
    local_received: u64,
    controls: VecDeque<Control>,
    sent: Vec<InFlight>,
    srtt: Option<Duration>,
    rttvar: Duration,
    poll_pending: bool,
    peer_stream_dest: bool,
    congestion: CongestionState,
    inflight: u64,
    send_handshake_done: bool,
    discard_handshake: bool,
    ready: bool,
    tls_idle: bool,
    stream_rr: u64,
    ack_scratch: Vec<u8>,
    ack_ranges: Vec<(u64, u64)>,
    tls_out: Vec<u8>,
}

impl Engine {
    pub(super) fn client(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        send_limit: usize,
        congestion: Congestion,
        stream_dest: bool,
        remembered_stream_dest: bool,
    ) -> Res<Self> {
        let mut dcid = vec![0u8; CID_LEN];
        let mut scid = vec![0u8; CID_LEN];
        crate::entropy::fill(&mut dcid).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        crate::entropy::fill(&mut scid).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        let params = transport_params(None, &scid, stream_dest);
        let tls = rustls::quic::ClientConnection::new(config, Version::V1, name, params)
            .map_err(|error| format!("slipstream: tls client: {error}"))?;
        let mut engine = Self::new(
            tls.into(),
            Side::Client,
            dcid.clone(),
            scid,
            &dcid,
            send_limit,
            CongestionState::new(congestion, true),
        )?;
        engine.peer_stream_dest = remembered_stream_dest;
        Ok(engine)
    }

    pub(super) fn server(
        odcid: &[u8],
        client_scid: Vec<u8>,
        config: Arc<ServerConfig>,
        send_limit: usize,
        stream_dest: bool,
    ) -> Res<Self> {
        let mut scid = vec![0u8; CID_LEN];
        crate::entropy::fill(&mut scid).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        let params = transport_params(Some(odcid), &scid, stream_dest);
        let tls = rustls::quic::ServerConnection::new(config, Version::V1, params)
            .map_err(|error| format!("slipstream: tls server: {error}"))?;
        Self::new(
            tls.into(),
            Side::Server,
            client_scid,
            scid,
            odcid,
            send_limit,
            CongestionState::new(Congestion::Dcubic, false),
        )
    }

    fn new(
        tls: Connection,
        side: Side,
        dcid: Vec<u8>,
        scid: Vec<u8>,
        initial_dcid: &[u8],
        send_limit: usize,
        congestion: CongestionState,
    ) -> Res<Self> {
        let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(rustls::Tls13CipherSuite::quic_suite)
            .ok_or_else(|| "slipstream: no quic cipher suite".to_owned())?;
        let initial = suite.keys(initial_dcid, side, Version::V1);
        let path0_remote = dcid.clone();
        let path0_local = scid.clone();
        let mut engine = Engine {
            tls,
            side,
            keys: [Some(initial), None, None],
            early_local: None,
            early_remote: None,
            early_captured: false,
            early_replay: VecDeque::new(),
            level: INITIAL,
            dcid,
            scid,
            dcid_locked: false,
            send_limit: send_limit.max(80),
            peer_params: false,
            peer_max_data: WINDOW,
            peer_bidi_local: WINDOW,
            peer_bidi_remote: WINDOW,
            peer_max_bidi: MAX_STREAMS,
            next_pn: [0; 3],
            largest: [0; 3],
            ack_seen: std::array::from_fn(|_| Vec::new()),
            ack_pending: [false; 3],
            paths: BTreeMap::from([(0, PathState::new(Some(path0_remote), true))]),
            local_cids: BTreeMap::from([(path0_local, 0)]),
            multipath: false,
            peer_max_path_id: 0,
            enabled_paths: if side == Side::Server {
                LOCAL_MAX_PATH_ID
            } else {
                0
            },
            path_rr: 0,
            path_responses: Vec::new(),
            crypto_send: std::array::from_fn(|_| Vec::new()),
            crypto_offset: [0; 3],
            crypto_recv: std::array::from_fn(|_| BTreeMap::new()),
            crypto_next: [0; 3],
            streams: BTreeMap::new(),
            send_ready: BTreeSet::new(),
            new_streams: Vec::new(),
            next_stream: 0,
            sent_data: 0,
            local_data_limit: WINDOW,
            local_consumed: 0,
            local_received: 0,
            controls: VecDeque::new(),
            sent: Vec::new(),
            srtt: None,
            rttvar: Duration::ZERO,
            poll_pending: false,
            peer_stream_dest: false,
            congestion,
            inflight: 0,
            send_handshake_done: false,
            discard_handshake: false,
            ready: false,
            tls_idle: false,
            stream_rr: 0,
            ack_scratch: Vec::new(),
            ack_ranges: Vec::new(),
            tls_out: Vec::new(),
        };
        engine.pump_tls()?;
        Ok(engine)
    }

    pub(super) fn scid(&self) -> &[u8] {
        &self.scid
    }

    pub(super) fn local_cids(&self) -> Vec<Vec<u8>> {
        self.local_cids.keys().cloned().collect()
    }

    pub(super) fn path_for_cid(&self, dcid: &[u8]) -> u64 {
        self.local_cids.get(dcid).copied().unwrap_or(0)
    }

    pub(super) fn path_for_datagram(&self, datagram: &[u8]) -> u64 {
        if datagram.first().is_some_and(|byte| byte & 0x80 != 0) {
            return 0;
        }
        let Some(dcid) = datagram.get(1..1 + CID_LEN) else {
            return 0;
        };
        self.path_for_cid(dcid)
    }

    pub(super) fn set_path_count(&mut self, count: usize) -> Res<()> {
        self.enabled_paths = (count.max(1).saturating_sub(1) as u64).min(LOCAL_MAX_PATH_ID);
        self.ensure_paths()
    }

    fn ensure_paths(&mut self) -> Res<()> {
        if !self.multipath {
            return Ok(());
        }
        let max = self.enabled_paths.min(self.peer_max_path_id);
        for id in 1..=max {
            self.ensure_path(id)?;
        }
        Ok(())
    }

    fn ensure_path(&mut self, id: u64) -> Res<()> {
        if id == 0 || id > LOCAL_MAX_PATH_ID || self.paths.contains_key(&id) {
            return Ok(());
        }
        let mut cid = vec![0u8; CID_LEN];
        crate::entropy::fill(&mut cid).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        let mut frame = Vec::new();
        put_varint(&mut frame, FRAME_PATH_NEW_CID);
        put_varint(&mut frame, id);
        put_varint(&mut frame, 0);
        put_varint(&mut frame, 0);
        frame.push(cid.len() as u8);
        frame.extend_from_slice(&cid);
        let mut secret = [0u8; 16];
        crate::entropy::fill(&mut secret).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        frame.extend_from_slice(&secret);
        self.local_cids.insert(cid, id);
        self.paths.insert(id, PathState::new(None, false));
        self.controls.push_back(Control::Raw(frame));
        Ok(())
    }

    fn activate_path(&mut self, id: u64) -> Res<()> {
        let Some(path) = self.paths.get_mut(&id) else {
            return Ok(());
        };
        if id == 0 || path.remote.is_none() || path.challenge_pending || path.validated {
            return Ok(());
        }
        let mut token = [0u8; 8];
        crate::entropy::fill(&mut token).ok_or_else(|| "slipstream: no entropy".to_owned())?;
        path.challenge = Some(token);
        path.challenge_pending = true;
        Ok(())
    }

    pub(super) fn is_ready(&self) -> bool {
        self.ready
    }

    pub(super) fn peer_stream_dest(&self) -> bool {
        self.peer_stream_dest
    }

    pub(super) fn trace_summary(&self) -> String {
        let mut out = format!(
            "ready={} peer_max_data={} sent_data={} peer_bidi_local={} send_ready={:?} sent={} inflight={} local_received={} local_data_limit={}",
            self.ready,
            self.peer_max_data,
            self.sent_data,
            self.peer_bidi_local,
            self.send_ready,
            self.sent.len(),
            self.inflight,
            self.local_received,
            self.local_data_limit
        );
        for id in &self.send_ready {
            if let Some(stream) = self.streams.get(id) {
                out.push_str(&format!(
                    " [{id} off={} pend={} lim={} fin={}/{}]",
                    stream.send_offset,
                    stream.send_pending(),
                    stream.send_limit,
                    stream.fin_queued,
                    stream.fin_sent
                ));
            }
        }
        if let Some(first) = self.sent.first() {
            out.push_str(&format!(
                " oldest_space={} pn={} age_ms={}",
                first.space,
                first.pn,
                first.sent_at.elapsed().as_millis()
            ));
        }
        out
    }

    pub(super) fn early_send_available(&self) -> bool {
        self.early_local.is_some() && !self.ready
    }

    fn inflight_bytes(&self) -> u64 {
        self.inflight
    }

    fn keys(&self, space: usize) -> Option<&Keys> {
        self.keys.get(space).and_then(Option::as_ref)
    }

    fn discard_space(&mut self, space: usize) {
        if space >= self.keys.len() || space > HANDSHAKE {
            return;
        }
        self.keys[space] = None;
        self.crypto_send[space].clear();
        self.crypto_recv[space].clear();
        self.ack_seen[space].clear();
        self.ack_pending[space] = false;
        self.sent.retain(|packet| packet.space != space);
        self.inflight = self.sent.iter().map(|packet| packet.size as u64).sum();
    }

    fn capture_early(&mut self) {
        if self.early_captured {
            return;
        }
        if let Some(keys) = self.tls.zero_rtt_keys() {
            self.early_captured = true;
            match self.side {
                Side::Client => self.early_local = Some(keys),
                Side::Server => self.early_remote = Some(keys),
            }
        }
    }

    fn pump_tls(&mut self) -> Res<()> {
        self.capture_early();
        if self.tls_idle {
            return Ok(());
        }
        let mut produced = false;
        let mut changed = false;
        loop {
            self.tls_out.clear();
            let change = self.tls.write_hs(&mut self.tls_out);
            if !self.tls_out.is_empty() {
                produced = true;
                let level = self.level;
                self.crypto_send[level].extend_from_slice(&self.tls_out);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.keys[HANDSHAKE] = Some(keys);
                    self.level = HANDSHAKE;
                    changed = true;
                }
                Some(KeyChange::OneRtt { keys, next: _ }) => {
                    self.keys[ONE_RTT] = Some(keys);
                    self.level = ONE_RTT;
                    changed = true;
                }
                None => break,
            }
        }
        self.capture_early();
        if !self.peer_params
            && let Some(params) = self.tls.quic_transport_parameters()
        {
            let params = params.to_vec();
            self.apply_peer_params(&params)?;
        }
        let ready_now =
            self.keys[ONE_RTT].is_some() && !self.tls.is_handshaking() && self.peer_params;
        if ready_now && !self.ready {
            self.ready = true;
            if self.side == Side::Server {
                self.send_handshake_done = true;
            }
            if self.side == Side::Client && self.early_local.is_some() {
                let accepted = match &self.tls {
                    Connection::Client(conn) => conn.is_early_data_accepted(),
                    Connection::Server(_) => false,
                };
                self.settle_early(accepted);
            }
        }
        if self.ready && !produced && !changed {
            self.tls_idle = true;
        }
        Ok(())
    }

    fn settle_early(&mut self, accepted: bool) {
        let mut inflight = self.inflight;
        let mut kept = Vec::with_capacity(self.sent.len());
        let sent = std::mem::take(&mut self.sent);
        for mut packet in sent {
            if packet.space == EARLY {
                if accepted {
                    packet.space = ONE_RTT;
                    kept.push(packet);
                } else {
                    inflight = inflight.saturating_sub(packet.size as u64);
                    self.early_replay.push_back(packet.frames);
                }
            } else {
                kept.push(packet);
            }
        }
        self.sent = kept;
        self.inflight = inflight;
        self.early_local = None;
    }

    fn apply_peer_params(&mut self, params: &[u8]) -> Res<()> {
        let mut at = 0usize;
        let mut stream_dest = false;
        let mut peer_multipath = false;
        while at < params.len() {
            let id = get_varint(params, &mut at)
                .ok_or_else(|| "slipstream: bad transport parameter".to_owned())?;
            let len = get_varint(params, &mut at)
                .ok_or_else(|| "slipstream: bad transport parameter".to_owned())?;
            let len = usize::try_from(len)
                .map_err(|_| "slipstream: bad transport parameter".to_owned())?;
            let end = at
                .checked_add(len)
                .filter(|end| *end <= params.len())
                .ok_or_else(|| "slipstream: bad transport parameter".to_owned())?;
            match id {
                0x03 => {}
                0x04 => self.peer_max_data = get_varint(params, &mut at).unwrap_or(0),
                0x05 => self.peer_bidi_local = get_varint(params, &mut at).unwrap_or(0),
                0x06 => self.peer_bidi_remote = get_varint(params, &mut at).unwrap_or(0),
                0x08 => self.peer_max_bidi = get_varint(params, &mut at).unwrap_or(0),
                TP_STREAM_DEST => stream_dest = true,
                TP_MULTIPATH => {
                    peer_multipath = true;
                    self.peer_max_path_id = get_varint(params, &mut at).unwrap_or(0);
                }
                _ => {}
            }
            at = end;
        }
        self.peer_stream_dest = stream_dest;
        self.multipath = peer_multipath;
        self.ensure_paths()?;
        self.peer_params = true;
        Ok(())
    }

    pub(super) fn open_stream(&mut self) -> Res<u64> {
        if self.side != Side::Client {
            return Err("slipstream: server cannot open a client stream".to_owned());
        }
        if self.peer_params && (self.next_stream / 4) >= self.peer_max_bidi {
            return Err("slipstream: stream limit reached".to_owned());
        }
        let id = self.next_stream;
        self.next_stream += 4;
        self.streams.insert(id, Stream::new(self.peer_bidi_remote));
        Ok(id)
    }

    pub(super) fn write_stream(&mut self, id: u64, data: &[u8]) -> Res<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| "slipstream: unknown stream".to_owned())?;
        if stream.write_closed {
            return Err("slipstream: stream is closed for writing".to_owned());
        }
        let room = SEND_QUEUE.saturating_sub(stream.send_pending());
        let count = room.min(data.len());
        stream.send.extend_from_slice(&data[..count]);
        if count > 0 {
            self.send_ready.insert(id);
        }
        Ok(count)
    }

    pub(super) fn close_write(&mut self, id: u64) -> Res<()> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| "slipstream: unknown stream".to_owned())?;
        stream.fin_queued = true;
        stream.write_closed = true;
        let (send_offset, send_pending, send_limit) = (
            stream.send_offset,
            stream.send_pending(),
            stream.send_limit,
        );
        if !stream.fin_sent {
            self.send_ready.insert(id);
        }
        if trace_enabled() {
            eprintln!(
                "trace close_write id={id} off={send_offset} pend={send_pending} lim={send_limit}"
            );
        }
        Ok(())
    }

    pub(super) fn read_stream(&mut self, id: u64, out: &mut [u8]) -> Res<usize> {
        let (count, stream_limit, stream_limit_changed) = {
            let stream = self
                .streams
                .get_mut(&id)
                .ok_or_else(|| "slipstream: unknown stream".to_owned())?;
            let count = stream.recv_pending().min(out.len());
            let start = stream.recv_start;
            out[..count].copy_from_slice(&stream.recv[start..start + count]);
            stream.recv_start += count;
            stream.read_offset += count as u64;
            stream.compact_recv();
            stream.finish_check();
            if stream.eof && stream.recv_pending() == 0 {
                stream.recv = Vec::new();
                stream.recv_start = 0;
            }
            let mut changed = None;
            if stream.read_offset + WINDOW / 2 > stream.local_limit {
                stream.local_limit = stream.read_offset + WINDOW;
                changed = Some(stream.local_limit);
            }
            (count, changed, changed.is_some())
        };
        if count > 0 {
            self.local_consumed += count as u64;
            if self.local_consumed + WINDOW / 2 > self.local_data_limit {
                self.local_data_limit = self.local_consumed + WINDOW;
                self.controls
                    .push_back(Control::MaxData(self.local_data_limit));
            }
        }
        if stream_limit_changed && let Some(limit) = stream_limit {
            self.controls.push_back(Control::MaxStreamData(id, limit));
        }
        Ok(count)
    }

    pub(super) fn stream_eof(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|stream| stream.eof)
    }

    pub(super) fn stream_reset(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|stream| stream.reset)
    }

    pub(super) fn stream_write_done(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|stream| stream.fin_sent)
    }

    pub(super) fn stream_send_buffered(&self, id: u64) -> usize {
        self.streams
            .get(&id)
            .map_or(0, |stream| stream.send_pending())
    }

    pub(super) fn take_new_streams(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.new_streams)
    }

    pub(super) fn reset_stream(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            self.send_ready.remove(&id);
            if stream.reset {
                return;
            }
            stream.send = Vec::new();
            stream.send_start = 0;
            stream.recv = Vec::new();
            stream.recv_start = 0;
            stream.recv_map.clear();
            stream.fin_queued = false;
            stream.fin_sent = true;
            stream.write_closed = true;
            stream.fin_at = None;
            stream.eof = true;
            stream.reset = true;
            self.controls.push_back(Control::ResetStream(id, 0));
            self.controls.push_back(Control::StopSending(id, 0));
        }
        self.send_ready.remove(&id);
    }

    pub(super) fn queue_poll(&mut self) {
        self.poll_pending = true;
    }

    pub(super) fn set_send_limit(&mut self, limit: usize) {
        self.send_limit = limit.max(80);
    }

    pub(super) fn flush(&mut self, now: Instant) -> Res<Vec<(u64, Vec<u8>)>> {
        self.flush_batch(now, 12, None)
    }

    pub(super) fn flush_one(&mut self, now: Instant) -> Res<Vec<(u64, Vec<u8>)>> {
        self.flush_batch(now, 1, None)
    }

    pub(super) fn flush_one_on_path(
        &mut self,
        path: u64,
        now: Instant,
    ) -> Res<Vec<(u64, Vec<u8>)>> {
        self.flush_batch(now, 1, Some(path))
    }

    pub(super) fn flush_on_path(
        &mut self,
        path: u64,
        limit: usize,
        now: Instant,
    ) -> Res<Vec<(u64, Vec<u8>)>> {
        self.flush_batch(now, limit.max(1), Some(path))
    }

    fn flush_batch(
        &mut self,
        now: Instant,
        limit: usize,
        force_path: Option<u64>,
    ) -> Res<Vec<(u64, Vec<u8>)>> {
        self.pump_tls()?;
        if self.discard_handshake {
            self.discard_handshake = false;
            self.discard_space(HANDSHAKE);
        }
        let mut out = Vec::new();
        for space in [INITIAL, HANDSHAKE] {
            if self.keys(space).is_none() {
                continue;
            }
            if self.retransmit_space(space, now, &mut out)? && out.len() >= limit {
                return Ok(out);
            }
            while out.len() < limit {
                let max_plain = self.max_plaintext(space);
                let ack_room = self.pending_ack_len(space, 0);
                if self.crypto_send[space].is_empty() {
                    if self.ack_pending[space] {
                        self.emit(space, 0, Vec::new(), now, &mut out)?;
                    }
                    break;
                }
                let room = max_plain.saturating_sub(ack_room).saturating_sub(8);
                if room == 0 {
                    if ack_room > 0 {
                        self.emit(space, 0, Vec::new(), now, &mut out)?;
                        if out.len() < limit {
                            continue;
                        }
                    }
                    break;
                }
                let take = room.min(self.crypto_send[space].len());
                let offset = self.crypto_offset[space];
                let mut frame = Vec::with_capacity(take + 8);
                frame.push(0x06);
                put_varint(&mut frame, offset);
                put_varint(&mut frame, take as u64);
                frame.extend_from_slice(&self.crypto_send[space][..take]);
                self.crypto_send[space].drain(..take);
                self.crypto_offset[space] += take as u64;
                self.emit(space, 0, frame, now, &mut out)?;
            }
        }
        if !self.ready && self.poll_pending {
            let space = if self.keys[HANDSHAKE].is_some() {
                HANDSHAKE
            } else if self.keys[INITIAL].is_some() {
                INITIAL
            } else {
                ONE_RTT
            };
            if out.is_empty() {
                self.emit(space, 0, vec![0x01], now, &mut out)?;
            }
            self.poll_pending = false;
        }
        if self.early_send_available() {
            if self.retransmit_space(EARLY, now, &mut out)? && out.len() >= limit {
                return Ok(out);
            }
            while out.len() < limit {
                let max_plain = self.max_plaintext(EARLY);
                let ack_room = self.pending_ack_len(EARLY, 0);
                let usable = max_plain.saturating_sub(ack_room);
                if usable <= 2 {
                    if ack_room > 0 {
                        let before = out.len();
                        self.emit(EARLY, 0, Vec::new(), now, &mut out)?;
                        if out.len() == before {
                            break;
                        }
                        continue;
                    }
                    break;
                }
                let mut frames = Vec::new();
                self.append_controls(0, &mut frames, usable, false);
                let mut data_sent = false;
                if self.append_stream(&mut frames, usable) {
                    data_sent = true;
                    self.poll_pending = false;
                }
                let has_frames = !frames.is_empty();
                let ack = self.path_ack_pending(0);
                if !has_frames && !ack {
                    break;
                }
                let before = out.len();
                self.emit(EARLY, 0, frames, now, &mut out)?;
                if out.len() == before || (!data_sent && !ack) {
                    break;
                }
            }
        }
        if self.keys[ONE_RTT].is_none() {
            return Ok(out);
        }
        if self.ready && self.retransmit_space(ONE_RTT, now, &mut out)? && out.len() >= limit {
            return Ok(out);
        }
        let active = match force_path {
            Some(path)
                if path == 0
                    || self
                        .paths
                        .get(&path)
                        .is_some_and(|state| state.remote.is_some()) =>
            {
                vec![path]
            }
            _ => self.active_paths(),
        };
        let mut idle = 0usize;
        while out.len() < limit {
            if let Some(frames) = self.early_replay.pop_front() {
                let before = out.len();
                self.emit(ONE_RTT, 0, frames, now, &mut out)?;
                if out.len() == before {
                    break;
                }
                continue;
            }
            let path = active[self.path_rr % active.len()];
            self.path_rr = self.path_rr.wrapping_add(1);
            let max_plain = self.max_plaintext(ONE_RTT);
            if max_plain <= 2 {
                break;
            }
            let ack_room = self.pending_ack_len(ONE_RTT, path);
            let usable = max_plain.saturating_sub(ack_room);
            if usable <= 2 {
                if ack_room == 0 {
                    break;
                }
                let before = out.len();
                self.emit(ONE_RTT, path, Vec::new(), now, &mut out)?;
                if out.len() == before {
                    idle += 1;
                    if idle >= active.len() {
                        break;
                    }
                } else {
                    idle = 0;
                }
                continue;
            }
            let mut frames = Vec::new();
            self.append_controls(path, &mut frames, usable, true);
            if self.send_handshake_done && frames.len() < usable {
                frames.push(0x1e);
                self.send_handshake_done = false;
            }
            let mut data_sent = self.ready && self.append_crypto(ONE_RTT, &mut frames, usable);
            if self.ready {
                if self.append_stream(&mut frames, usable) {
                    data_sent = true;
                    self.poll_pending = false;
                } else if self.poll_pending && frames.len() < usable {
                    frames.push(0x20);
                    self.poll_pending = false;
                    data_sent = true;
                }
            }
            let has_frames = !frames.is_empty();
            let ack = self.path_ack_pending(path);
            if !has_frames && !ack {
                idle += 1;
                if idle >= active.len() {
                    break;
                }
                continue;
            }
            let before = out.len();
            self.emit(ONE_RTT, path, frames, now, &mut out)?;
            if out.len() == before {
                idle += 1;
                if idle >= active.len() {
                    break;
                }
                continue;
            }
            idle = 0;
            if !data_sent && !ack {
                break;
            }
        }
        if self.side == Side::Server
            && self.ready
            && self.keys(HANDSHAKE).is_some()
            && self.crypto_send[HANDSHAKE].is_empty()
            && self.sent.iter().all(|packet| packet.space != HANDSHAKE)
            && !self.ack_pending[HANDSHAKE]
        {
            self.discard_space(HANDSHAKE);
        }
        Ok(out)
    }

    fn active_paths(&self) -> Vec<u64> {
        let mut active = vec![0u64];
        for (&id, path) in &self.paths {
            if id == 0 || id > self.enabled_paths || id > LOCAL_MAX_PATH_ID || path.remote.is_none()
            {
                continue;
            }
            let pending_response = self
                .path_responses
                .iter()
                .any(|(response_path, _)| *response_path == id);
            if path.validated || path.challenge_pending || pending_response {
                active.push(id);
            }
        }
        active
    }

    fn path_ack_pending(&self, path: u64) -> bool {
        self.paths.get(&path).is_some_and(|state| state.ack_pending)
    }

    fn pending_ack_len(&mut self, space: usize, path: u64) -> usize {
        let one_rtt = space == ONE_RTT || space == EARLY;
        let pending = if one_rtt {
            self.path_ack_pending(path)
        } else {
            self.ack_pending[space]
        };
        if !pending {
            return 0;
        }
        self.ack_scratch.clear();
        let multipath = space == ONE_RTT && self.multipath;
        if one_rtt {
            if let Some(state) = self.paths.get(&path) {
                put_ack(&mut self.ack_scratch, &state.ack_seen, multipath, path);
            }
        } else {
            put_ack(&mut self.ack_scratch, &self.ack_seen[space], false, 0);
        }
        self.ack_scratch.len()
    }

    fn append_controls(
        &mut self,
        path: u64,
        frames: &mut Vec<u8>,
        max_plain: usize,
        allow_path: bool,
    ) {
        while let Some(control) = self.controls.pop_front() {
            if !allow_path && matches!(&control, Control::Raw(_)) {
                self.controls.push_front(control);
                break;
            }
            let mut encoded = Vec::new();
            match &control {
                Control::MaxData(value) => {
                    encoded.push(0x10);
                    put_varint(&mut encoded, *value);
                }
                Control::MaxStreamData(id, value) => {
                    encoded.push(0x11);
                    put_varint(&mut encoded, *id);
                    put_varint(&mut encoded, *value);
                }
                Control::ResetStream(id, error) => {
                    encoded.push(0x04);
                    put_varint(&mut encoded, *id);
                    put_varint(&mut encoded, *error);
                    put_varint(&mut encoded, 0);
                }
                Control::StopSending(id, error) => {
                    encoded.push(0x05);
                    put_varint(&mut encoded, *id);
                    put_varint(&mut encoded, *error);
                }
                Control::Raw(raw) => encoded.extend_from_slice(raw),
            }
            if frames.len() + encoded.len() > max_plain {
                self.controls.push_front(control);
                break;
            }
            frames.extend_from_slice(&encoded);
        }
        if let Some(position) = self
            .path_responses
            .iter()
            .position(|(response_path, _)| *response_path == path)
        {
            let (_, token) = self.path_responses.remove(position);
            if frames.len() + 9 <= max_plain {
                frames.push(0x1b);
                frames.extend_from_slice(&token);
            } else {
                self.path_responses.push((path, token));
            }
        }
        let challenge = self
            .paths
            .get(&path)
            .filter(|state| state.challenge_pending)
            .and_then(|state| state.challenge);
        if let Some(token) = challenge
            && frames.len() + 9 <= max_plain
        {
            frames.push(0x1a);
            frames.extend_from_slice(&token);
            if let Some(state) = self.paths.get_mut(&path) {
                state.challenge_pending = false;
            }
        }
    }

    fn append_crypto(&mut self, space: usize, frames: &mut Vec<u8>, max_plain: usize) -> bool {
        if self.crypto_send[space].is_empty() {
            return false;
        }
        let remaining = max_plain.saturating_sub(frames.len());
        let room = remaining.saturating_sub(24);
        let take = room.min(self.crypto_send[space].len());
        if take == 0 {
            return false;
        }
        let offset = self.crypto_offset[space];
        frames.push(0x06);
        put_varint(frames, offset);
        put_varint(frames, take as u64);
        frames.extend_from_slice(&self.crypto_send[space][..take]);
        self.crypto_send[space].drain(..take);
        self.crypto_offset[space] += take as u64;
        true
    }

    fn append_stream(&mut self, frames: &mut Vec<u8>, max_plain: usize) -> bool {
        if self.congestion.enabled && self.congestion.window() <= self.inflight_bytes() {
            return false;
        }
        let Some(id) = self.next_send_stream() else {
            return false;
        };
        let Some(peer_limit) = self.stream_send_limit(id) else {
            return false;
        };
        let remaining = max_plain.saturating_sub(frames.len());
        let base = 1 + varint_len(id);
        if remaining <= base {
            return false;
        }
        let peer_data_room = self.peer_max_data.saturating_sub(self.sent_data);
        let (send_offset, send_len, fin_queued, fin_sent) = match self.streams.get(&id) {
            Some(stream) => (
                stream.send_offset,
                stream.send_pending(),
                stream.fin_queued,
                stream.fin_sent,
            ),
            None => return false,
        };
        let header_base = base
            + if send_offset > 0 {
                varint_len(send_offset)
            } else {
                0
            };
        let data_room = usize::try_from(peer_data_room.min(peer_limit.saturating_sub(send_offset)))
            .unwrap_or(usize::MAX);
        let mut take = send_len
            .min(data_room)
            .min(remaining.saturating_sub(header_base + 1));
        loop {
            let need = header_base + varint_len(take as u64);
            if take == 0 || take + need <= remaining {
                break;
            }
            take = take.saturating_sub(take + need - remaining);
        }
        if take > 0 {
            let fin = fin_queued && take == send_len;
            let mut kind = 0x08 | 0x02;
            if send_offset > 0 {
                kind |= 0x04;
            }
            if fin {
                kind |= 0x01;
            }
            let still_pending;
            {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return false;
                };
                let start = stream.send_start;
                frames.reserve(header_base + varint_len(take as u64) + take);
                frames.push(kind);
                put_varint(frames, id);
                if send_offset > 0 {
                    put_varint(frames, send_offset);
                }
                put_varint(frames, take as u64);
                frames.extend_from_slice(&stream.send[start..start + take]);
                stream.send_start += take;
                stream.send_offset += take as u64;
                if fin {
                    stream.fin_sent = true;
                    stream.write_closed = true;
                }
                stream.compact_send();
                if stream.send_pending() == 0 && stream.write_closed && stream.fin_sent {
                    stream.send = Vec::new();
                    stream.send_start = 0;
                }
                still_pending =
                    stream.send_pending() > 0 || (stream.fin_queued && !stream.fin_sent);
            }
            if !still_pending {
                self.send_ready.remove(&id);
            }
            self.sent_data += take as u64;
            self.stream_rr = id;
            true
        } else if send_len == 0 && fin_queued && !fin_sent && header_base < remaining {
            let mut kind = 0x08 | 0x02 | 0x01;
            if send_offset > 0 {
                kind |= 0x04;
            }
            let Some(stream) = self.streams.get_mut(&id) else {
                return false;
            };
            frames.reserve(header_base + 1);
            frames.push(kind);
            put_varint(frames, id);
            if send_offset > 0 {
                put_varint(frames, send_offset);
            }
            put_varint(frames, 0);
            stream.fin_sent = true;
            stream.write_closed = true;
            stream.send = Vec::new();
            stream.send_start = 0;
            self.send_ready.remove(&id);
            self.stream_rr = id;
            true
        } else {
            false
        }
    }

    fn next_send_stream(&self) -> Option<u64> {
        self.send_ready
            .range((
                std::ops::Bound::Excluded(self.stream_rr),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .or_else(|| self.send_ready.iter().next())
            .copied()
    }

    fn stream_send_limit(&self, id: u64) -> Option<u64> {
        if id & 0x2 != 0 {
            return None;
        }
        self.streams.get(&id).map(|stream| stream.send_limit)
    }

    fn max_plaintext(&self, space: usize) -> usize {
        let overhead = if space == ONE_RTT || space == EARLY {
            1 + self.dcid.len() + 4 + 16
        } else {
            1 + 4
                + 1
                + self.dcid.len()
                + 1
                + self.scid.len()
                + usize::from(space == INITIAL)
                + 2
                + 4
                + 16
        };
        self.send_limit.saturating_sub(overhead)
    }

    fn emit(
        &mut self,
        space: usize,
        path: u64,
        frames: Vec<u8>,
        now: Instant,
        out: &mut Vec<(u64, Vec<u8>)>,
    ) -> Res<()> {
        let max_plain = self.max_plaintext(space);
        if frames.len() > max_plain {
            return Err("slipstream: frame exceeds packet limit".to_owned());
        }
        let one_rtt = space == ONE_RTT || space == EARLY;
        let path = if one_rtt { path } else { 0 };
        let mut acked = false;
        let seen = if one_rtt {
            self.paths
                .get_mut(&path)
                .map(|state| std::mem::take(&mut state.ack_seen))
                .unwrap_or_default()
        } else {
            std::mem::take(&mut self.ack_seen[space])
        };
        let pending = if one_rtt {
            self.path_ack_pending(path)
        } else {
            self.ack_pending[space]
        };
        self.ack_scratch.clear();
        if pending {
            put_ack(
                &mut self.ack_scratch,
                &seen,
                space == ONE_RTT && self.multipath,
                path,
            );
            if !self.ack_scratch.is_empty() && self.ack_scratch.len() + frames.len() <= max_plain {
                acked = true;
            } else {
                self.ack_scratch.clear();
            }
        }
        if frames.is_empty() && self.ack_scratch.is_empty() {
            if one_rtt {
                if let Some(state) = self.paths.get_mut(&path)
                    && state.ack_seen.is_empty()
                {
                    state.ack_seen = seen;
                }
            } else if self.ack_seen[space].is_empty() {
                self.ack_seen[space] = seen;
            }
            return Ok(());
        }
        let pn = if one_rtt {
            self.paths.get_mut(&path).map_or(0, |state| {
                let pn = state.next_pn;
                state.next_pn += 1;
                pn
            })
        } else {
            let pn = self.next_pn[space];
            self.next_pn[space] += 1;
            pn
        };
        let packet = self.seal(space, path, pn, &frames, &self.ack_scratch)?;
        if acked {
            if one_rtt {
                if let Some(state) = self.paths.get_mut(&path) {
                    state.ack_pending = false;
                    state.ack_seen.clear();
                }
            } else {
                self.ack_pending[space] = false;
                self.ack_seen[space].clear();
            }
        } else if one_rtt {
            if let Some(state) = self.paths.get_mut(&path)
                && state.ack_seen.is_empty()
            {
                state.ack_seen = seen;
            }
        } else if self.ack_seen[space].is_empty() {
            self.ack_seen[space] = seen;
        }
        if !frames.is_empty() {
            let size = packet.len() as u64;
            self.sent.push(InFlight {
                pn,
                space,
                path,
                sent_at: now,
                size: packet.len(),
                frames,
            });
            self.inflight = self.inflight.saturating_add(size);
            if self.sent.len() > MAX_INFLIGHT * 4 {
                let removed = self.sent.remove(0);
                self.inflight = self.inflight.saturating_sub(removed.size as u64);
            }
        }
        out.push((path, packet));
        Ok(())
    }

    fn retransmit_space(
        &mut self,
        space: usize,
        now: Instant,
        out: &mut Vec<(u64, Vec<u8>)>,
    ) -> Res<bool> {
        if self.sent.is_empty() {
            return Ok(false);
        }
        let pto = self.pto();
        if let Some(first) = self.sent.first()
            && now.saturating_duration_since(first.sent_at) < pto
        {
            return Ok(false);
        }
        let max_plain = self.max_plaintext(space);
        let Some(index) = self.sent.iter().position(|packet| {
            packet.space == space
                && now.saturating_duration_since(packet.sent_at) >= pto
                && packet.frames.len() <= max_plain
        }) else {
            return Ok(false);
        };
        let (packet_space, packet_path, frames_len) = {
            let packet = &self.sent[index];
            (packet.space, packet.path, packet.frames.len())
        };
        let ack_room = self.pending_ack_len(packet_space, packet_path);
        if frames_len + ack_room > max_plain {
            return Ok(false);
        }
        let packet = self.sent.remove(index);
        self.inflight = self.inflight.saturating_sub(packet.size as u64);
        self.congestion.on_loss();
        if trace_enabled() {
            eprintln!(
                "trace retransmit space={space} path={} pn={} age_ms={} frames={}",
                packet.path,
                packet.pn,
                now.saturating_duration_since(packet.sent_at).as_millis(),
                packet.frames.len()
            );
        }
        self.emit(packet.space, packet.path, packet.frames, now, out)?;
        Ok(true)
    }

    fn pto(&self) -> Duration {
        self.srtt
            .map_or(Duration::from_millis(300), |srtt| {
                srtt * 2 + self.rttvar * 4 + Duration::from_millis(25)
            })
            .max(Duration::from_millis(150))
    }

    fn seal(&self, space: usize, path: u64, pn: u64, frames: &[u8], ack: &[u8]) -> Res<Vec<u8>> {
        let keys = if space == EARLY {
            self.early_local
                .as_ref()
                .ok_or_else(|| "slipstream: early keys unavailable".to_owned())?
        } else {
            &self
                .keys(space)
                .ok_or_else(|| "slipstream: packet keys unavailable".to_owned())?
                .local
        };
        let dcid = if space == ONE_RTT {
            match self
                .paths
                .get(&path)
                .and_then(|state| state.remote.as_deref())
            {
                Some(cid) => cid,
                None if path == 0 => &self.dcid,
                None => return Err("slipstream: path has no remote connection id".to_owned()),
            }
        } else {
            &self.dcid
        };
        seal_packet(
            keys,
            space,
            (self.multipath && space == ONE_RTT).then_some(path),
            pn,
            frames,
            ack,
            (dcid, &self.scid),
        )
    }

    pub(super) fn receive(&mut self, datagram: &[u8], now: Instant) -> Res<()> {
        let mut buf = datagram.to_vec();
        self.receive_mut(&mut buf, now)
    }

    pub(super) fn receive_mut(&mut self, datagram: &mut [u8], now: Instant) -> Res<()> {
        let mut offset = 0usize;
        while offset < datagram.len() {
            let first = datagram[offset];
            if first & 0x80 != 0 {
                let Some(header) = parse_long_header(&datagram[offset..]) else {
                    break;
                };
                let end = offset + header.packet_end;
                if end > datagram.len() {
                    break;
                }
                if header.ptype == 1 || header.ptype == 3 {
                    offset = end;
                    continue;
                }
                let space = match header.ptype {
                    0 => INITIAL,
                    2 => HANDSHAKE,
                    _ => break,
                };
                if self.side == Side::Client && !self.dcid_locked && !header.scid.is_empty() {
                    self.dcid.clear();
                    self.dcid.extend_from_slice(&header.scid);
                    self.dcid_locked = true;
                    let remote = self.dcid.clone();
                    if let Some(path) = self.paths.get_mut(&0) {
                        path.remote = Some(remote);
                    }
                }
                let opened = self.open_in_place(
                    space,
                    0,
                    &mut datagram[offset..end],
                    header.pn_offset,
                    now,
                )?;
                offset = end;
                if !opened {
                    break;
                }
            } else {
                let path = self.path_for_datagram(&datagram[offset..]);
                let pn_offset = 1 + self.scid.len();
                let mut opened = false;
                if self.keys[ONE_RTT].is_some() {
                    let mut probe = datagram[offset..].to_vec();
                    opened = self.open_in_place(ONE_RTT, path, &mut probe, pn_offset, now)?;
                }
                if !opened && self.early_remote.is_some() {
                    let mut probe = datagram[offset..].to_vec();
                    let _ = self.open_in_place(EARLY, 0, &mut probe, pn_offset, now)?;
                }
                break;
            }
        }
        Ok(())
    }

    fn open_in_place(
        &mut self,
        space: usize,
        path: u64,
        packet: &mut [u8],
        pn_offset: usize,
        now: Instant,
    ) -> Res<bool> {
        let one_rtt = space == ONE_RTT || space == EARLY;
        let keys = if space == EARLY {
            self.early_remote.as_ref()
        } else {
            self.keys(space).map(|keys| &keys.remote)
        };
        let Some(keys) = keys else {
            return Ok(false);
        };
        let largest = if one_rtt {
            match self.paths.get(&path) {
                Some(state) => state.largest,
                None => return Ok(false),
            }
        } else {
            self.largest[space]
        };
        let Some((pn, header_end, plain_len)) = open_packet(
            keys,
            packet,
            pn_offset,
            largest,
            space == ONE_RTT && self.multipath,
            path,
        ) else {
            return Ok(false);
        };
        if one_rtt {
            let Some(state) = self.paths.get_mut(&path) else {
                return Ok(false);
            };
            match state.ack_seen.binary_search(&pn) {
                Ok(_) => return Ok(true),
                Err(position) => state.ack_seen.insert(position, pn),
            }
            state.largest = state.largest.max(pn);
            if state.ack_seen.len() > ACK_WINDOW as usize {
                let cutoff = state.largest.saturating_sub(ACK_WINDOW);
                let stale = state.ack_seen.partition_point(|oldest| *oldest < cutoff);
                state.ack_seen.drain(..stale);
            }
        } else {
            match self.ack_seen[space].binary_search(&pn) {
                Ok(_) => return Ok(true),
                Err(position) => self.ack_seen[space].insert(position, pn),
            }
            self.largest[space] = self.largest[space].max(pn);
            if self.ack_seen[space].len() > ACK_WINDOW as usize {
                let cutoff = self.largest[space].saturating_sub(ACK_WINDOW);
                let seen = &mut self.ack_seen[space];
                let stale = seen.partition_point(|oldest| *oldest < cutoff);
                seen.drain(..stale);
            }
        }
        self.handle_frames(
            space,
            path,
            &packet[header_end..header_end + plain_len],
            now,
        )?;
        if space == HANDSHAKE {
            self.discard_space(INITIAL);
        }
        Ok(true)
    }

    fn handle_frames(&mut self, space: usize, path: u64, payload: &[u8], now: Instant) -> Res<()> {
        let mut at = 0usize;
        while at < payload.len() {
            let Some(kind) = get_varint(payload, &mut at) else {
                break;
            };
            if !matches!(
                kind,
                0x00 | 0x02 | 0x03 | 0x1c | 0x1d | 0x20 | FRAME_PATH_ACK | FRAME_PATH_ACK_ECN
            ) {
                self.note_ack(space, path);
            }
            match kind {
                0x00 => {}
                0x01 => {}
                0x02 | 0x03 | FRAME_PATH_ACK | FRAME_PATH_ACK_ECN => {
                    let path_ack = matches!(kind, FRAME_PATH_ACK | FRAME_PATH_ACK_ECN);
                    let ack_path = if path_ack {
                        get_varint(payload, &mut at).unwrap_or(0)
                    } else {
                        0
                    };
                    let Some(largest) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let _delay = get_varint(payload, &mut at);
                    let Some(count) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let Some(first) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let count = usize::try_from(count)
                        .unwrap_or(usize::MAX)
                        .min(payload.len() / 2);
                    let mut ranges = std::mem::take(&mut self.ack_ranges);
                    ranges.clear();
                    let mut low = largest.saturating_sub(first);
                    ranges.push((low, largest));
                    for _ in 0..count {
                        let Some(gap) = get_varint(payload, &mut at) else {
                            break;
                        };
                        let Some(len) = get_varint(payload, &mut at) else {
                            break;
                        };
                        let high = low.saturating_sub(gap + 2);
                        low = high.saturating_sub(len);
                        ranges.push((low, high));
                    }
                    if matches!(kind, 0x03 | FRAME_PATH_ACK_ECN) {
                        let _ = get_varint(payload, &mut at);
                        let _ = get_varint(payload, &mut at);
                        let _ = get_varint(payload, &mut at);
                    }
                    self.ack(space, ack_path, &ranges, now);
                    self.ack_ranges = ranges;
                }
                0x04 => {
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let _error = get_varint(payload, &mut at);
                    let _final_size = get_varint(payload, &mut at);
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.reset = true;
                        stream.eof = true;
                        stream.recv = Vec::new();
                        stream.recv_start = 0;
                        stream.recv_map.clear();
                    }
                    if trace_enabled() {
                        eprintln!("trace frame reset_stream id={id}");
                    }
                }
                0x05 => {
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let _ = get_varint(payload, &mut at);
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.send = Vec::new();
                        stream.send_start = 0;
                        stream.write_closed = true;
                        stream.fin_queued = false;
                    }
                    self.send_ready.remove(&id);
                    if trace_enabled() {
                        eprintln!("trace frame stop_sending id={id}");
                    }
                }
                0x06 => {
                    if space == EARLY {
                        break;
                    }
                    let Some(offset) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let Some(len) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let len = usize::try_from(len).unwrap_or(usize::MAX);
                    let end = at.saturating_add(len).min(payload.len());
                    self.feed_crypto(space, offset, &payload[at..end])?;
                    at = end;
                }
                0x07 => {
                    let Some(len) = get_varint(payload, &mut at) else {
                        break;
                    };
                    at = at.saturating_add(usize::try_from(len).unwrap_or(0));
                }
                0x08..=0x0f => {
                    if space != ONE_RTT && space != EARLY {
                        break;
                    }
                    let off_bit = kind & 0x04 != 0;
                    let len_bit = kind & 0x02 != 0;
                    let fin = kind & 0x01 != 0;
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let offset = if off_bit {
                        match get_varint(payload, &mut at) {
                            Some(offset) => offset,
                            None => break,
                        }
                    } else {
                        0
                    };
                    let len = if len_bit {
                        match get_varint(payload, &mut at) {
                            Some(len) => usize::try_from(len).unwrap_or(usize::MAX),
                            None => break,
                        }
                    } else {
                        payload.len().saturating_sub(at)
                    };
                    let end = at.saturating_add(len).min(payload.len());
                    self.feed_stream(id, offset, &payload[at..end], fin)?;
                    at = end;
                }
                0x10 => {
                    if let Some(value) = get_varint(payload, &mut at) {
                        if trace_enabled() {
                            eprintln!(
                                "trace frame max_data value={value} old={} sent={}",
                                self.peer_max_data, self.sent_data
                            );
                        }
                        self.peer_max_data = self.peer_max_data.max(value);
                    }
                }
                0x11 => {
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let Some(value) = get_varint(payload, &mut at) else {
                        break;
                    };
                    if trace_enabled() {
                        eprintln!("trace frame max_stream_data id={id} value={value}");
                    }
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.send_limit = stream.send_limit.max(value);
                    }
                }
                0x12 => {
                    if let Some(value) = get_varint(payload, &mut at) {
                        self.peer_max_bidi = self.peer_max_bidi.max(value);
                    }
                }
                0x13 => {
                    let _ = get_varint(payload, &mut at);
                }
                0x14 | 0x16 => {
                    let _ = get_varint(payload, &mut at);
                }
                0x15 => {
                    let _ = get_varint(payload, &mut at);
                    let _ = get_varint(payload, &mut at);
                }
                0x17 => {
                    let _ = get_varint(payload, &mut at);
                }
                0x18 => {
                    let _ = get_varint(payload, &mut at);
                    let _ = get_varint(payload, &mut at);
                    let Some(len) = get_varint(payload, &mut at) else {
                        break;
                    };
                    at = at
                        .saturating_add(usize::try_from(len).unwrap_or(0))
                        .saturating_add(16);
                }
                0x19 => {
                    let _ = get_varint(payload, &mut at);
                }
                0x1a => {
                    if at + 8 > payload.len() {
                        break;
                    }
                    let mut token = [0u8; 8];
                    token.copy_from_slice(&payload[at..at + 8]);
                    at += 8;
                    if let Some(state) = self.paths.get_mut(&path) {
                        state.validated = true;
                    }
                    self.path_responses.push((path, token));
                }
                0x1b => {
                    if at + 8 > payload.len() {
                        break;
                    }
                    let mut token = [0u8; 8];
                    token.copy_from_slice(&payload[at..at + 8]);
                    at += 8;
                    if let Some(state) = self.paths.get_mut(&path)
                        && state.challenge == Some(token)
                    {
                        state.validated = true;
                        state.challenge_pending = false;
                        state.challenge = None;
                    }
                }
                FRAME_PATH_NEW_CID => {
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let _sequence = get_varint(payload, &mut at);
                    let _retire = get_varint(payload, &mut at);
                    let Some(&len) = payload.get(at) else {
                        break;
                    };
                    at += 1;
                    let len = usize::from(len);
                    if at + len + 16 > payload.len() {
                        break;
                    }
                    let cid = payload[at..at + len].to_vec();
                    at += len + 16;
                    if id > 0 && id <= LOCAL_MAX_PATH_ID {
                        self.ensure_path(id)?;
                        if let Some(state) = self.paths.get_mut(&id)
                            && state.remote.is_none()
                        {
                            state.remote = Some(cid);
                        }
                        if self.side == Side::Client && id <= self.enabled_paths {
                            self.activate_path(id)?;
                        }
                    }
                }
                FRAME_PATH_RETIRE_CID => {
                    let _ = get_varint(payload, &mut at);
                    let _ = get_varint(payload, &mut at);
                }
                FRAME_PATH_ABANDON => {
                    let Some(id) = get_varint(payload, &mut at) else {
                        break;
                    };
                    let _ = get_varint(payload, &mut at);
                    if id > 0 {
                        self.paths.remove(&id);
                        self.local_cids.retain(|_, path| *path != id);
                        self.path_responses.retain(|(path, _)| *path != id);
                        self.sent.retain(|packet| packet.path != id);
                        self.inflight = self.sent.iter().map(|packet| packet.size as u64).sum();
                    }
                }
                FRAME_PATH_AVAILABLE | FRAME_PATH_BACKUP => {
                    let _ = get_varint(payload, &mut at);
                    let _ = get_varint(payload, &mut at);
                }
                FRAME_MAX_PATH_ID => {
                    if let Some(value) = get_varint(payload, &mut at) {
                        self.peer_max_path_id = self.peer_max_path_id.max(value);
                        self.ensure_paths()?;
                    }
                }
                FRAME_PATH_BLOCKED => {
                    let _ = get_varint(payload, &mut at);
                }
                0x1c => {
                    let code = get_varint(payload, &mut at).unwrap_or(0);
                    return Err(format!("slipstream: connection closed ({code})"));
                }
                0x1d => {
                    let code = get_varint(payload, &mut at).unwrap_or(0);
                    return Err(format!("slipstream: application closed ({code})"));
                }
                0x1e => {
                    if self.side == Side::Client {
                        self.discard_handshake = true;
                    }
                }
                0x20 => {}
                0x30 | 0x31 => {
                    let Some(len) = get_varint(payload, &mut at) else {
                        break;
                    };
                    at = at.saturating_add(usize::try_from(len).unwrap_or(0));
                }
                _ => return Err(format!("slipstream: unknown frame {kind:#x}")),
            }
        }
        Ok(())
    }

    fn note_ack(&mut self, space: usize, path: u64) {
        if space == ONE_RTT || space == EARLY {
            if let Some(state) = self.paths.get_mut(&path) {
                state.ack_pending = true;
            }
        } else {
            self.ack_pending[space] = true;
        }
    }

    fn ack(&mut self, space: usize, path: u64, ranges: &[(u64, u64)], now: Instant) {
        if !self.sent.is_empty() {
            let mut newest: Option<Instant> = None;
            let mut acked_bytes = 0u64;
            let mut inflight = self.inflight;
            self.sent.retain(|packet| {
                let same_space = if space == ONE_RTT {
                    (packet.space == ONE_RTT && packet.path == path)
                        || (packet.space == EARLY && path == 0)
                } else {
                    packet.space == space
                };
                let matched = same_space
                    && ranges
                        .iter()
                        .any(|(low, high)| packet.pn >= *low && packet.pn <= *high);
                if matched {
                    if newest.is_none_or(|best| packet.sent_at > best) {
                        newest = Some(packet.sent_at);
                    }
                    acked_bytes = acked_bytes.saturating_add(packet.size as u64);
                    inflight = inflight.saturating_sub(packet.size as u64);
                    false
                } else {
                    true
                }
            });
            self.inflight = inflight;
            if let Some(sent_at) = newest {
                let sample = now.saturating_duration_since(sent_at);
                if let Some(srtt) = self.srtt {
                    let diff = sample.abs_diff(srtt);
                    self.rttvar = (self.rttvar * 3 + diff) / 4;
                    self.srtt = Some((srtt * 7 + sample) / 8);
                } else {
                    self.srtt = Some(sample);
                    self.rttvar = sample / 2;
                }
                self.congestion.on_ack(acked_bytes, sample);
            }
        }
        if space == HANDSHAKE
            && self.side == Side::Server
            && self.ready
            && self.crypto_send[HANDSHAKE].is_empty()
            && self.sent.iter().all(|packet| packet.space != HANDSHAKE)
            && !self.ack_pending[HANDSHAKE]
        {
            self.discard_space(HANDSHAKE);
        }
    }

    fn feed_crypto(&mut self, space: usize, offset: u64, data: &[u8]) -> Res<()> {
        if data.is_empty() {
            return Ok(());
        }
        let buffered = self.crypto_recv[space].entry(offset).or_default();
        if data.len() > buffered.len() {
            buffered.clear();
            buffered.extend_from_slice(data);
        }
        loop {
            let next = self.crypto_next[space];
            let Some((&offset, _)) = self.crypto_recv[space].first_key_value() else {
                break;
            };
            if offset > next {
                break;
            }
            let data = self.crypto_recv[space].remove(&offset).unwrap_or_default();
            let skip = usize::try_from(next.saturating_sub(offset)).unwrap_or(usize::MAX);
            if skip >= data.len() {
                continue;
            }
            self.tls_idle = false;
            self.tls
                .read_hs(&data[skip..])
                .map_err(|error| format!("slipstream: tls read: {error}"))?;
            self.crypto_next[space] = next.saturating_add((data.len() - skip) as u64);
            self.pump_tls()?;
        }
        Ok(())
    }

    fn feed_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Res<()> {
        if id & 0x2 != 0 {
            return Ok(());
        }
        let end = offset.saturating_add(data.len() as u64);
        if let Some(stream) = self.streams.get(&id)
            && stream.reset
        {
            return Ok(());
        }
        if !self.streams.contains_key(&id) {
            if id / 4 >= MAX_STREAMS {
                return Err("slipstream: stream limit violated".to_owned());
            }
            if end > WINDOW {
                return Err("slipstream: stream flow control violated".to_owned());
            }
            if self.local_received + end > self.local_data_limit {
                return Err("slipstream: connection flow control violated".to_owned());
            }
            let send_limit = self.peer_bidi_local;
            let mut stream = Stream::new(send_limit);
            stream.recv_max = end;
            if fin {
                stream.fin_at = Some(end);
            }
            if !data.is_empty() {
                stream_feed(&mut stream, offset, data);
            }
            stream.finish_check();
            self.streams.insert(id, stream);
            self.new_streams.push(id);
            self.local_received += end;
            if trace_enabled() {
                eprintln!(
                    "trace new_stream id={id} off={offset} len={} fin={fin} end={end} send_limit={}",
                    data.len(),
                    self.peer_bidi_local
                );
            }
            return Ok(());
        }
        let added;
        {
            let stream = self.streams.get_mut(&id).expect("stream inserted");
            if end > stream.local_limit {
                return Err("slipstream: stream flow control violated".to_owned());
            }
            added = end.saturating_sub(stream.recv_max);
            if self.local_received + added > self.local_data_limit {
                return Err("slipstream: connection flow control violated".to_owned());
            }
            if fin {
                match stream.fin_at {
                    Some(previous) if previous != end => {
                        return Err("slipstream: inconsistent fin".to_owned());
                    }
                    _ => stream.fin_at = Some(end),
                }
            }
            stream.recv_max = stream.recv_max.max(end);
            if !data.is_empty() {
                if offset < stream.read_offset {
                    let skip = usize::try_from(stream.read_offset - offset).unwrap_or(usize::MAX);
                    if skip >= data.len() {
                        stream.finish_check();
                        self.local_received += added;
                        return Ok(());
                    }
                    stream_feed(stream, stream.read_offset, &data[skip..]);
                } else {
                    stream_feed(stream, offset, data);
                }
            }
            stream.finish_check();
        }
        self.local_received += added;
        Ok(())
    }
}

fn stream_feed(stream: &mut Stream, offset: u64, data: &[u8]) {
    let mut offset = offset;
    let mut data = data;
    let end = stream.read_offset + stream.recv_pending() as u64;
    if offset < end {
        let overlap = usize::try_from(end - offset).unwrap_or(usize::MAX);
        if overlap >= data.len() {
            return;
        }
        offset = end;
        data = &data[overlap..];
    }
    if offset == end {
        stream.recv.extend_from_slice(data);
    } else {
        let entry = stream.recv_map.entry(offset).or_default();
        if data.len() > entry.len() {
            entry.clear();
            entry.extend_from_slice(data);
        }
    }
    loop {
        let contiguous = stream.read_offset + stream.recv_pending() as u64;
        let Some((&first, _)) = stream.recv_map.first_key_value() else {
            break;
        };
        if first > contiguous {
            break;
        }
        let mut buffered = stream.recv_map.remove(&first).unwrap_or_default();
        if first < contiguous {
            let skip = usize::try_from(contiguous - first).unwrap_or(usize::MAX);
            if skip >= buffered.len() {
                continue;
            }
            buffered.drain(..skip);
        }
        stream.recv.extend_from_slice(&buffered);
    }
}

fn transport_params(odcid: Option<&[u8]>, scid: &[u8], stream_dest: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(odcid) = odcid {
        put_parameter(&mut out, 0x00, odcid);
    }
    let mut uint = Vec::new();
    let mut param = |id: u64, value: u64| {
        uint.clear();
        put_varint(&mut uint, value);
        put_parameter(&mut out, id, &uint);
    };
    param(0x01, 30_000);
    param(0x03, 1232);
    param(0x04, WINDOW);
    param(0x05, WINDOW);
    param(0x06, WINDOW);
    param(0x07, WINDOW);
    param(0x08, MAX_STREAMS);
    param(0x09, 4);
    param(0x0a, 3);
    param(0x0b, 25);
    param(0x0e, 8);
    param(TP_MULTIPATH, LOCAL_MAX_PATH_ID);
    put_parameter(&mut out, 0x0f, scid);
    if stream_dest {
        put_parameter(&mut out, TP_STREAM_DEST, &[1]);
    }
    out
}

fn put_parameter(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    put_varint(out, id);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

pub(super) fn put_varint(buf: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        buf.push(value as u8);
    } else if value < 1 << 14 {
        buf.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        buf.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn varint_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

fn get_varint(buf: &[u8], at: &mut usize) -> Option<u64> {
    let first = *buf.get(*at)?;
    let len = 1usize << (first >> 6);
    let end = at.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for index in 1..len {
        value = (value << 8) | u64::from(buf[*at + index]);
    }
    *at = end;
    Some(value)
}

fn decode_pn(truncated: u64, bits: u32, largest: u64) -> u64 {
    let expected = largest.wrapping_add(1);
    let window = 1u64 << bits;
    let half = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + half <= expected {
        candidate.wrapping_add(window)
    } else if candidate > expected.wrapping_add(half) && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

fn put_ack(buf: &mut Vec<u8>, seen: &[u64], multipath: bool, path: u64) {
    let mut iter = seen.iter().rev();
    let Some(&largest) = iter.next() else {
        return;
    };
    let mut ranges = [(0u64, 0u64); 32];
    let mut range_count = 0usize;
    let mut high = largest;
    let mut low = largest;
    for &pn in iter {
        if pn + 1 == low {
            low = pn;
        } else if range_count >= 31 {
            break;
        } else {
            ranges[range_count] = (low, high);
            range_count += 1;
            low = pn;
            high = pn;
        }
    }
    ranges[range_count] = (low, high);
    range_count += 1;
    if multipath {
        put_varint(buf, FRAME_PATH_ACK);
        put_varint(buf, path);
    } else {
        buf.push(0x02);
    }
    let (first_low, first_high) = ranges[0];
    put_varint(buf, first_high);
    put_varint(buf, 0);
    put_varint(buf, (range_count - 1) as u64);
    put_varint(buf, first_high - first_low);
    for pair in ranges[..range_count].windows(2) {
        let (previous_low, _) = pair[0];
        let (low, high) = pair[1];
        put_varint(buf, previous_low.saturating_sub(high).saturating_sub(2));
        put_varint(buf, high - low);
    }
}

fn seal_packet(
    local: &DirectionalKeys,
    space: usize,
    path: Option<u64>,
    pn: u64,
    frames: &[u8],
    ack: &[u8],
    cids: (&[u8], &[u8]),
) -> Res<Vec<u8>> {
    let (dcid, scid) = cids;
    let pn_len = 4usize;
    let mut padded = Vec::new();
    let (plain_a, plain_b) = if space == INITIAL {
        let base = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 4 + 16;
        let mut target = frames.len() + ack.len();
        loop {
            let total = base + varint_len((pn_len + target + 16) as u64) + target;
            if total >= MIN_INITIAL_DATAGRAM {
                break;
            }
            target += MIN_INITIAL_DATAGRAM - total;
        }
        if target > frames.len() + ack.len() {
            padded.extend_from_slice(ack);
            padded.extend_from_slice(frames);
            padded.resize(target, 0);
            (&padded[..], &[][..])
        } else {
            (ack, frames)
        }
    } else {
        (ack, frames)
    };
    let plain_len = plain_a.len() + plain_b.len();
    let mut packet = Vec::with_capacity(plain_len + 64);
    if space == ONE_RTT || space == EARLY {
        packet.push(0x40 | (pn_len as u8 - 1));
        packet.extend_from_slice(dcid);
    } else {
        let packet_type = match space {
            INITIAL => 0u8,
            HANDSHAKE => 2u8,
            _ => 3u8,
        };
        packet.push(0x80 | 0x40 | (packet_type << 4) | (pn_len as u8 - 1));
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.push(u8::try_from(dcid.len()).unwrap_or(0));
        packet.extend_from_slice(dcid);
        packet.push(u8::try_from(scid.len()).unwrap_or(0));
        packet.extend_from_slice(scid);
        if packet_type == 0 {
            put_varint(&mut packet, 0);
        }
        put_varint(&mut packet, (pn_len + plain_len + 16) as u64);
    }
    let pn_offset = packet.len();
    packet.extend_from_slice(&(pn as u32).to_be_bytes());
    let header_len = packet.len();
    packet.extend_from_slice(plain_a);
    packet.extend_from_slice(plain_b);
    let (header, body) = packet.split_at_mut(header_len);
    let tag = (if let Some(path) = path {
        local
            .packet
            .encrypt_in_place_for_path(path as u32, pn, header, body)
    } else {
        local.packet.encrypt_in_place(pn, header, body)
    })
    .map_err(|error| format!("slipstream: seal: {error}"))?;
    packet.extend_from_slice(tag.as_ref());
    let sample_len = local.header.sample_len();
    if packet.len() < pn_offset + 4 + sample_len {
        return Err("slipstream: short packet".to_owned());
    }
    let mut sample = [0u8; 16];
    let sample = sample
        .get_mut(..sample_len)
        .ok_or_else(|| "slipstream: sample length".to_owned())?;
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 4 + sample_len]);
    let (first, rest) = packet.split_at_mut(1);
    let pn_slice = &mut rest[pn_offset - 1..pn_offset - 1 + pn_len];
    local
        .header
        .encrypt_in_place(sample, &mut first[0], pn_slice)
        .map_err(|error| format!("slipstream: header seal: {error}"))?;
    Ok(packet)
}

fn open_packet(
    keys: &DirectionalKeys,
    packet: &mut [u8],
    pn_offset: usize,
    largest: u64,
    multipath: bool,
    path: u64,
) -> Option<(u64, usize, usize)> {
    let sample_len = keys.header.sample_len();
    if packet.len() < pn_offset + 4 + sample_len {
        return None;
    }
    let mut sample = [0u8; 16];
    let sample = sample.get_mut(..sample_len)?;
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 4 + sample_len]);
    let mut first = packet[0];
    let mut pnb = [
        packet[pn_offset],
        packet[pn_offset + 1],
        packet[pn_offset + 2],
        packet[pn_offset + 3],
    ];
    keys.header
        .decrypt_in_place(sample, &mut first, &mut pnb)
        .ok()?;
    let pn_len = usize::from(first & 0x03) + 1;
    let truncated = pnb[..pn_len]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let pn = decode_pn(truncated, (pn_len * 8) as u32, largest);
    packet[0] = first;
    packet[pn_offset..pn_offset + 4].copy_from_slice(&pnb);
    let header_end = pn_offset + pn_len;
    if packet.len() <= header_end + 16 {
        return None;
    }
    let (header, body) = packet.split_at_mut(header_end);
    let plain = if multipath {
        keys.packet
            .decrypt_in_place_for_path(path as u32, pn, header, body)
            .ok()?
    } else {
        keys.packet.decrypt_in_place(pn, header, body).ok()?
    };
    Some((pn, header_end, plain.len()))
}

struct LongHeader {
    ptype: u8,
    pn_offset: usize,
    packet_end: usize,
    dcid: Vec<u8>,
    scid: Vec<u8>,
}

fn parse_long_header(packet: &[u8]) -> Option<LongHeader> {
    if packet.len() < 7 || packet[0] & 0x80 == 0 {
        return None;
    }
    let ptype = (packet[0] >> 4) & 0x03;
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version != 1 {
        return None;
    }
    let mut at = 5usize;
    let dcid_len = usize::from(*packet.get(at)?);
    at += 1;
    if dcid_len > 20 || at + dcid_len > packet.len() {
        return None;
    }
    let dcid = packet[at..at + dcid_len].to_vec();
    at += dcid_len;
    let scid_len = usize::from(*packet.get(at)?);
    at += 1;
    if scid_len > 20 || at + scid_len > packet.len() {
        return None;
    }
    let scid = packet[at..at + scid_len].to_vec();
    at += scid_len;
    if ptype == 0 {
        let token_len = get_varint(packet, &mut at)?;
        at = at.checked_add(usize::try_from(token_len).ok()?)?;
        if at > packet.len() {
            return None;
        }
    }
    let length = get_varint(packet, &mut at)?;
    let pn_offset = at;
    let packet_end = pn_offset.checked_add(usize::try_from(length).ok()?)?;
    if packet_end > packet.len() || packet_end < pn_offset + 17 {
        return None;
    }
    Some(LongHeader {
        ptype,
        pn_offset,
        packet_end,
        dcid,
        scid,
    })
}

pub(super) fn split_initial(datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let header = parse_long_header(datagram)?;
    if header.ptype != 0 {
        return None;
    }
    Some((header.dcid, header.scid))
}

pub(super) fn long_cids(datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u8)> {
    let header = parse_long_header(datagram)?;
    Some((header.dcid, header.scid, header.ptype))
}

pub(super) fn destination_cid(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.first().is_some_and(|byte| byte & 0x80 != 0) {
        if datagram.len() < 7
            || datagram[1..5] != 1u32.to_be_bytes()
            || usize::from(datagram[5]) > 20
        {
            return None;
        }
        let len = usize::from(datagram[5]);
        return datagram.get(6..6 + len);
    }
    datagram.get(1..1 + CID_LEN)
}

pub(super) fn trace_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("FERROX_SLIPSTREAM_TRACE").is_some())
}
