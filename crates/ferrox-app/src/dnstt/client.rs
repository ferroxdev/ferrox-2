//! DNSTT client, link rotation, and the DNS packet loop.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::Res;
use super::dns::{self, Message, Name, ParsedResponse, TYPE_TXT};
use super::kcp::{KcpConn, KcpSink};
use super::noise;
use super::queue::{ClientId, QueuePacketConn};
use super::smux::{SmuxSession, Stream};

const NUM_PADDING: usize = 3;
const NUM_PADDING_POLL: usize = 8;
const POLL_LIMIT: usize = 4;
const INIT_POLL_DELAY: Duration = Duration::from_millis(500);
const MAX_POLL_DELAY: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const LOCAL: ClientId = ClientId([0u8; 8]);

fn io_string(error: io::Error) -> String {
    error.to_string()
}

fn dns_name_capacity(domain: &Name) -> usize {
    let mut capacity = 255usize.saturating_sub(1);
    for label in &domain.0 {
        capacity = capacity.saturating_sub(label.len() + 1);
    }
    capacity * 63 / 64 * 5 / 8
}

fn fill_polls(poll: &AtomicUsize, target: usize) {
    let _ = poll.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        (value < target).then_some(target)
    });
}

fn finish_query(inflight: &AtomicUsize) {
    let _ = inflight.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        value.checked_sub(1)
    });
}

fn take_poll(poll: &AtomicUsize) -> bool {
    poll.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        value.checked_sub(1)
    })
    .is_ok()
}

struct QueryRng {
    cipher: chacha20::ChaCha20,
    block: [u8; 64],
    offset: usize,
}

impl QueryRng {
    fn new() -> Self {
        Self::with_seed(&crate::psiphon_ssh::random::<32>())
    }

    fn with_seed(seed: &[u8; 32]) -> Self {
        use chacha20::cipher::KeyIvInit;
        Self {
            cipher: chacha20::ChaCha20::new_from_slices(seed, &[0u8; 12])
                .expect("dnstt: ChaCha20 key and nonce lengths are fixed"),
            block: [0u8; 64],
            offset: 64,
        }
    }

    fn fill_10(&mut self) -> [u8; 10] {
        use chacha20::cipher::StreamCipher;
        let mut out = [0u8; 10];
        let mut filled = 0usize;
        while filled < out.len() {
            if self.offset == self.block.len() {
                self.block = [0u8; 64];
                self.cipher.apply_keystream(&mut self.block);
                self.offset = 0;
            }
            let take = (out.len() - filled).min(self.block.len() - self.offset);
            out[filled..filled + take]
                .copy_from_slice(&self.block[self.offset..self.offset + take]);
            self.offset += take;
            filled += take;
        }
        out
    }
}

fn send_query(
    socket: &UdpSocket,
    resolver: SocketAddr,
    zone: &Name,
    client_id: ClientId,
    packet: &[u8],
    random: &[u8; 10],
) -> io::Result<()> {
    let mut decoded = [0u8; 8 + 1 + 8 + 1 + 224];
    let mut len = 0usize;
    decoded[..8].copy_from_slice(&client_id.0);
    len += 8;
    let padding = if packet.is_empty() {
        NUM_PADDING_POLL
    } else {
        NUM_PADDING
    };
    decoded[len] = 0xe0 | padding as u8;
    len += 1;
    decoded[len..len + padding].copy_from_slice(&random[..padding]);
    len += padding;
    if !packet.is_empty() {
        if packet.len() >= 224 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet too long",
            ));
        }
        decoded[len] = packet.len() as u8;
        len += 1;
        decoded[len..len + packet.len()].copy_from_slice(packet);
        len += packet.len();
    }
    let id = u16::from_be_bytes([random[8], random[9]]);
    let mut wire = [0u8; dns::MAX_QUERY_WIRE];
    let wire = dns::write_query(id, zone, &decoded[..len], &mut wire)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    socket.send_to(wire, resolver).map(|_| ())
}

fn recv_loop(
    socket: UdpSocket,
    zone: Name,
    kcp: Arc<KcpConn>,
    poll: Arc<AtomicUsize>,
    inflight: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    wake: Sender<()>,
) {
    let mut buf = [0u8; 4096];
    let mut payload = Vec::with_capacity(1024);
    while !stop.load(Ordering::Acquire) {
        let n = match socket.recv_from(&mut buf) {
            Ok((n, _)) => n,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };
        finish_query(&inflight);
        let parsed: &[u8] = match dns::parse_response_fast(&buf[..n], &zone, &mut payload) {
            Some(ParsedResponse::Borrowed(bytes)) => bytes,
            Some(ParsedResponse::Copied) => &payload,
            None => {
                let Ok(message) = Message::from_wire(&buf[..n]) else {
                    continue;
                };
                if message.flags & 0x8000 != 0x8000 || message.rcode() != dns::RCODE_NOERROR {
                    continue;
                }
                if message.answer.len() != 1 {
                    continue;
                }
                let answer = &message.answer[0];
                if answer.name.prefix_before(&zone).is_none() || answer.rtype != TYPE_TXT {
                    continue;
                }
                payload.clear();
                if dns::decode_rdata_txt_into(&answer.data, &mut payload).is_err() {
                    continue;
                }
                &payload
            }
        };
        let mut offset = 0usize;
        let mut any = false;
        while offset + 2 <= parsed.len() {
            let len = usize::from(u16::from_be_bytes([parsed[offset], parsed[offset + 1]]));
            let start = offset + 2;
            let Some(end) = start.checked_add(len) else {
                break;
            };
            if end > parsed.len() {
                break;
            }
            any = true;
            kcp.input(&parsed[start..end]);
            offset = end;
        }
        if any {
            let pending = inflight.load(Ordering::Acquire);
            fill_polls(&poll, POLL_LIMIT.saturating_sub(pending));
            let _ = wake.send(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_loop(
    socket: UdpSocket,
    resolver: SocketAddr,
    zone: Name,
    client_id: ClientId,
    queue: Arc<QueuePacketConn>,
    poll: Arc<AtomicUsize>,
    inflight: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    events: mpsc::Receiver<()>,
) {
    let mut poll_delay = INIT_POLL_DELAY;
    let mut deadline = Instant::now() + poll_delay;
    let mut rng = QueryRng::new();
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut from_timer = false;
        let packet = if let Some(packet) = queue.pop_outgoing(LOCAL) {
            let _ = take_poll(&poll);
            Some(packet)
        } else if inflight.load(Ordering::Acquire) < POLL_LIMIT && take_poll(&poll) {
            None
        } else if now >= deadline {
            from_timer = true;
            None
        } else {
            match events.recv_timeout(deadline - now) {
                Ok(()) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    from_timer = true;
                    None
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        };
        if from_timer {
            poll_delay = (poll_delay * 2).min(MAX_POLL_DELAY);
        } else {
            poll_delay = INIT_POLL_DELAY;
        }
        let payload = packet.as_deref().unwrap_or(&[]);
        let random = rng.fill_10();
        let sent = send_query(&socket, resolver, &zone, client_id, payload, &random).is_ok();
        if sent {
            inflight.fetch_add(1, Ordering::AcqRel);
        } else if stop.load(Ordering::Acquire) {
            break;
        }
        deadline = Instant::now() + poll_delay;
    }
}

pub(crate) struct DnsttClient {
    zone: Name,
    session: Arc<SmuxSession>,
    streams: HashMap<u32, Arc<Stream>>,
    eofs: HashSet<u32>,
    kcp: Arc<KcpConn>,
    stop: Arc<AtomicBool>,
    wake: Sender<()>,
}

impl DnsttClient {
    pub(crate) fn session(zone: &str, server_key: [u8; 32], resolver: SocketAddr) -> Res<Self> {
        let zone = Name::parse(zone)?;
        let mtu = dns_name_capacity(&zone)
            .checked_sub(8 + 1 + NUM_PADDING + 1)
            .ok_or_else(|| "dnstt: domain leaves no room for payload".to_owned())?;
        if mtu < 80 {
            return Err(format!("dnstt: domain leaves only {mtu} bytes for payload"));
        }
        let bind = if resolver.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let socket = UdpSocket::bind(bind).map_err(io_string)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(io_string)?;
        let recv_socket = socket.try_clone().map_err(io_string)?;
        let send_socket = socket.try_clone().map_err(io_string)?;
        let client_id = ClientId(crate::psiphon_ssh::random::<8>());
        let (wake_tx, wake_rx) = mpsc::channel::<()>();
        let mut queue = QueuePacketConn::new(None);
        let wake_q = wake_tx.clone();
        queue.set_wake(move |_| {
            let _ = wake_q.send(());
        });
        let queue = Arc::new(queue);
        let q_for_sink = Arc::clone(&queue);
        let sink: KcpSink = Arc::new(move |packet| {
            q_for_sink.push_outgoing(LOCAL, packet);
        });
        let mut conv = u32::from_be_bytes(crate::psiphon_ssh::random::<4>());
        if conv == 0 {
            conv = 1;
        }
        let kcp = KcpConn::new(conv, mtu, sink);
        let stop = Arc::new(AtomicBool::new(false));
        let poll = Arc::new(AtomicUsize::new(0));
        let inflight = Arc::new(AtomicUsize::new(0));
        let zone_recv = zone.clone();
        let kcp_recv = Arc::clone(&kcp);
        let stop_recv = Arc::clone(&stop);
        let poll_recv = Arc::clone(&poll);
        let inflight_recv = Arc::clone(&inflight);
        let wake_recv = wake_tx.clone();
        thread::spawn(move || {
            recv_loop(
                recv_socket,
                zone_recv,
                kcp_recv,
                poll_recv,
                inflight_recv,
                stop_recv,
                wake_recv,
            );
        });
        let zone_send = zone.clone();
        let queue_send = Arc::clone(&queue);
        let stop_send = Arc::clone(&stop);
        let poll_send = Arc::clone(&poll);
        let inflight_send = Arc::clone(&inflight);
        thread::spawn(move || {
            send_loop(
                send_socket,
                resolver,
                zone_send,
                client_id,
                queue_send,
                poll_send,
                inflight_send,
                stop_send,
                wake_rx,
            );
        });
        let handshake = match noise::client_handshake(Arc::clone(&kcp), server_key) {
            Ok(stream) => stream,
            Err(error) => {
                stop.store(true, Ordering::Release);
                let _ = wake_tx.send(());
                kcp.close();
                return Err(format!("dnstt: noise handshake: {error}"));
            }
        };
        let io: Arc<dyn super::ByteIo> = handshake;
        let session = SmuxSession::client(io);
        let _ = socket;
        Ok(Self {
            zone,
            session,
            streams: HashMap::new(),
            eofs: HashSet::new(),
            kcp,
            stop,
            wake: wake_tx,
        })
    }

    pub(crate) fn open(&mut self, _dest: &str) -> Res<u32> {
        let stream = self.session.open_stream().map_err(io_string)?;
        let id = stream.id();
        self.streams.insert(id, stream);
        Ok(id)
    }

    pub(crate) fn open_queued(&mut self, dest: &str) -> Res<u32> {
        self.open(dest)
    }

    pub(crate) fn stream(&self, id: u32) -> Res<Arc<Stream>> {
        self.streams
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("dnstt: unknown stream {id}"))
    }

    pub(crate) fn flush(&mut self, id: u32, data: &[u8]) -> Res<()> {
        let stream = self
            .streams
            .get(&id)
            .ok_or_else(|| format!("dnstt: unknown stream {id}"))?;
        stream.write_all_stream(data).map_err(io_string)
    }

    pub(crate) fn read(&mut self, id: u32, out: &mut [u8]) -> Res<usize> {
        let stream = self
            .streams
            .get(&id)
            .ok_or_else(|| format!("dnstt: unknown stream {id}"))?;
        let n = stream.read_some(out).map_err(io_string)?;
        if n == 0 {
            self.eofs.insert(id);
        }
        Ok(n)
    }

    pub(crate) fn read_timeout(
        &mut self,
        id: u32,
        out: &mut [u8],
        timeout: Duration,
    ) -> Res<usize> {
        let stream = self
            .streams
            .get(&id)
            .ok_or_else(|| format!("dnstt: unknown stream {id}"))?;
        let n = match stream.read_some_timeout(out, timeout) {
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(0),
            Err(error) => return Err(io_string(error)),
        };
        if n == 0 && !out.is_empty() {
            self.eofs.insert(id);
        }
        Ok(n)
    }

    pub(crate) fn close_write(&mut self, id: u32) -> Res<()> {
        if let Some(stream) = self.streams.get(&id) {
            stream.close().map_err(io_string)?;
        }
        Ok(())
    }

    pub(crate) fn reset(&mut self, id: u32) {
        self.streams.remove(&id);
        self.eofs.remove(&id);
    }

    pub(crate) fn close(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.send(());
        let _ = self.session.close();
        self.kcp.close();
    }

    pub(crate) fn eof(&self, id: u32) -> bool {
        self.eofs.contains(&id)
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }
}

impl Drop for DnsttClient {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) struct DnsttLink {
    zone: String,
    key: [u8; 32],
    candidates: Vec<String>,
    state: Mutex<Option<(usize, Arc<Mutex<DnsttClient>>)>>,
    connects: AtomicUsize,
}

impl DnsttLink {
    pub(crate) fn new(zone: &str, key: [u8; 32], candidates: Vec<String>) -> Self {
        Self {
            zone: zone.to_owned(),
            key,
            candidates,
            state: Mutex::new(None),
            connects: AtomicUsize::new(0),
        }
    }

    pub(crate) fn open(&self, dest: &str) -> Res<(Arc<Mutex<DnsttClient>>, u32)> {
        self.open_inner(dest)
    }

    pub(crate) fn open_queued(&self, dest: &str) -> Res<(Arc<Mutex<DnsttClient>>, u32)> {
        self.open_inner(dest)
    }

    fn open_inner(&self, dest: &str) -> Res<(Arc<Mutex<DnsttClient>>, u32)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (start, reused) = match state.as_ref() {
            Some((index, client)) => (index + 1, Some(Arc::clone(client))),
            None => (0, None),
        };
        if let Some(client) = reused {
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(dest);
            if let Ok(id) = opened {
                return Ok((client, id));
            }
            *state = None;
        }
        let len = self.candidates.len();
        if len == 0 {
            return Err("dnstt: no resolver candidates".to_owned());
        }
        let mut last = None;
        for index in (0..len).map(|offset| (start + offset) % len) {
            let Some(address) = resolve(&self.candidates[index]) else {
                continue;
            };
            let session = match DnsttClient::session(&self.zone, self.key, address) {
                Ok(session) => session,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            self.connects.fetch_add(1, Ordering::Relaxed);
            let client = Arc::new(Mutex::new(session));
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(dest);
            if let Ok(id) = opened {
                *state = Some((index, Arc::clone(&client)));
                return Ok((client, id));
            }
            last = opened.err();
        }
        Err(last.unwrap_or_else(|| "dnstt: no resolver answered".to_owned()))
    }

    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        self.candidates.iter().filter_map(|c| resolve(c)).collect()
    }

    #[cfg(test)]
    pub(crate) fn candidates(&self) -> &[String] {
        &self.candidates
    }

    #[cfg(test)]
    pub(crate) fn connects(&self) -> usize {
        self.connects.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for DnsttLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DnsttLink")
            .field("zone", &self.zone)
            .field("candidates", &self.candidates)
            .finish_non_exhaustive()
    }
}

fn resolve(candidate: &str) -> Option<SocketAddr> {
    if let Ok(address) = candidate.parse::<SocketAddr>() {
        return Some(address);
    }
    candidate.to_socket_addrs().ok()?.next()
}

#[cfg(test)]
mod tests {
    use super::QueryRng;

    #[test]
    fn query_rng_matches_a_continuous_chacha20_stream() {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        let seed = [7u8; 32];
        let mut expected = [0u8; 128];
        chacha20::ChaCha20::new_from_slices(&seed, &[0u8; 12])
            .unwrap()
            .apply_keystream(&mut expected);
        let mut rng = QueryRng::with_seed(&seed);
        let (chunks, _) = expected.as_chunks::<10>();
        for (index, chunk) in chunks.iter().enumerate() {
            assert_eq!(rng.fill_10().as_slice(), chunk.as_slice(), "chunk {index}");
        }
    }
}
