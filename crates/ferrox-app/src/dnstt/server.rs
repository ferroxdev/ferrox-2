//! DNSTT server: DNS query handling, KCP sessions, Noise, smux and upstream streams.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::dns::{
    self, EXTENDED_RCODE_BADVERS, Message, Name, Question, RCODE_FORMAT, RCODE_NAME, RCODE_NOERROR,
    RCODE_NOTIMPL, Rr, TYPE_OPT, TYPE_TXT,
};
use super::kcp::{KcpListener, KcpSink, OVERHEAD};
use super::noise;
use super::queue::{ClientId, QueuePacketConn};
use super::smux::{SmuxSession, Stream};
use super::{DnsttDial, Res};

const MAX_UDP_PAYLOAD: usize = 1232;
const FAST_RESPONSE_OVERHEAD: usize = 35;
const MAX_RESPONSE_DELAY: Duration = Duration::from_secs(1);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const SERVER_TIMEOUT: Duration = Duration::from_secs(240);
const RESPONSE_TTL: u32 = 60;
const RECORD_BACKLOG: usize = 100;
const MAX_QUESTION_WIRE: usize = 259;
const MIN_KCP_PACKET_COST: usize = 2 + OVERHEAD + 1;

fn io_string(error: io::Error) -> String {
    error.to_string()
}

enum Reply {
    Fast {
        id: u16,
        question: [u8; MAX_QUESTION_WIRE],
        question_len: usize,
    },
    Full(Message),
}

struct Record {
    reply: Reply,
    addr: SocketAddr,
    client_id: ClientId,
}

type Event = Option<Record>;

struct QueryContext<'a> {
    domain: &'a Name,
    listener: &'a Arc<KcpListener>,
    queue: &'a Arc<QueuePacketConn>,
    events: &'a Sender<Event>,
    pending: &'a AtomicUsize,
}

pub(crate) struct DnsttServer {
    socket: UdpSocket,
    domain: Name,
    key: [u8; 32],
    upstream: String,
    dial: DnsttDial,
    max_encoded: usize,
    mtu: usize,
}

fn response_for(query: &Message, domain: &Name) -> (Option<Message>, Vec<u8>) {
    let mut resp = Message {
        id: query.id,
        flags: 0x8000,
        question: query.question.clone(),
        ..Message::default()
    };
    if query.flags & 0x8000 != 0 {
        return (None, Vec::new());
    }
    let mut payload_size = 0usize;
    for rr in &query.additional {
        if rr.rtype != TYPE_OPT {
            continue;
        }
        if !resp.additional.is_empty() {
            resp.flags |= RCODE_FORMAT;
            return (Some(resp), Vec::new());
        }
        resp.additional.push(Rr {
            name: Name::default(),
            rtype: TYPE_OPT,
            class: 4096,
            ttl: 0,
            data: Vec::new(),
        });
        let version = (rr.ttl >> 16) & 0xff;
        if version != 0 {
            resp.flags |= EXTENDED_RCODE_BADVERS & 0xf;
            resp.additional[0].ttl = (u32::from(EXTENDED_RCODE_BADVERS) >> 4) << 24;
            return (Some(resp), Vec::new());
        }
        payload_size = usize::from(rr.class);
    }
    if payload_size < 512 {
        payload_size = 512;
    }
    if resp.question.len() != 1 {
        resp.flags |= RCODE_FORMAT;
        return (Some(resp), Vec::new());
    }
    let question = &resp.question[0];
    let Some(prefix) = question.name.prefix_before(domain) else {
        resp.flags |= RCODE_NAME;
        return (Some(resp), Vec::new());
    };
    resp.flags |= 0x0400;
    if query.opcode() != 0 {
        resp.flags |= RCODE_NOTIMPL;
        return (Some(resp), Vec::new());
    }
    if question.rtype != TYPE_TXT {
        resp.flags |= RCODE_NAME;
        return (Some(resp), Vec::new());
    }
    let Some(payload) = dns::base32_decode_labels(prefix) else {
        resp.flags |= RCODE_NAME;
        return (Some(resp), Vec::new());
    };
    if payload_size < MAX_UDP_PAYLOAD {
        resp.flags |= RCODE_FORMAT;
        return (Some(resp), Vec::new());
    }
    (Some(resp), payload)
}

fn compute_max_encoded_payload(limit: usize) -> usize {
    let max_name = Name::new(vec![
        vec![b'A'; 63],
        vec![b'A'; 63],
        vec![b'A'; 63],
        vec![b'A'; 61],
    ])
    .expect("max-length name");
    let query = Message {
        question: vec![Question {
            name: max_name,
            rtype: TYPE_TXT,
            class: TYPE_TXT,
        }],
        additional: vec![Rr {
            name: Name::default(),
            rtype: TYPE_OPT,
            class: u16::try_from(limit).unwrap_or(0xffff),
            ttl: 0,
            data: Vec::new(),
        }],
        ..Message::default()
    };
    let (mut resp, _) = response_for(&query, &Name::default());
    let mut resp = resp.take().expect("response");
    let question = resp.question[0].clone();
    resp.answer = vec![Rr {
        name: question.name,
        rtype: question.rtype,
        class: question.class,
        ttl: RESPONSE_TTL,
        data: Vec::new(),
    }];
    let mut low = 0usize;
    let mut high = 32768usize;
    while low + 1 < high {
        let mid = (low + high) / 2;
        resp.answer[0].data = dns::encode_rdata_txt(&vec![0u8; mid]);
        let wire = resp.to_wire().expect("max payload response");
        if wire.len() <= limit {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

fn response_payload_limit(limit: usize, question_len: usize) -> usize {
    let budget = limit.saturating_sub(FAST_RESPONSE_OVERHEAD + question_len);
    budget.saturating_sub(budget.div_ceil(256))
}

fn enqueue_record(events: &Sender<Event>, pending: &AtomicUsize, record: Record) -> bool {
    if pending
        .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            (value < RECORD_BACKLOG).then_some(value + 1)
        })
        .is_err()
    {
        return false;
    }
    if events.send(Some(record)).is_err() {
        pending.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    true
}

fn handle_query(bytes: &[u8], addr: SocketAddr, context: &QueryContext<'_>, scratch: &mut Vec<u8>) {
    let owned_payload;
    let (mut reply, payload): (Reply, &[u8]) =
        if let Some(query) = dns::parse_query_fast(bytes, context.domain, scratch) {
            let mut question = [0u8; MAX_QUESTION_WIRE];
            let question_len = query.question.len();
            question[..question_len].copy_from_slice(query.question);
            (
                Reply::Fast {
                    id: query.id,
                    question,
                    question_len,
                },
                scratch.as_slice(),
            )
        } else {
            let Ok(query) = Message::from_wire(bytes) else {
                return;
            };
            let (resp, payload) = response_for(&query, context.domain);
            let Some(resp) = resp else {
                return;
            };
            owned_payload = payload;
            (Reply::Full(resp), owned_payload.as_slice())
        };
    let mut client_id = ClientId::default();
    let copied = payload.len().min(8);
    client_id.0[..copied].copy_from_slice(&payload[..copied]);
    let mut rest = &payload[copied..];
    if copied == 8 {
        while !rest.is_empty() {
            let prefix = rest[0];
            rest = &rest[1..];
            if prefix >= 224 {
                let padding = usize::from(prefix - 224);
                if rest.len() < padding {
                    break;
                }
                rest = &rest[padding..];
            } else {
                let len = usize::from(prefix);
                if rest.len() < len {
                    break;
                }
                let packet = &rest[..len];
                rest = &rest[len..];
                let queue_sink = Arc::clone(context.queue);
                let sink = move |_conv| {
                    let queue = Arc::clone(&queue_sink);
                    let sink: KcpSink = Arc::new(move |data| {
                        queue.push_outgoing(client_id, data);
                    });
                    sink
                };
                context.listener.input(packet, client_id.0, sink);
            }
        }
    } else if let Reply::Full(resp) = &mut reply
        && resp.rcode() == RCODE_NOERROR
    {
        resp.flags |= RCODE_NAME;
    }
    enqueue_record(
        context.events,
        context.pending,
        Record {
            reply,
            addr,
            client_id,
        },
    );
}

fn send_loop(
    socket: UdpSocket,
    queue: Arc<QueuePacketConn>,
    listener: Arc<KcpListener>,
    events: Receiver<Event>,
    max_encoded: usize,
    pending: Arc<AtomicUsize>,
) {
    let mut next_rec: Option<Record> = None;
    let mut payload = Vec::with_capacity(MAX_UDP_PAYLOAD);
    let mut wire = Vec::with_capacity(MAX_UDP_PAYLOAD);
    loop {
        let record = match next_rec.take() {
            Some(record) => record,
            None => loop {
                match events.recv() {
                    Ok(Some(record)) => {
                        pending.fetch_sub(1, Ordering::AcqRel);
                        break record;
                    }
                    Ok(None) => continue,
                    Err(_) => return,
                }
            },
        };
        let wants_answer = match &record.reply {
            Reply::Fast { .. } => true,
            Reply::Full(resp) => resp.rcode() == RCODE_NOERROR && resp.question.len() == 1,
        };
        payload.clear();
        if wants_answer {
            let record_limit = match &record.reply {
                Reply::Fast { question_len, .. } => {
                    response_payload_limit(MAX_UDP_PAYLOAD, *question_len)
                }
                Reply::Full(_) => max_encoded,
            };
            let mut limit = record_limit as i64;
            let mut got_packet = false;
            let deadline = Instant::now() + MAX_RESPONSE_DELAY;
            loop {
                while let Some(packet) = queue
                    .unstash(record.client_id)
                    .or_else(|| queue.pop_outgoing(record.client_id))
                {
                    let cost = 2 + packet.len() as i64;
                    if cost > limit {
                        if let Some(displaced) = queue.stash(record.client_id, packet) {
                            queue.push_outgoing(record.client_id, displaced);
                        }
                        break;
                    }
                    if packet.len() > u16::MAX as usize {
                        break;
                    }
                    got_packet = true;
                    limit -= cost;
                    payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                    payload.extend_from_slice(&packet);
                }
                if limit >= MIN_KCP_PACKET_COST as i64 {
                    let mut appended = false;
                    listener.flush_data(record.client_id.0, limit as usize, &mut |packet| {
                        let cost = 2 + packet.len() as i64;
                        debug_assert!(cost <= limit);
                        debug_assert!(packet.len() <= u16::MAX as usize);
                        limit -= cost;
                        appended = true;
                        payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                        payload.extend_from_slice(&packet);
                    });
                    got_packet = got_packet || appended;
                }
                if got_packet {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match events.recv_timeout(deadline - now) {
                    Ok(Some(record)) => {
                        pending.fetch_sub(1, Ordering::AcqRel);
                        next_rec = Some(record);
                        break;
                    }
                    Ok(None) => continue,
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        let encoded = match record.reply {
            Reply::Fast {
                id,
                question,
                question_len,
            } => dns::write_response_wire(id, &question[..question_len], &payload, &mut wire)
                .is_some(),
            Reply::Full(mut resp) => {
                if resp.rcode() == RCODE_NOERROR && resp.question.len() == 1 {
                    let question = resp.question[0].clone();
                    resp.answer = vec![Rr {
                        name: question.name,
                        rtype: question.rtype,
                        class: question.class,
                        ttl: RESPONSE_TTL,
                        data: dns::encode_rdata_txt(&payload),
                    }];
                }
                match resp.to_wire() {
                    Ok(bytes) => {
                        wire = bytes;
                        true
                    }
                    Err(_) => false,
                }
            }
        };
        if !encoded {
            continue;
        }
        if wire.len() > MAX_UDP_PAYLOAD {
            wire.truncate(MAX_UDP_PAYLOAD);
            wire[2] |= 0x02;
        }
        let _ = socket.send_to(&wire, record.addr);
    }
}

fn handle_stream(stream: Arc<Stream>, upstream: &str, dial: &DnsttDial) {
    let Some(connection) = dial(upstream) else {
        let _ = stream.close();
        return;
    };
    let Ok(mut stream_reader) = connection.try_clone() else {
        let _ = stream.close();
        return;
    };
    let Ok(mut stream_writer) = connection.try_clone() else {
        let _ = stream.close();
        return;
    };
    let up = Arc::clone(&stream);
    let to_stream = thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream_reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all_stream(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = stream.close();
        let _ = stream_reader.shutdown(Shutdown::Read);
    });
    let mut buf = [0u8; 16 * 1024];
    let mut abort = false;
    loop {
        match up.read_some(&mut buf) {
            Ok(0) => break,
            Err(_) => {
                abort = true;
                break;
            }
            Ok(n) => {
                if stream_writer.write_all(&buf[..n]).is_err() {
                    abort = true;
                    break;
                }
            }
        }
    }
    if abort {
        let _ = connection.shutdown(Shutdown::Both);
    } else {
        let _ = stream_writer.shutdown(Shutdown::Write);
    }
    let _ = to_stream.join();
    let _ = connection.shutdown(Shutdown::Both);
}

fn accept_loop(listener: Arc<KcpListener>, key: [u8; 32], upstream: String, dial: DnsttDial) {
    loop {
        let conn = match listener.accept() {
            Ok(conn) => conn,
            Err(_) => return,
        };
        let upstream = upstream.clone();
        let dial = Arc::clone(&dial);
        thread::spawn(move || {
            let result = (|| -> io::Result<()> {
                let noise = noise::server_handshake(Arc::clone(&conn), key)?;
                let io: Arc<dyn super::ByteIo> = noise;
                let session = SmuxSession::server(io);
                loop {
                    let stream = session.accept_stream()?;
                    let dial = Arc::clone(&dial);
                    let upstream = upstream.clone();
                    thread::spawn(move || handle_stream(stream, &upstream, &dial));
                }
            })();
            let _ = result;
            conn.close();
        });
    }
}

impl DnsttServer {
    pub(crate) fn bind(
        zone: &str,
        key: [u8; 32],
        addr: &str,
        upstream: &str,
        dial: DnsttDial,
    ) -> Res<Self> {
        let domain = Name::parse(zone)?;
        let max_encoded = compute_max_encoded_payload(MAX_UDP_PAYLOAD);
        let mtu = max_encoded
            .checked_sub(2)
            .ok_or_else(|| "dnstt: maximum encoded payload too small".to_owned())?;
        if mtu < 80 {
            return Err(format!(
                "dnstt: maximum UDP payload leaves only {mtu} bytes for KCP"
            ));
        }
        let socket = UdpSocket::bind(addr).map_err(io_string)?;
        Ok(Self {
            socket,
            domain,
            key,
            upstream: upstream.to_owned(),
            dial,
            max_encoded,
            mtu,
        })
    }

    pub(crate) fn local_addr(&self) -> Res<SocketAddr> {
        self.socket.local_addr().map_err(io_string)
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        let (events_tx, events_rx) = mpsc::channel::<Event>();
        let wake_tx = events_tx.clone();
        let mut queue = QueuePacketConn::new(Some(SERVER_TIMEOUT));
        queue.set_wake(move |_| {
            let _ = wake_tx.send(None);
        });
        let queue = Arc::new(queue);
        let mut listener = KcpListener::new(self.mtu);
        let wake_listener = events_tx.clone();
        listener.set_wake(move || {
            let _ = wake_listener.send(None);
        });
        let listener = Arc::new(listener);
        let pending = Arc::new(AtomicUsize::new(0));
        let send_socket = self.socket.try_clone().map_err(io_string)?;
        let queue_send = Arc::clone(&queue);
        let listener_send = Arc::clone(&listener);
        let pending_send = Arc::clone(&pending);
        let max_encoded = self.max_encoded;
        thread::spawn(move || {
            send_loop(
                send_socket,
                queue_send,
                listener_send,
                events_rx,
                max_encoded,
                pending_send,
            );
        });
        let listener_accept = Arc::clone(&listener);
        let key = self.key;
        let upstream = self.upstream.clone();
        let dial = Arc::clone(&self.dial);
        thread::spawn(move || accept_loop(listener_accept, key, upstream, dial));
        let context = QueryContext {
            domain: &self.domain,
            listener: &listener,
            queue: &queue,
            events: &events_tx,
            pending: &pending,
        };
        let mut buf = [0u8; 4096];
        let mut scratch = Vec::with_capacity(MAX_UDP_PAYLOAD);
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((n, addr)) => {
                    handle_query(&buf[..n], addr, &context, &mut scratch);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(error) => return Err(io_string(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::Connection;
    use crate::dnstt::client::DnsttClient;
    use std::net::TcpListener;

    fn query(zone: &str, payload: &[u8]) -> Message {
        let mut encoded = dns::base32_encode(payload);
        for byte in &mut encoded {
            *byte = byte.to_ascii_lowercase();
        }
        let mut labels: Vec<Vec<u8>> = encoded.chunks(63).map(<[u8]>::to_vec).collect();
        labels.extend(Name::parse(zone).unwrap().0);
        Message {
            id: 7,
            flags: 0x0100,
            question: vec![Question {
                name: Name::new(labels).unwrap(),
                rtype: TYPE_TXT,
                class: dns::CLASS_IN,
            }],
            additional: vec![Rr {
                name: Name::default(),
                rtype: TYPE_OPT,
                class: MAX_UDP_PAYLOAD as u16,
                ttl: 0,
                data: Vec::new(),
            }],
            ..Message::default()
        }
    }

    #[test]
    fn response_budget_matches_the_fast_wire_limit() {
        for question_len in 0..=MAX_QUESTION_WIRE {
            let limit = response_payload_limit(MAX_UDP_PAYLOAD, question_len);
            let question = vec![b'q'; question_len];
            let payload = vec![0u8; limit];
            let mut wire = Vec::new();
            assert!(dns::write_response_wire(1, &question, &payload, &mut wire).is_some());
            assert!(wire.len() <= MAX_UDP_PAYLOAD);
            let payload = vec![0u8; limit + 1];
            assert!(dns::write_response_wire(1, &question, &payload, &mut wire).is_some());
            assert!(wire.len() > MAX_UDP_PAYLOAD);
        }
        assert_eq!(
            response_payload_limit(MAX_UDP_PAYLOAD, MAX_QUESTION_WIRE),
            compute_max_encoded_payload(MAX_UDP_PAYLOAD)
        );
    }

    #[test]
    fn response_for_carries_the_payload_and_refuses_bad_queries() {
        let domain = Name::parse("t.example").unwrap();
        let mut message = query("t.example", b"\x01\x02\x03");
        let (response, payload) = response_for(&message, &domain);
        let response = response.unwrap();
        assert_eq!(payload, b"\x01\x02\x03");
        assert_eq!(response.rcode(), RCODE_NOERROR);
        assert_eq!(response.flags & 0x0400, 0x0400);
        message.flags |= 0x8000;
        assert!(response_for(&message, &domain).0.is_none());
        let mut small = query("t.example", b"");
        small.additional[0].class = 511;
        let (response, payload) = response_for(&small, &domain);
        assert_eq!(response.unwrap().rcode(), RCODE_FORMAT);
        assert!(payload.is_empty());
        let (response, _) = response_for(&query("other.example", b""), &domain);
        assert_eq!(response.unwrap().rcode(), RCODE_NAME);
    }

    #[test]
    fn a_dnstt_client_echoes_over_the_tunnel() {
        let private = [0x11u8; 32];
        let public = noise::public_key(&private);
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let Ok((mut socket, _)) = upstream.accept() else {
                return;
            };
            let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 1024];
            loop {
                match socket.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if socket.write_all(&buf[..n]).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let dial: DnsttDial = Arc::new(|dest: &str| Connection::connect(dest).ok());
        let mut server =
            DnsttServer::bind("t.example", private, "127.0.0.1:0", &upstream_addr, dial).unwrap();
        let address = server.local_addr().unwrap();
        thread::spawn(move || {
            let _ = server.run();
        });
        let mut client = DnsttClient::session("t.example", public, address).unwrap();
        let id = client.open("echo").unwrap();
        let data: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        client.flush(id, &data).unwrap();
        let mut echoed = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while echoed.len() < data.len() && Instant::now() < deadline {
            let mut buf = [0u8; 1024];
            let n = client
                .read_timeout(id, &mut buf, Duration::from_millis(200))
                .unwrap();
            if n > 0 {
                echoed.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(echoed, data);
        client.close();
    }
}
