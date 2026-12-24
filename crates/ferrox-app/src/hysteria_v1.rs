//! Hysteria v1 over quiche: the binary control stream, the `host:port` request on each flow, and the datagram lane whose messages carry their own session and address.

use bytes::BufMut as _;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs as _, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ferrox_core::hysteria_v1 as wire;
use ferrox_core::hysteria_v1::{Defrag, UdpMessage, XPlus};

use crate::conn::Connection;
use crate::hysteria::{Dial, Driver, Flow, Session, StreamWake};
use crate::quic::{Mask, QuicheConnection, RECV_ROOM, Unfilled};

const FIRST_FLOW_STREAM: u64 = 4;

const SCID_LEN: usize = 16;
const MAX_ROUTES: usize = 1024;

const STREAM_POLL: Duration = Duration::from_millis(5);

const ROUTE_POLL: Duration = Duration::from_millis(100);

const HEAD_CAP: usize = ferrox_core::hysteria_v1::MAX_AUTH + 19;

const UDP_POLL: Duration = Duration::from_secs(1);

const UDP_TARGET_BUF: usize = wire::MAX_UDP_PAYLOAD;

const UDP_RESOLVE_BUDGET: Duration = Duration::from_secs(5);

const MAX_PENDING_DATAGRAMS: usize = 64;

const MAX_UDP_ASSOCIATIONS: usize = 256;

const MAX_PENDING_RESOLVERS: usize = 32;

/// A TCP flow after the server has acknowledged its request: the callback dials the target and writes the response.
pub(crate) type Serve = Arc<dyn Fn(Flow, String, u16) + Send + Sync>;

fn send_all(session: &Session, stream: u64, buf: &[u8]) -> bool {
    crate::hysteria::send_all(session, stream, buf, false)
}

fn read_until(session: &Session, stream: u64, want: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    let deadline = Instant::now() + crate::quic::HANDSHAKE_TIMEOUT;
    let mut head = Vec::with_capacity(64);
    loop {
        if want(&head) {
            return Some(head);
        }
        if head.len() >= HEAD_CAP || Instant::now() >= deadline {
            return None;
        }
        let progressed = {
            let Ok(mut conn) = session.shared.lock() else {
                return None;
            };
            let room = HEAD_CAP - head.len();
            match conn.stream_recv_buf(stream, (&mut head).limit(room)) {
                Ok((0, true)) => return None,
                Ok((0, false)) | Err(quiche::Error::Done) => false,
                Ok((_, _)) => true,
                Err(_) => return None,
            }
        };
        if !progressed && !crate::hysteria::drive_once(session, STREAM_POLL) {
            return None;
        }
    }
}

fn client_config(dial: &Dial) -> Option<quiche::Config> {
    let tls = dial.roots.as_ref();
    let pinned = tls.is_some_and(|tls| !tls.cert_pins.is_empty());
    let roots = tls.and_then(|tls| tls.roots.as_deref()).unwrap_or(&[]);
    let mut config = if pinned {
        let tls = tls?;
        crate::quic::quiche_config_pinned(
            Arc::clone(&tls.cert_pins),
            dial.host.clone(),
            Arc::clone(&dial.verify_names),
            &[wire::ALPN],
        )
    } else if dial.config.insecure {
        crate::quic::quiche_config_insecure_alpn(None, &[wire::ALPN])
    } else {
        crate::quic::quiche_config_alpn(roots, None, &[wire::ALPN])
    }?;
    if dial.config.quic.is_none() {
        crate::quic::apply_path_mtu(&mut config, false);
    }
    Some(config)
}

#[allow(clippy::too_many_lines)]
fn connect(dial: &Dial) -> Option<Session> {
    let (flow_source, flow_sockopts) = crate::proxy::flow_bind_settings();
    let (sock, peer, local) = crate::quic::udp_to_server_with_source(
        &dial.address,
        dial.port,
        flow_sockopts.as_deref(),
        flow_source,
    )?;
    let cid = crate::quic::hysteria_client_cid(dial.config.quic.as_ref())?;
    let mut config = client_config(dial)?;
    crate::quic::apply_lane_congestion(
        &mut config,
        Some(dial.config.cc),
        dial.config.quic.as_ref(),
    )?;
    if let Some(params) = &dial.config.quic {
        crate::quic::apply_hysteria_quic(&mut config, params, false);
        crate::quic::apply_hysteria_pacing(&mut config, params);
    }
    config.set_initial_congestion_window_packets(400);
    config.enable_dgram(true, 1024, 1024);
    let Ok(mut conn) = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
        Some(&dial.host),
        &cid,
        local,
        peer,
        &mut config,
    ) else {
        return None;
    };
    // The ECH list is as much a contract on v1 as on v2; applying it here lets a cover name stand in for the real one before the ClientHello leaves.
    if let Some(list) = dial.ech.as_deref() {
        conn.as_mut().set_ech_config_list(list).ok()?;
    }
    let xplus = XPlus::new(&dial.config.obfs_password);
    let sock = match dial
        .config
        .hop
        .as_ref()
        .filter(|hop| !hop.ranges.is_empty())
    {
        Some(hop) => {
            let bind = if peer.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            crate::quic::Datagram::hopped(
                peer,
                hop.ports(),
                hop.interval_ms,
                bind,
                &sock,
                xplus.map(Mask::XPlus),
            )
            .ok()?
        }
        None => match xplus {
            Some(xplus) => crate::quic::Datagram::xplus(sock, xplus),
            None => crate::quic::Datagram::plain(sock),
        },
    }
    .with_options(flow_sockopts.clone())
    .with_source(flow_source);
    let net = crate::quic::network_generation();
    crate::quic::drive_handshake(&mut conn, &sock, local)?;
    // Pins checked in the handshake; a name-only lane checks here before the auth frame leaves.
    if !crate::hysteria::verify_peer(dial, &conn) {
        return None;
    }
    let keep_alive = dial
        .config
        .quic
        .as_ref()
        .map(|params| params.keep_alive)
        .filter(|seconds| *seconds != 0)
        .map(Duration::from_secs);
    let mut session = Session {
        shared: Arc::new(Mutex::new(conn)),
        sock: Arc::new(sock),
        local,
        local_now: Arc::new(Mutex::new(local)),
        peer: Some(peer),
        net: Arc::new(std::sync::atomic::AtomicU64::new(net)),
        migrated: Arc::default(),
        udp_supported: true,
        cc_rx: 0,
        rx_pacer: None,
        tx_pacer: None,
        driver: None,
        send_wake: None,
        keep_alive,
    };
    // The hello advertises the config's brutal rates (the reference's fallback when unset is the 100 MB/s below, since a zero rate is rejected on the wire).
    let (send_bps, recv_bps) = match dial.config.quic.as_ref() {
        Some(params) => (
            if params.brutal_up > 0 {
                params.brutal_up
            } else {
                100_000_000
            },
            if params.brutal_down > 0 {
                params.brutal_down
            } else {
                100_000_000
            },
        ),
        None => (100_000_000, 100_000_000),
    };
    let mut hello = Vec::with_capacity(20 + dial.config.auth.len());
    wire::encode_client_hello(
        &wire::ClientHello {
            send_bps,
            recv_bps,
            auth: dial.config.auth.as_bytes(),
        },
        &mut hello,
    )
    .ok()?;
    if !send_all(&session, 0, &hello) {
        return None;
    }
    let reply = read_until(&session, 0, |head| wire::decode_server_hello(head).is_ok())?;
    let (server, _) = wire::decode_server_hello(&reply).ok()?;
    if !server.ok || server.recv_bps == 0 {
        return None;
    }
    // The server's send rate is this client's receive budget, paced exactly as the v2 lane paces its reads.
    session.cc_rx = server.send_bps;
    session.rx_pacer = (server.send_bps > 0)
        .then(|| Arc::new(Mutex::new(crate::hysteria::Pacer::new(server.send_bps))));
    session.tx_pacer = (server.recv_bps > 0)
        .then(|| Arc::new(Mutex::new(crate::hysteria::Pacer::new(server.recv_bps))));
    Some(session)
}

fn read_response(flow: &mut Flow) -> Option<bool> {
    let deadline = Instant::now() + crate::quic::HANDSHAKE_TIMEOUT;
    let mut head = Vec::new();
    let mut appended_paid = 0usize;
    let mut buf = [0u8; 64];
    loop {
        if let Ok((response, used)) = wire::decode_server_response(&head) {
            let ok = response.ok;
            flow.backlog = head;
            flow.at = used;
            flow.backlog_paid = appended_paid
                .saturating_sub(used)
                .min(flow.backlog.len() - flow.at);
            return Some(ok);
        }
        if head.len() > HEAD_CAP || Instant::now() >= deadline {
            return None;
        }
        match flow.read_step(&mut buf) {
            Ok(Some(0)) | Err(_) => return None,
            Ok(Some(n)) => {
                appended_paid += n;
                head.extend_from_slice(&buf[..n]);
            }
            Ok(None) => {}
        }
    }
}

fn open_flow(session: &Session, stream: u64, host: &str, port: u16) -> Option<Flow> {
    let mut request = Vec::with_capacity(8 + host.len());
    wire::encode_client_request(
        &wire::ClientRequest {
            udp: false,
            host,
            port,
        },
        &[],
        &mut request,
    )
    .ok()?;
    let (drive, wake) = match session.driver.as_ref() {
        Some(driver) if driver.running() => (false, Some(driver.register(stream))),
        _ => (true, None),
    };
    let mut flow = Flow::from_parts(
        Arc::clone(&session.shared),
        Arc::clone(&session.sock),
        session.local,
        stream,
        Vec::new(),
        drive,
        false,
    )
    .with_wake(wake)
    .with_session(session);
    if !send_all(session, stream, &request) {
        return None;
    }
    if !read_response(&mut flow)? {
        return None;
    }
    Some(flow)
}

struct Pooled {
    session: Session,
    next_stream: u64,
    used: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Server {
    host: String,
    address: String,
    port: u16,
    cc: &'static str,
    auth: String,
    obfs: String,
    hop: Option<ferrox_core::hysteria::Hop>,
    /// A tuned QUIC lane is its own connection: its windows, controller profile and Brutal rates were negotiated, so a dial with another block may not ride it.
    quic: Option<ferrox_core::hysteria::QuicParams>,
    roots: Option<crate::config::HysteriaTls>,
    verify_names: Arc<[String]>,
    /// A verifying dial may not ride a lane whose peer was accepted without the chain check.
    insecure: bool,
}

const REUSE_WINDOW: Duration = Duration::from_millis(crate::quic::IDLE_TIMEOUT_MS / 2);

static POOL: std::sync::OnceLock<Mutex<HashMap<Server, Vec<Pooled>>>> = std::sync::OnceLock::new();

fn pool() -> &'static Mutex<HashMap<Server, Vec<Pooled>>> {
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn server_of(dial: &Dial) -> Server {
    Server {
        host: dial.host.clone(),
        address: dial.address.clone(),
        port: dial.port,
        cc: dial.config.cc.quiche_name(),
        auth: dial.config.auth.clone(),
        obfs: dial.config.obfs_password.clone(),
        hop: dial.config.hop.clone(),
        quic: dial.config.quic,
        roots: dial.roots.clone(),
        verify_names: dial.verify_names.clone(),
        insecure: dial.config.insecure,
    }
}

fn usable(conn: &QuicheConnection) -> bool {
    !conn.is_closed()
        && !conn.is_draining()
        && conn.local_error().is_none()
        && conn.peer_error().is_none()
}

fn candidates(key: &Server) -> Vec<Session> {
    let Ok(mut pool) = pool().lock() else {
        return Vec::new();
    };
    let now = Instant::now();
    let mut found = Vec::new();
    pool.retain(|server, entries| {
        entries.retain(|entry| {
            entry.next_stream / 4 < crate::quic::MAX_STREAMS
                && now.saturating_duration_since(entry.used) < REUSE_WINDOW
                && entry.session.shared.lock().is_ok_and(|conn| usable(&conn))
        });
        if server == key {
            found = entries.iter().map(|entry| entry.session.clone()).collect();
        }
        !entries.is_empty()
    });
    found
}

/// Reserve the next stream ID for one candidate under the pool lock, immediately before its attempt.
fn reserve(key: &Server, session: &Session) -> Option<u64> {
    let mut pool = pool().lock().ok()?;
    let entries = pool.get_mut(key)?;
    let now = Instant::now();
    let entry = entries
        .iter_mut()
        .find(|entry| Arc::ptr_eq(&entry.session.shared, &session.shared))?;
    if entry.next_stream / 4 >= crate::quic::MAX_STREAMS
        || now.saturating_duration_since(entry.used) >= REUSE_WINDOW
        || !entry.session.shared.lock().is_ok_and(|conn| usable(&conn))
    {
        return None;
    }
    let stream = entry.next_stream;
    entry.next_stream += 4;
    entry.used = now;
    Some(stream)
}

fn evict(key: &Server, session: &Session) {
    let Ok(mut pool) = pool().lock() else {
        return;
    };
    let Some(entries) = pool.get_mut(key) else {
        return;
    };
    entries.retain(|entry| !Arc::ptr_eq(&entry.session.shared, &session.shared));
}

fn keep(key: Server, session: Session, next_stream: u64) {
    let Ok(mut pool) = pool().lock() else {
        return;
    };
    pool.entry(key).or_default().push(Pooled {
        session,
        next_stream,
        used: Instant::now(),
    });
}

fn open_pooled(dial: &Dial, host: &str, port: u16) -> Option<Flow> {
    let key = server_of(dial);
    for session in candidates(&key) {
        let Some(stream) = reserve(&key, &session) else {
            continue;
        };
        if let Some(flow) = open_flow(&session, stream, host, port) {
            return Some(flow);
        }
        if session.shared.lock().is_ok_and(|conn| !usable(&conn)) {
            evict(&key, &session);
        }
    }
    let mut session = connect(dial)?;
    let driver = Driver::new();
    driver.attach(&mut session);
    let Some(flow) = open_flow(&session, FIRST_FLOW_STREAM, host, port) else {
        driver.stop();
        return None;
    };
    keep(key, session, FIRST_FLOW_STREAM + 4);
    Some(flow)
}

/// Dial one TCP flow through the v1 protocol: the request names the target, the server acknowledges, then bytes relay.
pub(crate) fn dial(client: &Connection, dial: &Dial, target: &crate::proxy::Destination) {
    let (host, port) = match target {
        crate::proxy::Destination::Name(host, port) => (host.clone(), *port),
        crate::proxy::Destination::Address(address) => (address.ip().to_string(), address.port()),
    };
    let Some(flow) = open_pooled(dial, &host, port) else {
        return;
    };
    crate::hysteria::relay(client, &flow);
}

/// One UDP association's live session: the id its datagrams carry, the destination the last socks packet named, and the peer that asked.
struct Lane {
    /// The datagram session the uplink opened, as an atomic so the reply reader and the uplink
    /// share it without a lock on every packet (zero means none yet).
    session: AtomicU64,
    defrag: Mutex<Defrag>,
    /// The relay peer that owns this lane, pinned by the first datagram and read by the reply
    /// thread, so neither path takes a lock to find it.
    client: OnceLock<SocketAddr>,
}

/// The client's UDP uplink over Hysteria v1: one connection and one datagram session per association, with a companion reader driving replies back into the socks frame.
#[allow(clippy::too_many_lines)]
pub(crate) fn serve_udp(
    relay: &UdpSocket,
    dial: &Dial,
    peer: Option<std::net::IpAddr>,
    cancel: Option<&AtomicBool>,
) {
    if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
        return;
    }
    if cancel.is_some() {
        let _ = relay.set_read_timeout(Some(UDP_POLL));
    }
    let Some(session) = connect(dial) else {
        return;
    };
    let Ok(reply) = relay.try_clone() else {
        return;
    };
    let lane = Arc::new(Lane {
        session: AtomicU64::new(0),
        defrag: Mutex::new(Defrag::new()),
        client: OnceLock::new(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let last_reply = Arc::new(Mutex::new(Instant::now()));
    let reader = std::thread::spawn({
        let session = session.clone();
        let lane = Arc::clone(&lane);
        let stop = Arc::clone(&stop);
        let last_reply = Arc::clone(&last_reply);
        move || client_reader(&session, &lane, &stop, &reply, &last_reply)
    });
    let mut buf = crate::proxy::udp_buffer();
    let mut wire = Vec::with_capacity(UDP_TARGET_BUF + 64);
    let mut packet = 0u16;
    let mut host_room = [0u8; HOST_ROOM];
    let mut stream: Option<Flow> = None;
    let mut session_id: Option<u32> = None;
    // As on the v2 lane: a quiet uplink window alone does not end the association while its reader still delivers replies.
    let mut last_uplink = Instant::now();
    let idle_budget = crate::budgets::udp_idle();
    loop {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            break;
        }
        let (n, src) = match relay.recv_from(&mut buf) {
            Ok(found) => found,
            Err(ref error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::Relaxed) || reader.is_finished() {
                    break;
                }
                let reply_quiet = last_reply
                    .lock()
                    .map_or(true, |stamp| stamp.elapsed() >= idle_budget);
                if last_uplink.elapsed() >= idle_budget && reply_quiet {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        if !crate::proxy::source_ip_ok(peer, src) {
            continue;
        }
        let pinned = lane.client.get();
        if pinned.is_some_and(|held| *held != src) {
            continue;
        }
        let Some((dest, payload)) = crate::proxy::parse_socks_udp(&buf[..n]) else {
            continue;
        };
        last_uplink = Instant::now();
        if pinned.is_none() {
            let _ = lane.client.set(src);
        }
        let Some(host) = host_of(dest.ip(), &mut host_room) else {
            continue;
        };
        if stream.is_none() {
            let Some((flow, opened)) = open_udp_flow(&session, host, dest.port()) else {
                break;
            };
            stream = Some(flow);
            session_id = Some(opened);
            lane.session.store(u64::from(opened) + 1, Ordering::Relaxed);
            if let Ok(mut reassembly) = lane.defrag.lock() {
                *reassembly = Defrag::new();
            }
        }
        let Some(session_id) = session_id else {
            continue;
        };
        // Pace before taking the connection lock: `pace_with` sleeps in slices until tokens refill, and holding `shared` across that wait stalls every other flow and the reply reader on this session (the v2 lane paces before its lock for the same reason).
        if let Some(tx_pacer) = &session.tx_pacer
            && !crate::hysteria::pace_with(tx_pacer, payload.len(), &stop)
        {
            break;
        }
        let Ok(mut conn) = session.shared.lock() else {
            break;
        };
        if conn.is_closed() {
            break;
        }
        let Some(max) = conn.dgram_max_writable_len() else {
            break;
        };
        packet = packet.wrapping_add(1);
        let message = UdpMessage {
            session: session_id,
            host,
            port: dest.port(),
            packet,
            frag: 0,
            frags: 1,
            payload,
        };
        let Ok(fragments) = wire::fragments_udp(&message, max) else {
            drop(conn);
            if let Some(tx_pacer) = &session.tx_pacer {
                tx_pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(payload.len());
            }
            continue;
        };
        let mut accepted = 0usize;
        for frag in fragments {
            wire.clear();
            wire::encode_udp_unchecked(&frag, &mut wire);
            if conn.dgram_send(&wire).is_ok() {
                accepted += frag.payload.len();
            }
        }
        crate::quic::flush_egress(&mut conn, &session.sock);
        drop(conn);
        if let Some(tx_pacer) = &session.tx_pacer
            && accepted < payload.len()
        {
            tx_pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .refund(payload.len() - accepted);
        }
    }
    stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
    if let Some(mut stream) = stream {
        let _ = stream.write_all(&[]);
        stream.close();
    }
}

fn open_udp_flow(session: &Session, host: &str, port: u16) -> Option<(Flow, u32)> {
    let mut request = Vec::with_capacity(5 + host.len());
    wire::encode_client_request(
        &wire::ClientRequest {
            udp: true,
            host,
            port,
        },
        &[],
        &mut request,
    )
    .ok()?;
    if !send_all(session, FIRST_FLOW_STREAM, &request) {
        return None;
    }
    let head = read_until(session, FIRST_FLOW_STREAM, |head| {
        wire::decode_server_response(head).is_ok()
    })?;
    let (response, used) = wire::decode_server_response(&head).ok()?;
    if !response.ok {
        return None;
    }
    let session_id = response.udp_session_id;
    let mut flow = Flow::from_parts(
        Arc::clone(&session.shared),
        Arc::clone(&session.sock),
        session.local,
        FIRST_FLOW_STREAM,
        head,
        true,
        false,
    )
    .with_session(session);
    flow.at = used;
    Some((flow, session_id))
}

fn client_reader(
    session: &Session,
    lane: &Lane,
    stop: &AtomicBool,
    relay: &UdpSocket,
    last_reply: &Arc<Mutex<Instant>>,
) {
    // A reply's head is the longest socks head (22 bytes) and its body is the arena's slice: no 64 KiB buffer, no copy of the body.
    let mut reply_head = Vec::with_capacity(22);
    // One reassembly buffer for the whole association: it is the arena the defrag hands back, so a reply does not open a fresh `Vec` per datagram.
    let mut assembled = Vec::new();
    // The uplink stores the session id once and never resets it, so the reader reads it once and reuses it.
    let mut known = lane.session.load(Ordering::Relaxed);
    loop {
        if stop.load(Ordering::Relaxed) || !crate::hysteria::drive_once(session, UDP_POLL) {
            break;
        }
        // Drain every datagram the turn queued, as the v2 reader does: pacing sleeps below hold no lock.
        while let Some(data) =
            crate::hysteria::recv_one(session.shared.as_ref(), |conn| conn.dgram_recv_buf().ok())
        {
            let Ok(message) = wire::decode_udp(&data) else {
                // Undecodable garbage is charged its wire size before the drop (as v2): a garbage flood must pace the discard loop, not run at line rate.
                let _ = crate::hysteria::pace_datagram(session, data.len(), stop);
                continue;
            };
            // Charge per fragment at decode (incomplete-fragment floods pace too), before reassembly and before the session gate: wrong-session datagrams are retained like the bad-host arm below, or the gate itself is a free flood path.
            if !crate::hysteria::pace_datagram(session, message.payload.len(), stop) {
                continue;
            }
            if known == 0 {
                known = lane.session.load(Ordering::Relaxed);
            }
            if known == 0 || u64::from(message.session) + 1 != known {
                continue;
            }
            let Ok(ip) = message.host.parse::<std::net::IpAddr>() else {
                // Retained (no refund): a flood of complete datagrams naming no IP still spends the bucket, or the flood pacing above never engages. The incomplete-fragment arm retains for the same reason; only local routing misses below refund.
                continue;
            };
            let destination = SocketAddr::new(ip, message.port);
            let Some(payload) = lane.defrag.lock().ok().and_then(|mut reassembly| {
                reassembly
                    .feed(&message, &mut assembled)
                    .ok()
                    .flatten()
                    .map(|message| message.payload)
            }) else {
                continue;
            };
            let Some(src) = lane.client.get().copied() else {
                if let Some(pacer) = &session.rx_pacer {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(message.payload.len().max(1));
                }
                continue;
            };
            let (front, tail) =
                crate::proxy::socks_udp_parts(&mut reply_head, &destination, payload);
            if crate::proxy::send_to_two(relay, front, tail, src).is_ok() {
                if let Ok(mut stamp) = last_reply.lock() {
                    *stamp = Instant::now();
                }
            } else if let Some(pacer) = &session.rx_pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(payload.len());
            }
        }
    }
}

fn server_config(
    identity: &ferrox_core::tls::TlsServerConfig,
    cc: ferrox_core::hysteria::Congestion,
    quic: Option<&ferrox_core::hysteria::QuicParams>,
) -> Option<quiche::Config> {
    let mut config = crate::quic::tls_config(identity)?;
    config.set_application_protos(&[wire::ALPN]).ok()?;
    crate::quic::apply_lane_congestion(&mut config, Some(cc), quic)?;
    config.set_initial_congestion_window_packets(400);
    config.enable_dgram(true, 1024, 1024);
    // The lane reads into `RECV_ROOM`; quiche's 65527 default lets a peer overrun it and fail recv_from on Windows.
    config.set_max_send_udp_payload_size(crate::quic::MAX_DATAGRAM);
    config.set_max_recv_udp_payload_size(crate::quic::MAX_DATAGRAM);
    if let Some(params) = quic {
        crate::quic::apply_hysteria_quic(&mut config, params, true);
        crate::quic::apply_hysteria_pacing(&mut config, params);
    } else {
        crate::quic::tune_transport(&mut config);
        crate::quic::apply_path_mtu(&mut config, false);
    }
    Some(config)
}

/// One destination an association carries: the peer it resolved to, the reassembly in flight, the
/// datagrams that arrived before the name resolved, and the stamp eviction reads.
struct Assoc {
    host: String,
    port: u16,
    dest: Option<SocketAddr>,
    defrag: Defrag,
    waiting: Queue,
    resolving: bool,
    used: u64,
}

/// The arena room a drained queue keeps: a lane that queues a handful of datagrams reuses it, and a
/// resolution that answered after a burst gives the rest of the burst back instead of pinning it.
const QUEUED_ARENA_KEEP: usize = 8 * 1024;

/// The datagrams a destination accumulated before its name resolved, in one arena: a payload is
/// appended and its span recorded, so a queued reply costs no allocation once the arena has reached
/// the size of the largest one. A drain keeps the room a steady lane needs and shrinks a burst.
#[derive(Default)]
struct Queue {
    arena: Vec<u8>,
    spans: Vec<(u32, u32)>,
}

impl Queue {
    fn push(&mut self, payload: &[u8]) -> bool {
        let (Ok(start), Ok(len)) = (
            u32::try_from(self.arena.len()),
            u32::try_from(payload.len()),
        ) else {
            return false;
        };
        self.arena.extend_from_slice(payload);
        self.spans.push((start, len));
        true
    }

    fn len(&self) -> usize {
        self.spans.len()
    }

    /// Total queued payload bytes, for refunding the uplink charges of datagrams dropped with the queue.
    fn bytes(&self) -> usize {
        self.spans.iter().map(|(_, len)| *len as usize).sum()
    }

    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    fn clear(&mut self) {
        self.arena.clear();
        self.spans.clear();
    }
}

impl Assoc {
    fn new(host: &str, port: u16, used: u64) -> Self {
        Self {
            host: host.to_owned(),
            port,
            dest: None,
            defrag: Defrag::new(),
            waiting: Queue::default(),
            resolving: false,
            used,
        }
    }

    fn is(&self, host: &str, port: u16) -> bool {
        self.port == port && self.host == host
    }
}

/// Every destination one flow carries, scanned in place so a datagram on a known destination
/// neither builds a key nor inserts one. `waiting` counts the queued payloads across all of them.
#[derive(Default)]
struct Assocs {
    list: Vec<Assoc>,
    waiting: usize,
    /// The index the last lookup answered: a run of datagrams for one destination probes one entry
    /// instead of walking up to `MAX_UDP_ASSOCIATIONS` hosts, and a stale hint (an eviction moved
    /// the tail) is rejected by the same host-and-port test the scan makes.
    hit: Option<usize>,
    #[cfg(test)]
    probes: usize,
    #[cfg(test)]
    waited: usize,
}

impl Assocs {
    fn find(&mut self, host: &str, port: u16) -> Option<usize> {
        let hint = self
            .hit
            .filter(|at| self.list.get(*at).is_some_and(|assoc| assoc.is(host, port)));
        #[cfg(test)]
        {
            self.probes += usize::from(self.hit.is_some());
        }
        if hint.is_some() {
            return hint;
        }
        #[cfg(test)]
        let mut probes = 0usize;
        let mut found = None;
        for (at, assoc) in self.list.iter().enumerate() {
            #[cfg(test)]
            {
                probes += 1;
            }
            if assoc.is(host, port) {
                found = Some(at);
                break;
            }
        }
        #[cfg(test)]
        {
            self.probes += probes;
        }
        self.hit = found;
        found
    }

    fn insert(&mut self, host: &str, port: u16, used: u64) -> Option<usize> {
        if self.list.len() >= MAX_UDP_ASSOCIATIONS {
            return None;
        }
        self.list.push(Assoc::new(host, port, used));
        self.hit = Some(self.list.len() - 1);
        Some(self.list.len() - 1)
    }

    fn enqueue(&mut self, at: usize, payload: &[u8]) -> bool {
        if !self.list[at].waiting.push(payload) {
            return false;
        }
        self.waiting += 1;
        true
    }

    fn drain(&mut self, at: usize, mut send: impl FnMut(&[u8])) {
        let waiting = &mut self.list[at].waiting;
        let len = waiting.spans.len();
        for &(start, size) in &waiting.spans {
            send(&waiting.arena[start as usize..(start + size) as usize]);
        }
        waiting.clear();
        if waiting.arena.capacity() > QUEUED_ARENA_KEEP {
            waiting.arena.shrink_to(QUEUED_ARENA_KEEP);
        }
        self.waiting = self.waiting.saturating_sub(len);
    }

    /// Drop a queue whose payload nobody forwards, without walking the spans a drain would call back.
    fn flush(&mut self, at: usize) {
        let waiting = &mut self.list[at].waiting;
        let len = waiting.spans.len();
        waiting.clear();
        if waiting.arena.capacity() > QUEUED_ARENA_KEEP {
            waiting.arena.shrink_to(QUEUED_ARENA_KEEP);
        }
        self.waiting = self.waiting.saturating_sub(len);
    }

    fn evict(&mut self, at: usize) {
        let assoc = self.list.swap_remove(at);
        self.waiting = self.waiting.saturating_sub(assoc.waiting.len());
    }

    fn start_waiting(&mut self, room: usize) -> Vec<(String, u16)> {
        let mut keys = Vec::new();
        for assoc in &mut self.list {
            if keys.len() >= room {
                break;
            }
            #[cfg(test)]
            {
                self.waited += 1;
            }
            if assoc.resolving || assoc.waiting.is_empty() {
                continue;
            }
            assoc.resolving = true;
            keys.push((assoc.host.clone(), assoc.port));
        }
        keys
    }
}

/// One clock read per datagram is both the idle stamp and the eviction order.
static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn now_nanos() -> u64 {
    let epoch = EPOCH.get_or_init(Instant::now);
    u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

struct UdpFlow {
    target: Arc<UdpSocket>,
    assocs: Assocs,
    last: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    generation: u64,
}

struct PendingUdp {
    token: u64,
    assocs: Assocs,
    /// When the resolution started: a stranded pending (resolver panic, poisoned lane lock) is reaped with the flows instead of holding its association slot forever.
    stamp: u64,
}

impl UdpLane {
    /// Drop pending resolutions older than the idle budget; a resolver completing afterwards finds no entry and stops its flow through the existing token checks.
    fn reap_pending(&mut self, now: u64, idle_nanos: u64) {
        // Datagrams still queued on reaped pendings die undelivered: refund their charges before dropping them.
        let dropped: usize = self
            .pending
            .values()
            .filter(|pending| now.saturating_sub(pending.stamp) > idle_nanos)
            .flat_map(|pending| pending.assocs.list.iter())
            .map(|assoc| assoc.waiting.bytes())
            .sum();
        self.pending
            .retain(|_, pending| now.saturating_sub(pending.stamp) <= idle_nanos);
        if dropped > 0
            && let Some(pacer) = &self.uplink_pacer
        {
            pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .refund(dropped);
        }
    }
}

impl UdpFlow {
    /// The destination this datagram names, stamped and made room for when it is new: `None` when
    /// every association is resolving or holding datagrams and the cap refuses one more.
    fn slot(&mut self, host: &str, port: u16, now: u64) -> Option<usize> {
        if let Some(at) = self.assocs.find(host, port) {
            self.assocs.list[at].used = now;
            return Some(at);
        }
        while self.assocs.list.len() >= MAX_UDP_ASSOCIATIONS {
            let mut victim = None;
            let mut oldest = now;
            for (at, assoc) in self.assocs.list.iter().enumerate() {
                if assoc.resolving || !assoc.waiting.is_empty() {
                    continue;
                }
                if assoc.used <= oldest {
                    oldest = assoc.used;
                    victim = Some(at);
                }
            }
            let Some(at) = victim else {
                break;
            };
            self.assocs.evict(at);
        }
        self.assocs.insert(host, port, now)
    }
}

impl UdpLane {
    /// A datagram that queued a payload is the only one whose sweep can start resolver work; the
    /// free-slot paths keep their own lane-wide resume.
    fn resume_if(&mut self, session: u32, due: bool) -> Vec<(u32, String, u16, u64)> {
        if !due {
            return Vec::new();
        }
        let room = MAX_PENDING_RESOLVERS.saturating_sub(self.resolving);
        let Some(flow) = self.flows.get_mut(&session) else {
            return Vec::new();
        };
        let generation = flow.generation;
        let mut spawn = Vec::new();
        for (host, port) in flow.assocs.start_waiting(room) {
            spawn.push((session, host, port, generation));
        }
        spawn
    }

    fn start_waiting(&mut self, room: usize) -> Vec<(u32, String, u16, u64)> {
        let mut spawn = Vec::new();
        for (session, flow) in &mut self.flows {
            if spawn.len() >= room {
                break;
            }
            let generation = flow.generation;
            for (host, port) in flow.assocs.start_waiting(room - spawn.len()) {
                spawn.push((*session, host, port, generation));
            }
        }
        spawn
    }
}

#[derive(Default)]
struct UdpLane {
    /// The downlink bucket at the rate this client advertised on its hello, shared by the lane's flows.
    peer_pacer: Option<Arc<Mutex<crate::hysteria::Pacer>>>,
    /// The uplink bucket at this lane's negotiated receive rate; directions never share a bucket.
    uplink_pacer: Option<Arc<Mutex<crate::hysteria::Pacer>>>,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
    sessions: HashSet<u32>,
    flows: HashMap<u32, UdpFlow>,
    pending: HashMap<u32, PendingUdp>,
    next_token: u64,
    resolving: usize,
}

struct Resolving {
    lane: Arc<Mutex<UdpLane>>,
    released: bool,
}

impl Resolving {
    fn new(lane: Arc<Mutex<UdpLane>>) -> Self {
        Self {
            lane,
            released: false,
        }
    }

    /// Release this resolver's slot once; the guard's drop then has nothing left to give back.
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            if let Ok(mut lane) = self.lane.lock() {
                lane.resolving = lane.resolving.saturating_sub(1);
            }
        }
    }

    /// The same release while the caller already holds the lane lock.
    fn release_in(&mut self, lane: &mut UdpLane) {
        if !self.released {
            self.released = true;
            lane.resolving = lane.resolving.saturating_sub(1);
        }
    }
}

impl Drop for Resolving {
    fn drop(&mut self) {
        self.release();
    }
}

struct Inbound {
    conn: Arc<Mutex<QuicheConnection>>,
    authed: bool,
    auth_buf: Vec<u8>,
    hello_pending: Vec<u8>,
    hello_ok: bool,
    /// The receive rate the client's hello advertised, held until its hello is answered so a split hello still arms the downlink pacer.
    peer_recv_bps: u64,
    /// The negotiated uplink rate from the answered hello, held for the split-hello path like `peer_recv_bps`.
    negotiated_recv_bps: u64,
    served: HashSet<u64>,
    wakes: HashMap<u64, Arc<StreamWake>>,
    send: Arc<StreamWake>,
    udp: Arc<Mutex<UdpLane>>,
    next_udp: u32,
    initial_dcid: Vec<u8>,
    /// Source ids this lane issued, so a peer rotating its destination id still reaches it.
    source_ids: Vec<Vec<u8>>,
    peer: SocketAddr,
}

/// Drop served/wake entries for streams no thread holds, so sequential churn on one connection cannot grow either map without bound.
fn prune_finished_wakes(wakes: &mut HashMap<u64, Arc<StreamWake>>, served: &mut HashSet<u64>) {
    let mut finished = Vec::new();
    wakes.retain(|id, wake| {
        let live = Arc::strong_count(wake) > 1;
        if !live {
            finished.push(*id);
        }
        live
    });
    for id in finished {
        served.remove(&id);
    }
}

fn answer_hello(
    conn: &mut QuicheConnection,
    hello: &wire::ClientHello<'_>,
    auths: &[String],
    brutal_up: u64,
    brutal_down: u64,
) -> Option<(bool, Vec<u8>, u64)> {
    let mut ok = false;
    for auth in auths {
        ok |= crate::proxy::constant_time_eq(auth.as_bytes(), hello.auth);
    }
    // Each direction negotiates the lesser of this server's configured rate and the peer's advertisement; a zero advertisement means none given, so the server's own cap stands alone instead of disarming the direction.
    let send_bps = match (brutal_up, hello.recv_bps) {
        (0, peer) => peer,
        (own, 0) => own,
        (own, peer) => own.min(peer),
    };
    let recv_bps = match (brutal_down, hello.send_bps) {
        (0, peer) => peer,
        (own, 0) => own,
        (own, peer) => own.min(peer),
    };
    let mut reply = Vec::with_capacity(20);
    if wire::encode_server_hello(
        &wire::ServerHello {
            ok,
            send_bps,
            recv_bps,
            message: if ok { b"" } else { b"auth error" },
        },
        &mut reply,
    )
    .is_err()
    {
        return Some((false, Vec::new(), recv_bps));
    }
    let pending = send_hello(conn, &reply)?;
    Some((ok, pending, recv_bps))
}

/// Send as much of the server hello as the control stream's credit allows, returning the unsent
/// suffix. `None` answers a stream the peer has closed.
fn send_hello(conn: &mut QuicheConnection, reply: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    while at < reply.len() {
        match conn.stream_send(0, &reply[at..], true) {
            Ok(0) | Err(quiche::Error::Done) => break,
            Ok(written) => at += written,
            Err(_) => return None,
        }
    }
    Some(reply[at..].to_vec())
}

fn read_request(flow: &mut Flow, deadline: Instant) -> Option<(bool, String, u16)> {
    let prefix = flow.at;
    let paid_at_take = flow.backlog_paid;
    let mut appended_paid = 0usize;
    let mut head = std::mem::take(&mut flow.backlog);
    let mut room = Unfilled::<4096>::new();
    loop {
        match wire::decode_client_request(head.get(prefix..)?) {
            Ok((request, used)) => {
                let request = (request.udp, request.host.to_owned(), request.port);
                flow.backlog = head;
                flow.at = prefix + used;
                flow.backlog_paid = (paid_at_take + appended_paid)
                    .saturating_sub(used)
                    .min(flow.backlog.len() - flow.at);
                return Some(request);
            }
            Err(ferrox_core::hysteria::RequestError::Invalid) => return None,
            Err(ferrox_core::hysteria::RequestError::Incomplete) => {
                if head.len().saturating_sub(prefix) >= HEAD_CAP || Instant::now() >= deadline {
                    return None;
                }
                match flow.read_step(room.as_mut()) {
                    Ok(Some(0)) | Err(_) => return None,
                    Ok(Some(n)) => {
                        appended_paid += n;
                        head.extend_from_slice(&room.as_mut()[..n]);
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            return None;
                        }
                    }
                }
            }
        }
    }
}

fn open_udp(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    session: u32,
    peer: SocketAddr,
    generation: u64,
    pacer: Option<Arc<Mutex<crate::hysteria::Pacer>>>,
) -> Option<UdpFlow> {
    let target = bind_target(peer)?;
    target.set_read_timeout(Some(UDP_POLL)).ok()?;
    let target = Arc::new(target);
    let stop = Arc::new(AtomicBool::new(false));
    let last = Arc::new(AtomicU64::new(now_nanos()));
    std::thread::spawn({
        let shared = Arc::clone(shared);
        let sock = Arc::clone(sock);
        let target = Arc::clone(&target);
        let last = Arc::clone(&last);
        let stop = Arc::clone(&stop);
        move || udp_reader(&shared, &sock, &target, &last, &stop, pacer, session)
    });
    Some(UdpFlow {
        target,
        assocs: Assocs::default(),
        last,
        stop,
        generation,
    })
}

/// A socket that reaches both families, so one association may carry IPv4 and IPv6 destinations — unless the flow names a source or socket options, which pin the egress to one family.
fn bind_target(peer: SocketAddr) -> Option<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    if let Ok(Some(source)) = crate::proxy::flow_source() {
        return crate::proxy::flow_udp_socket(source.is_ipv6());
    }
    if crate::proxy::flow_sockopts().is_some() {
        return crate::proxy::flow_udp_socket(peer.is_ipv6());
    }
    let dual = (|| {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        socket.set_only_v6(false).ok()?;
        let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        socket.bind(&address.into()).ok()?;
        Some(UdpSocket::from(socket))
    })();
    dual.or_else(|| {
        UdpSocket::bind(if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .ok()
    })
}

/// The longest text an IP address takes: a mixed IPv6 is 45 bytes.
const HOST_ROOM: usize = 46;

/// The address as the wire spells it, formatted into the caller's room so a datagram's host
/// costs no heap.
fn host_of(ip: IpAddr, room: &mut [u8; HOST_ROOM]) -> Option<&str> {
    let mut cursor = &mut room[..];
    write!(cursor, "{ip}").ok()?;
    let len = HOST_ROOM - cursor.len();
    std::str::from_utf8(&room[..len]).ok()
}

fn target_addr(sock: &UdpSocket, peer: SocketAddr) -> SocketAddr {
    if sock.local_addr().is_ok_and(|local| local.is_ipv6())
        && let SocketAddr::V4(v4) = peer
    {
        return SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port());
    }
    peer
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn udp_reader(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    target: &Arc<UdpSocket>,
    last: &Arc<AtomicU64>,
    stop: &AtomicBool,
    pacer: Option<Arc<Mutex<crate::hysteria::Pacer>>>,
    session: u32,
) {
    let mut buf = crate::proxy::udp_buffer();
    let mut wire = Vec::new();
    let mut packet = 0u16;
    let mut host_room = [0u8; HOST_ROOM];
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let (n, from) = match target.recv_from(&mut buf) {
            Ok(found) => found,
            Err(ref error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                let closed = shared.lock().map_or(true, |conn| conn.is_closed());
                if closed || stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        last.store(now_nanos(), Ordering::Relaxed);
        if let Some(pacer) = &pacer
            && !crate::hysteria::pace_with(pacer, n, stop)
        {
            break;
        }
        // Every exit below drops this reply undelivered: refund its charge like the send failures further down.
        let refund_charged = |pacer: &Option<Arc<Mutex<crate::hysteria::Pacer>>>| {
            if let Some(pacer) = pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(n);
            }
        };
        let Ok(mut conn) = shared.lock() else {
            refund_charged(&pacer);
            break;
        };
        if stop.load(Ordering::Relaxed) || conn.is_closed() {
            refund_charged(&pacer);
            break;
        }
        let Some(max) = conn.dgram_max_writable_len() else {
            refund_charged(&pacer);
            break;
        };
        packet = packet.wrapping_add(1);
        let Some(host) = host_of(from.ip(), &mut host_room) else {
            refund_charged(&pacer);
            continue;
        };
        let message = UdpMessage {
            session,
            host,
            port: from.port(),
            packet,
            frag: 0,
            frags: 1,
            payload: &buf[..n],
        };
        let Ok(fragments) = wire::fragments_udp(&message, max) else {
            refund_charged(&pacer);
            break;
        };
        let mut accepted = 0usize;
        for frag in fragments {
            wire.clear();
            wire::encode_udp_unchecked(&frag, &mut wire);
            if conn.dgram_send(&wire).is_ok() {
                accepted += frag.payload.len();
            }
        }
        crate::quic::flush_egress(&mut conn, sock);
        if accepted < n
            && let Some(pacer) = &pacer
        {
            pacer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .refund(n - accepted);
        }
    }
}

fn serve_udp_stream(mut flow: Flow, next_udp: u32, lane: &Arc<Mutex<UdpLane>>) {
    let mut response = Vec::with_capacity(8);
    if wire::encode_server_response(
        &wire::ServerResponse {
            ok: true,
            udp_session_id: next_udp,
            message: b"",
        },
        &mut response,
    )
    .is_err()
    {
        return;
    }
    if let Ok(mut lane) = lane.lock() {
        lane.sessions.insert(next_udp);
    } else {
        return;
    }
    if flow.write_all(&response).is_err() {
        if let Ok(mut lane) = lane.lock() {
            lane.sessions.remove(&next_udp);
        }
        return;
    }
    // The stream is the session's lifetime: the server holds it until the client closes it.
    let mut room = [0u8; 1024];
    loop {
        match flow.read(&mut room) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    if let Ok(mut lane) = lane.lock() {
        lane.sessions.remove(&next_udp);
        lane.pending.remove(&next_udp);
        if let Some(flow) = lane.flows.remove(&next_udp) {
            flow.stop.store(true, Ordering::Relaxed);
        }
    }
    flow.close();
}

#[allow(clippy::too_many_lines)]
fn relay_datagrams(
    inbound: &Inbound,
    sock: &Arc<crate::quic::Datagram>,
    shared: &Arc<Mutex<QuicheConnection>>,
    conn: &mut QuicheConnection,
) {
    if !inbound.authed {
        return;
    }
    let lane_handle = Arc::clone(&inbound.udp);
    // One sweep takes the queue behind the packet the turn waited for, so the route, the lane, the lock and the clock are the sweep's, not each datagram's.
    let mut assembled = Vec::new();
    let Ok(mut lane) = lane_handle.lock() else {
        return;
    };
    let plan = lane.plan.clone();
    let now = now_nanos();
    while let Ok(data) = conn.dgram_recv_buf() {
        let Ok(message) = wire::decode_udp(&data) else {
            continue;
        };
        // Per-fragment uplink charge without sleeping under the lane lock: an unaffordable fragment is shed whole (refunding any partial take). The uplink bucket, never the downlink `peer_pacer`: directions must not starve or bypass each other. An empty fragment still costs one token.
        let charged = message.payload.len().max(1);
        if let Some(pacer) = &lane.uplink_pacer {
            let taken = {
                let mut bucket = pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                bucket.try_reserve_partial(charged)
            };
            if taken < charged {
                if taken > 0 {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(taken);
                }
                continue;
            }
        }
        let session = message.session;
        let host = message.host;
        let port = message.port;
        let mut known = false;
        let mut forged = false;
        let mut queued = false;
        if let Some(flow) = lane.flows.get_mut(&session) {
            known = true;
            flow.last.store(now, Ordering::Relaxed);
            let Some(at) = flow.slot(host, port, now) else {
                if let Some(pacer) = &lane.uplink_pacer {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(charged);
                }
                continue;
            };
            let whole = flow.assocs.list[at].defrag.feed(&message, &mut assembled);
            forged = whole.is_err();
            match whole {
                Ok(Some(message)) => {
                    let peer = {
                        let assoc = &mut flow.assocs.list[at];
                        let peer = assoc.dest.or_else(|| {
                            host.parse::<IpAddr>()
                                .ok()
                                .map(|ip| SocketAddr::new(ip, port))
                        });
                        if peer.is_some() {
                            assoc.dest = peer;
                        }
                        peer
                    };
                    let blocked = plan.as_ref().is_some_and(|plan| {
                        let asked = match host.parse::<std::net::IpAddr>() {
                            Ok(ip) => crate::proxy::Destination::Address(
                                std::net::SocketAddr::new(ip, port),
                            ),
                            Err(_) => crate::proxy::Destination::Name(host.to_owned(), port),
                        };
                        plan.tier2_blocked(&asked, crate::router::Network::Udp)
                    });
                    if let Some(peer) = peer.filter(|_| !blocked) {
                        flow.assocs.flush(at);
                        if flow
                            .target
                            .send_to(message.payload, target_addr(&flow.target, peer))
                            .is_err()
                            && let Some(pacer) = &lane.uplink_pacer
                        {
                            pacer
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .refund(message.payload.len());
                        }
                    } else if peer.is_none()
                        && !blocked
                        && flow.assocs.waiting < MAX_PENDING_DATAGRAMS
                    {
                        queued = flow.assocs.enqueue(at, message.payload);
                    } else if let Some(pacer) = &lane.uplink_pacer {
                        // Blocked (or pending-full) on an established flow: never delivered, so the charge is refunded like the vacant-session drops below.
                        pacer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .refund(message.payload.len());
                    }
                }
                Ok(None) => {}
                Err(_) => flow.stop.store(true, Ordering::Relaxed),
            }
        }
        if known {
            let mut spawn = Vec::new();
            if forged {
                lane.flows.remove(&session);
            } else {
                spawn = lane.resume_if(session, queued);
            }
            lane.resolving += spawn.len();
            for (session, host, port, generation) in spawn {
                std::thread::spawn({
                    let lane = Arc::clone(&lane_handle);
                    move || resolve_dest(lane, session, host, port, generation)
                });
            }
            continue;
        }
        if !lane.sessions.contains(&session) {
            if let Some(pacer) = &lane.uplink_pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(charged);
            }
            continue;
        }
        let UdpLane {
            flows,
            pending,
            next_token,
            resolving,
            ..
        } = &mut *lane;
        let at_cap = flows.len() + pending.len() >= MAX_UDP_ASSOCIATIONS;
        let can_spawn = *resolving < MAX_PENDING_RESOLVERS;
        let token = *next_token;
        let pending = match pending.entry(session) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(vacant) => {
                if at_cap || !can_spawn {
                    if let Some(pacer) = &lane.uplink_pacer {
                        pacer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .refund(charged);
                    }
                    continue;
                }
                *next_token = next_token.wrapping_add(1);
                *resolving += 1;
                let mut assocs = Assocs::default();
                let _ = assocs.insert(host, port, 0);
                let inserted = vacant.insert(PendingUdp {
                    token,
                    assocs,
                    stamp: now_nanos(),
                });
                let owned = host.to_owned();
                std::thread::spawn({
                    let lane = Arc::clone(&lane_handle);
                    let shared = Arc::clone(shared);
                    let sock = Arc::clone(sock);
                    move || resolve_pending(lane, shared, sock, session, owned, port, token)
                });
                inserted
            }
        };
        let Some(at) = pending
            .assocs
            .find(host, port)
            .or_else(|| pending.assocs.insert(host, port, 0))
        else {
            if let Some(pacer) = &lane.uplink_pacer {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(charged);
            }
            continue;
        };
        // Stamp refreshes only on a completed enqueue below; fragment trickle alone must not pin the pending entry forever.
        let whole = pending.assocs.list[at]
            .defrag
            .feed(&message, &mut assembled);
        match whole {
            Ok(Some(message)) if pending.assocs.waiting < MAX_PENDING_DATAGRAMS => {
                pending.assocs.enqueue(at, message.payload);
                pending.stamp = now_nanos();
            }
            Ok(Some(_)) => {
                if let Some(pacer) = &lane.uplink_pacer {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(message.payload.len());
                }
            }
            Ok(_) => {}
            Err(_) => {
                // The pending entry dies with its queued datagrams undelivered: refund their charges.
                let queued: usize = pending
                    .assocs
                    .list
                    .iter()
                    .map(|assoc| assoc.waiting.bytes())
                    .sum();
                lane.pending.remove(&session);
                if queued > 0
                    && let Some(pacer) = &lane.uplink_pacer
                {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(queued);
                }
            }
        }
    }
}

/// Whether the lane's plan blocks this UDP destination, checked before any resolution so a refused name never reaches a resolver.
fn udp_blocked(lane: &Arc<Mutex<UdpLane>>, host: &str, port: u16) -> bool {
    lane.lock().is_ok_and(|lane| {
        lane.plan.as_ref().is_some_and(|plan| {
            plan.tier2_blocked(
                &crate::proxy::Destination::Name(host.to_owned(), port),
                crate::router::Network::Udp,
            )
        })
    })
}

/// Resolve a UDP target through the installed resolver when one is configured, bounded either way; the system resolver is only the no-config case.
fn resolve_udp_peer(host: &str, port: u16) -> Option<SocketAddr> {
    crate::proxy::resolve_bounded(host, port, UDP_RESOLVE_BUDGET, |host, port| {
        if let Some(resolver) = crate::dnsapp::installed() {
            return Ok(resolver
                .lookup_client(host)
                .map_or_else(Vec::new, |(ips, _)| {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                }));
        }
        (host, port)
            .to_socket_addrs()
            .map(std::iter::Iterator::collect)
    })
    .and_then(|addrs| crate::proxy::global_first(addrs).into_iter().next())
}

#[allow(
    clippy::needless_pass_by_value,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
fn resolve_pending(
    lane: Arc<Mutex<UdpLane>>,
    shared: Arc<Mutex<QuicheConnection>>,
    sock: Arc<crate::quic::Datagram>,
    session: u32,
    host: String,
    port: u16,
    token: u64,
) {
    let mut resolving = Resolving::new(Arc::clone(&lane));
    // A blocked destination is refused before any resolver sees its name.
    let blocked = udp_blocked(&lane, &host, port);
    let peer = (!blocked).then(|| resolve_udp_peer(&host, port)).flatten();
    let Some(peer) = peer else {
        if let Ok(mut lane) = lane.lock()
            && lane.pending.get(&session).is_some_and(|p| p.token == token)
        {
            // The queued datagrams die with the pending entry: refund their uplink charges.
            let queued: usize = lane.pending[&session]
                .assocs
                .list
                .iter()
                .map(|assoc| assoc.waiting.bytes())
                .sum();
            lane.pending.remove(&session);
            if queued > 0
                && let Some(pacer) = &lane.uplink_pacer
            {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(queued);
            }
        }
        resolving.release();
        resume_lane(&lane);
        return;
    };
    let pacer = lane.lock().ok().and_then(|lane| lane.peer_pacer.clone());
    let Some(mut flow) = open_udp(&shared, &sock, session, peer, token, pacer) else {
        if let Ok(mut lane) = lane.lock()
            && lane.pending.get(&session).is_some_and(|p| p.token == token)
        {
            let queued: usize = lane.pending[&session]
                .assocs
                .list
                .iter()
                .map(|assoc| assoc.waiting.bytes())
                .sum();
            lane.pending.remove(&session);
            if queued > 0
                && let Some(pacer) = &lane.uplink_pacer
            {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(queued);
            }
        }
        resolving.release();
        resume_lane(&lane);
        return;
    };
    let Ok(mut guard) = lane.lock() else {
        flow.stop.store(true, Ordering::Relaxed);
        return;
    };
    if guard.pending.get(&session).is_none_or(|p| p.token != token)
        || !guard.sessions.contains(&session)
    {
        flow.stop.store(true, Ordering::Relaxed);
        drop(guard);
        resolving.release();
        resume_lane(&lane);
        return;
    }
    let Some(pending) = guard.pending.remove(&session) else {
        flow.stop.store(true, Ordering::Relaxed);
        drop(guard);
        resolving.release();
        resume_lane(&lane);
        return;
    };
    flow.assocs = pending.assocs;
    let now = now_nanos();
    for assoc in &mut flow.assocs.list {
        assoc.used = now;
    }
    if !flow.assocs.list.is_empty() {
        flow.assocs.list[0].dest = Some(peer);
        let uplink = guard.uplink_pacer.clone();
        flow.assocs.drain(0, |payload| {
            if flow
                .target
                .send_to(payload, target_addr(&flow.target, peer))
                .is_err()
                && let Some(pacer) = &uplink
            {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(payload.len());
            }
        });
    }
    guard.flows.insert(session, flow);
    resolving.release_in(&mut guard);
    let room = MAX_PENDING_RESOLVERS.saturating_sub(guard.resolving);
    let spawns = guard.start_waiting(room);
    guard.resolving += spawns.len();
    drop(guard);
    for (session, host, port, generation) in spawns {
        std::thread::spawn({
            let lane = Arc::clone(&lane);
            move || resolve_dest(lane, session, host, port, generation)
        });
    }
}

/// A resolver that ends without installing its flow still releases a slot: start the queued work that slot can now carry.
fn resume_lane(lane: &Arc<Mutex<UdpLane>>) {
    let Ok(mut guard) = lane.lock() else {
        return;
    };
    let room = MAX_PENDING_RESOLVERS.saturating_sub(guard.resolving);
    let spawn = guard.start_waiting(room);
    guard.resolving += spawn.len();
    drop(guard);
    for (session, host, port, generation) in spawn {
        std::thread::spawn({
            let lane = Arc::clone(lane);
            move || resolve_dest(lane, session, host, port, generation)
        });
    }
}

#[allow(clippy::needless_pass_by_value)]
fn resolve_dest(
    handle: Arc<Mutex<UdpLane>>,
    session: u32,
    host: String,
    port: u16,
    generation: u64,
) {
    let mut resolving = Resolving::new(Arc::clone(&handle));
    let blocked = udp_blocked(&handle, &host, port);
    let peer = (!blocked).then(|| resolve_udp_peer(&host, port)).flatten();
    let Ok(mut lane) = handle.lock() else {
        return;
    };
    let uplink = lane.uplink_pacer.clone();
    if let Some(flow) = lane.flows.get_mut(&session)
        && flow.generation == generation
        && let Some(at) = flow.assocs.find(&host, port)
    {
        flow.assocs.list[at].resolving = false;
        if let Some(peer) = peer.filter(|_| !blocked) {
            flow.assocs.list[at].dest = Some(peer);
            flow.assocs.drain(at, |payload| {
                if flow
                    .target
                    .send_to(payload, target_addr(&flow.target, peer))
                    .is_err()
                    && let Some(pacer) = &uplink
                {
                    pacer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .refund(payload.len());
                }
            });
        } else {
            // The queued datagrams are evicted undelivered: refund their charges.
            let queued = flow.assocs.list[at].waiting.bytes();
            flow.assocs.evict(at);
            if queued > 0
                && let Some(pacer) = &uplink
            {
                pacer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refund(queued);
            }
        }
    }
    resolving.release_in(&mut lane);
    let room = MAX_PENDING_RESOLVERS.saturating_sub(lane.resolving);
    let spawn = lane.start_waiting(room);
    lane.resolving += spawn.len();
    drop(lane);
    for (session, host, port, generation) in spawn {
        std::thread::spawn({
            let handle = Arc::clone(&handle);
            move || resolve_dest(handle, session, host, port, generation)
        });
    }
}

/// Read the binary hello off stream 0 and answer it; `None` when the connection should stop, either to wait for more bytes or because it was refused.
/// Arm the lane's downlink pacer at the accepted hello's negotiated send rate (the lesser of this server's upload cap and the client's advertised receive rate).
fn arm_peer_pacer(inbound: &mut Inbound, brutal_up: u64) {
    let uplink_rate = inbound.negotiated_recv_bps;
    // A zero peer advertisement leaves this server's own cap standing (never a disarmed, unpaced direction).
    let effective = match (brutal_up, inbound.peer_recv_bps) {
        (0, peer) => peer,
        (own, 0) => own,
        (own, peer) => own.min(peer),
    };
    let pacer =
        (effective > 0).then(|| Arc::new(Mutex::new(crate::hysteria::Pacer::new(effective))));
    // Poison recovery like every other lane lock in this codebase: a poisoned mutex must not silently leave the lane unpaced forever.
    let mut lane = inbound
        .udp
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    lane.peer_pacer = pacer;
    lane.uplink_pacer =
        (uplink_rate > 0).then(|| Arc::new(Mutex::new(crate::hysteria::Pacer::new(uplink_rate))));
}

fn authenticate(
    inbound: &mut Inbound,
    auths: &[String],
    conn: &mut QuicheConnection,
    sock: &crate::quic::Datagram,
    brutal_up: u64,
    brutal_down: u64,
) -> Option<()> {
    if !inbound.hello_pending.is_empty() {
        let Some(pending) = send_hello(conn, &inbound.hello_pending) else {
            let _ = conn.close(false, 2, b"auth error");
            crate::quic::flush_egress(conn, sock);
            return None;
        };
        inbound.hello_pending = pending;
        crate::quic::flush_egress(conn, sock);
        if !inbound.hello_pending.is_empty() {
            return None;
        }
        if !accepted(&mut inbound.authed, inbound.hello_ok) {
            let _ = conn.close(false, 2, b"auth error");
            crate::quic::flush_egress(conn, sock);
            return None;
        }
        arm_peer_pacer(inbound, brutal_up);
        return Some(());
    }
    if inbound.authed {
        return Some(());
    }
    let mut room = Unfilled::<4096>::new();
    let mut finished = false;
    loop {
        match conn.stream_recv(0, room.as_mut()) {
            Ok((0, true)) => {
                finished = true;
                break;
            }
            Ok((0, false)) | Err(_) => break,
            Ok((n, _)) => {
                if !keep_chunk(&mut inbound.auth_buf, &room.as_mut()[..n]) {
                    let _ = conn.close(false, 1, b"protocol error");
                    crate::quic::flush_egress(conn, sock);
                    return None;
                }
            }
        }
    }
    let hello = match wire::decode_client_hello(&inbound.auth_buf) {
        Ok((hello, _)) => hello,
        Err(ferrox_core::hysteria::RequestError::Incomplete) if !finished => return None,
        Err(_) => {
            let _ = conn.close(false, 1, b"protocol error");
            crate::quic::flush_egress(conn, sock);
            return None;
        }
    };
    inbound.peer_recv_bps = hello.recv_bps;
    let Some((ok, pending, negotiated_recv)) =
        answer_hello(conn, &hello, auths, brutal_up, brutal_down)
    else {
        let _ = conn.close(false, 2, b"auth error");
        crate::quic::flush_egress(conn, sock);
        return None;
    };
    inbound.negotiated_recv_bps = negotiated_recv;
    crate::quic::flush_egress(conn, sock);
    inbound.auth_buf.clear();
    inbound.hello_ok = ok;
    if !pending.is_empty() {
        inbound.hello_pending = pending;
        return None;
    }
    if !accepted(&mut inbound.authed, ok) {
        let _ = conn.close(false, 2, b"auth error");
        crate::quic::flush_egress(conn, sock);
        return None;
    }
    arm_peer_pacer(inbound, brutal_up);
    Some(())
}

/// Mark an inbound authenticated only when its hello was accepted: a refused hello must not leave the flag set.
fn accepted(authed: &mut bool, ok: bool) -> bool {
    if ok {
        *authed = true;
    }
    ok
}

/// Append one hello chunk; a hello past `HEAD_CAP` is refused and what was kept is dropped, so a peer cannot grow the retained buffer past the cap one chunk at a time.
fn keep_chunk(buf: &mut Vec<u8>, chunk: &[u8]) -> bool {
    if buf.len() + chunk.len() > HEAD_CAP {
        *buf = Vec::new();
        return false;
    }
    buf.extend_from_slice(chunk);
    true
}

struct Router<'a> {
    sock: Arc<crate::quic::Datagram>,
    local: SocketAddr,
    auths: &'a [String],
    serve: &'a Serve,
    udp_idle: Duration,
    /// This server's brutal rates, capping what a hello may negotiate per direction (0 = the peer's advertisement stands, as before).
    brutal_up: u64,
    brutal_down: u64,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
    routes: HashMap<Vec<u8>, Inbound>,
    by_initial_dcid: HashMap<(Vec<u8>, SocketAddr), Vec<u8>>,
}

impl Router<'_> {
    fn accept(
        &mut self,
        packet: &mut [u8],
        from: SocketAddr,
        template: &mut quiche::Config,
        initial_dcid: &[u8],
    ) {
        if self.routes.len() >= MAX_ROUTES {
            return;
        }
        let mut scid = [0u8; SCID_LEN];
        if crate::entropy::fill(&mut scid).is_none()
            || !crate::hysteria::mint_reset_token(template, true)
        {
            return;
        }
        let cid = quiche::ConnectionId::from_ref(&scid);
        let Ok(mut conn) = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &cid, None, self.local, from, template,
        ) else {
            return;
        };
        let info = quiche::RecvInfo {
            from,
            to: self.local,
        };
        if conn.recv(packet, info).is_err() {
            return;
        }
        let mut out = [0u8; crate::quic::MAX_DATAGRAM];
        crate::quic::issue_spare_scids(&mut conn, &self.sock, &mut out);
        crate::quic::flush_egress(&mut conn, &self.sock);
        let key = scid.to_vec();
        let inbound = Inbound {
            conn: Arc::new(Mutex::new(conn)),
            authed: false,
            auth_buf: Vec::new(),
            hello_pending: Vec::new(),
            hello_ok: false,
            peer_recv_bps: 0,
            negotiated_recv_bps: 0,
            served: HashSet::new(),
            wakes: HashMap::new(),
            send: StreamWake::new(),
            udp: Arc::new(Mutex::new(UdpLane {
                plan: self.plan.clone(),
                ..UdpLane::default()
            })),
            next_udp: 1,
            initial_dcid: initial_dcid.to_vec(),
            source_ids: Vec::new(),
            peer: from,
        };
        if let Some(old) = self.routes.insert(key.clone(), inbound) {
            forget_route(
                &mut self.by_initial_dcid,
                &key,
                &old.initial_dcid,
                old.peer,
                &old.source_ids,
            );
        }
        if !initial_dcid.is_empty() {
            self.by_initial_dcid
                .insert((initial_dcid.to_vec(), from), key.clone());
        }
        if let Some(inbound) = self.routes.get_mut(&key)
            && let Ok(guard) = inbound.conn.lock()
        {
            let ids: Vec<_> = guard.source_ids().map(|id| id.as_ref().to_vec()).collect();
            for raw in ids {
                self.by_initial_dcid
                    .insert((raw.clone(), from), key.clone());
                inbound.source_ids.push(raw);
            }
        }
    }

    /// The route a retransmitted Initial names, if one already carries it: its DCID and the peer
    /// that sent it are the key, so a second client cannot retransmit its way into this one.
    fn initial_route(&self, dcid: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        self.by_initial_dcid
            .get(&(dcid.to_vec(), from))
            .filter(|key| self.routes.contains_key(key.as_slice()))
            .cloned()
    }

    fn drive(&mut self, dcid: &[u8], packet: &mut [u8], from: SocketAddr) -> bool {
        let Self {
            routes,
            sock,
            auths,
            serve,
            local,
            ..
        } = self;
        let Some(inbound) = routes.get_mut(dcid) else {
            return false;
        };
        let shared = Arc::clone(&inbound.conn);
        let info = quiche::RecvInfo { from, to: *local };
        {
            let Ok(mut conn) = shared.lock() else {
                return true;
            };
            if conn.recv(packet, info).is_err() {
                return true;
            }
            crate::quic::flush_egress(&mut conn, sock);
            inbound.send.bump();
            if !conn.is_established() || conn.is_closed() {
                return true;
            }
            if authenticate(
                inbound,
                auths,
                &mut conn,
                sock,
                self.brutal_up,
                self.brutal_down,
            )
            .is_none()
            {
                return true;
            }
            if inbound.wakes.len() > 1024 {
                prune_finished_wakes(&mut inbound.wakes, &mut inbound.served);
            }
            let mut streams = Vec::new();
            let mut wakes = Vec::new();
            for id in conn.readable() {
                if id < FIRST_FLOW_STREAM || id % 4 != 0 {
                    continue;
                }
                if !inbound.served.insert(id) {
                    if let Some(wake) = inbound.wakes.get(&id) {
                        wakes.push(Arc::clone(wake));
                    }
                    continue;
                }
                let request_udp = inbound.next_udp;
                inbound.next_udp = inbound.next_udp.wrapping_add(1);
                let wake = StreamWake::new();
                inbound.wakes.insert(id, Arc::clone(&wake));
                streams.push((
                    id,
                    request_udp,
                    Arc::clone(&inbound.udp),
                    wake,
                    Arc::clone(&inbound.send),
                ));
            }
            for wake in wakes {
                wake.bump();
            }
            for (id, next_udp, lane, wake, send) in streams {
                let thread_shared = Arc::clone(&shared);
                let thread_sock = Arc::clone(sock);
                let thread_serve = Arc::clone(serve);
                let local = *local;
                std::thread::spawn(move || {
                    serve_tcp_or_udp(
                        &thread_shared,
                        &thread_sock,
                        local,
                        id,
                        &thread_serve,
                        next_udp,
                        &lane,
                        &wake,
                        &send,
                    );
                });
            }
            relay_datagrams(inbound, sock, &shared, &mut conn);
            crate::quic::flush_egress(&mut conn, sock);
        }
        true
    }

    fn idle(&mut self) {
        self.idle_at(now_nanos());
    }

    fn idle_at(&mut self, now: u64) {
        let Self {
            routes,
            by_initial_dcid,
            sock,
            udp_idle,
            ..
        } = self;
        let idle_nanos = u64::try_from(udp_idle.as_nanos()).unwrap_or(u64::MAX);
        routes.retain(|key, inbound| {
            let Ok(mut conn) = inbound.conn.lock() else {
                return true;
            };
            if conn.is_closed() {
                forget_route(
                    by_initial_dcid,
                    key,
                    &inbound.initial_dcid,
                    inbound.peer,
                    &inbound.source_ids,
                );
                if let Ok(mut lane) = inbound.udp.lock() {
                    for flow in lane.flows.values() {
                        flow.stop.store(true, Ordering::Relaxed);
                    }
                    lane.flows.clear();
                    lane.pending.clear();
                    lane.sessions.clear();
                }
                return false;
            }
            conn.on_timeout();
            crate::quic::flush_egress(&mut conn, sock);
            inbound.send.bump();
            if let Ok(mut lane) = inbound.udp.lock() {
                lane.reap_pending(
                    now,
                    idle_nanos.max(
                        u64::try_from(UDP_RESOLVE_BUDGET.as_nanos())
                            .unwrap_or(u64::MAX)
                            .saturating_add(1_000_000_000),
                    ),
                );
                lane.flows.retain(|_, flow| {
                    let idle = now.saturating_sub(flow.last.load(Ordering::Relaxed)) > idle_nanos;
                    if idle {
                        flow.stop.store(true, Ordering::Relaxed);
                        false
                    } else {
                        true
                    }
                });
            }
            true
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_tcp_or_udp(
    shared: &Arc<Mutex<QuicheConnection>>,
    sock: &Arc<crate::quic::Datagram>,
    local: SocketAddr,
    stream: u64,
    serve: &Serve,
    next_udp: u32,
    lane: &Arc<Mutex<UdpLane>>,
    wake: &Arc<StreamWake>,
    send: &Arc<StreamWake>,
) {
    let (pacer, uplink_pacer) = lane
        .lock()
        .ok()
        .map_or_default(|lane| (lane.peer_pacer.clone(), lane.uplink_pacer.clone()));
    let mut flow = Flow::from_parts(
        Arc::clone(shared),
        Arc::clone(sock),
        local,
        stream,
        Vec::new(),
        false,
        false,
    )
    .with_wake(Some(Arc::clone(wake)))
    .with_write_pacer(pacer)
    .with_read_pacer(uplink_pacer)
    .with_send_wake(Arc::clone(send));
    let deadline = Instant::now() + crate::quic::HANDSHAKE_TIMEOUT;
    let Some((udp, host, port)) = read_request(&mut flow, deadline) else {
        return;
    };
    if udp {
        serve_udp_stream(flow, next_udp, lane);
    } else {
        serve(flow, host, port);
    }
}

fn bind_lane(address: &str, v6_only: bool) -> std::io::Result<UdpSocket> {
    if v6_only {
        crate::quic::bind_datagram_v6_only(address)
    } else {
        crate::quic::bind_datagram(address)
    }
}

/// Serve the v1 binary handshake and both flow shapes.
pub(crate) fn serve_loop(
    address: &str,
    auths: &[String],
    identity: &ferrox_core::tls::TlsServerConfig,
    serve: &Serve,
    config: &ferrox_core::hysteria::Config,
    v6_only: bool,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
) {
    let Ok(sock) = bind_lane(address, v6_only) else {
        return;
    };
    let Ok(local) = sock.local_addr() else {
        return;
    };
    serve_socket(sock, local, auths, identity, serve, config, None, plan);
}

/// Serve a socket the caller already bound, so a test can name the port before the worker starts and
/// wait until the listener has built its TLS and is ready to receive.
#[cfg(test)]
pub(crate) fn serve_bound(
    sock: UdpSocket,
    auths: &[String],
    identity: &ferrox_core::tls::TlsServerConfig,
    serve: &Serve,
    config: &ferrox_core::hysteria::Config,
    ready: Option<&dyn Fn()>,
) {
    let Ok(local) = sock.local_addr() else {
        return;
    };
    serve_socket(sock, local, auths, identity, serve, config, ready, None);
}

#[allow(clippy::too_many_arguments)]
fn serve_socket(
    sock: UdpSocket,
    local: SocketAddr,
    auths: &[String],
    identity: &ferrox_core::tls::TlsServerConfig,
    serve: &Serve,
    config: &ferrox_core::hysteria::Config,
    ready: Option<&dyn Fn()>,
    plan: Option<Arc<crate::proxy::RoutePlan>>,
) {
    let Some(mut template) = server_config(identity, config.cc, config.quic.as_ref()) else {
        eprintln!("hysteria v1 inbound on {local} cannot build its quic tls: serves nothing");
        return;
    };
    let sock = match XPlus::new(&config.obfs_password) {
        Some(obfs) => crate::quic::Datagram::xplus(sock, obfs),
        None => crate::quic::Datagram::plain(sock),
    };
    let mut router = Router {
        sock: Arc::new(sock),
        local,
        auths,
        serve,
        udp_idle: Duration::from_secs(config.udp_idle),
        brutal_up: config.quic.as_ref().map_or(0, |params| params.brutal_up),
        brutal_down: config.quic.as_ref().map_or(0, |params| params.brutal_down),
        plan,
        routes: HashMap::new(),
        by_initial_dcid: HashMap::new(),
    };
    let mut buf = Unfilled::<RECV_ROOM>::new();
    if router.sock.set_read_timeout(Some(ROUTE_POLL)).is_err() {
        return;
    }
    if let Some(ready) = ready {
        ready();
    }
    #[cfg(target_os = "linux")]
    let mut batch = crate::quic::Batch::new();
    let mut idle_at = Instant::now();
    loop {
        #[cfg(target_os = "linux")]
        match crate::quic::recv_batch(&router.sock, &mut batch) {
            crate::quic::Drain::Read => {
                for at in 0..batch.len() {
                    let Some((packet, from)) = batch.at(at) else {
                        continue;
                    };
                    route_packet(&mut router, &mut template, packet, from);
                }
                if idle_at.elapsed() >= ROUTE_POLL {
                    router.idle();
                    idle_at = Instant::now();
                }
                continue;
            }
            crate::quic::Drain::Empty => {
                router.idle();
                continue;
            }
            crate::quic::Drain::Unbatchable => {}
            // A socket that coalesces must not be read one segment wide.
            crate::quic::Drain::Unreadable => return,
        }
        match router.sock.recv_from(buf.as_mut()) {
            Ok((n, from)) => {
                route_packet(&mut router, &mut template, &mut buf.as_mut()[..n], from);
                if idle_at.elapsed() >= ROUTE_POLL {
                    router.idle();
                    idle_at = Instant::now();
                }
            }
            Err(ref error) if crate::quic::oversized_datagram(error) => {}
            Err(ref error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                router.idle();
            }
            Err(_) => return,
        }
    }
}

/// Drop a route's reverse names when they still point at it, so a reaped lane leaves no stale lookup.
fn forget_route(
    by_initial_dcid: &mut HashMap<(Vec<u8>, SocketAddr), Vec<u8>>,
    key: &[u8],
    initial_dcid: &[u8],
    peer: SocketAddr,
    source_ids: &[Vec<u8>],
) {
    if !initial_dcid.is_empty()
        && by_initial_dcid
            .get(&(initial_dcid.to_vec(), peer))
            .is_some_and(|held| held.as_slice() == key)
    {
        by_initial_dcid.remove(&(initial_dcid.to_vec(), peer));
    }
    for id in source_ids {
        if by_initial_dcid
            .get(&(id.clone(), peer))
            .is_some_and(|held| held.as_slice() == key)
        {
            by_initial_dcid.remove(&(id.clone(), peer));
        }
    }
}

fn route_packet(
    router: &mut Router<'_>,
    template: &mut quiche::Config,
    packet: &mut [u8],
    from: SocketAddr,
) {
    let Ok(header) = quiche::Header::from_slice(packet, SCID_LEN) else {
        return;
    };
    if header.ty != quiche::Type::Short && header.version != quiche::PROTOCOL_VERSION {
        return;
    }
    let initial = header.ty == quiche::Type::Initial;
    let dcid = header.dcid.as_ref();
    if dcid.len() > 20 {
        return;
    }
    let mut dcid_buf = [0u8; 20];
    dcid_buf[..dcid.len()].copy_from_slice(dcid);
    let dcid = &dcid_buf[..dcid.len()];
    if router.drive(dcid, packet, from) {
        return;
    }
    if let Some(key) = router.initial_route(dcid, from) {
        router.drive(&key, packet, from);
    } else if initial {
        router.accept(packet, from, template, dcid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle_session() -> Session {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let scid = [7u8; SCID_LEN];
        let cid = quiche::ConnectionId::from_ref(&scid);
        let local = "127.0.0.1:0".parse().expect("addr");
        let peer = "127.0.0.1:1".parse().expect("addr");
        let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &cid,
            local,
            peer,
            &mut config,
        )
        .expect("connects");
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        Session {
            shared: Arc::new(Mutex::new(conn)),
            sock: Arc::new(crate::quic::Datagram::plain(sock)),
            local,
            local_now: Arc::new(Mutex::new(local)),
            peer: None,
            net: Arc::new(std::sync::atomic::AtomicU64::new(
                crate::quic::network_generation(),
            )),
            migrated: Arc::default(),
            udp_supported: false,
            cc_rx: 0,
            rx_pacer: None,
            tx_pacer: None,
            driver: None,
            send_wake: None,
            keep_alive: None,
        }
    }

    #[test]
    fn a_dial_sweeps_idle_entries_under_every_pool_key() {
        let dial = |port| Dial {
            host: "sweep.invalid".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: ferrox_core::hysteria::Config {
                auth: "a".to_owned(),
                ..ferrox_core::hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let stale = server_of(&dial(65011));
        let target = server_of(&dial(65012));
        {
            let mut pool = pool().lock().expect("pool");
            pool.entry(stale.clone()).or_default().push(Pooled {
                session: idle_session(),
                next_stream: 4,
                used: Instant::now()
                    .checked_sub(REUSE_WINDOW + Duration::from_secs(1))
                    .expect("stale"),
            });
        }
        let _ = candidates(&target);
        let pool = pool().lock().expect("pool");
        assert!(
            !pool.contains_key(&stale),
            "a dial under another key reaped the stale entry"
        );
        assert!(
            !pool.contains_key(&target),
            "the dial's own empty bucket was removed"
        );
    }

    #[test]
    fn a_refused_hello_does_not_leave_the_inbound_authenticated() {
        let mut authed = false;
        assert!(
            !accepted(&mut authed, false),
            "a refused hello returns false"
        );
        assert!(
            !authed,
            "a refused hello leaves the inbound unauthenticated"
        );
        assert!(
            accepted(&mut authed, true),
            "an accepted hello returns true"
        );
        assert!(authed, "an accepted hello marks the inbound authenticated");
    }

    #[test]
    fn a_hello_chunk_is_kept_to_the_cap_and_a_late_one_is_dropped() {
        assert_eq!(HEAD_CAP, u16::MAX as usize + 19, "the documented cap");
        let mut header = Vec::new();
        let _ = wire::encode_client_hello(
            &wire::ClientHello {
                send_bps: 1,
                recv_bps: 1,
                auth: &[],
            },
            &mut header,
        );
        let auth = vec![7u8; HEAD_CAP - header.len()];
        let mut encoded = Vec::new();
        let _ = wire::encode_client_hello(
            &wire::ClientHello {
                send_bps: 1,
                recv_bps: 1,
                auth: &auth,
            },
            &mut encoded,
        );
        assert_eq!(encoded.len(), HEAD_CAP, "a canonical hello fills the cap");
        let mut buf = Vec::new();
        assert!(keep_chunk(&mut buf, &encoded));
        let (hello, used) = wire::decode_client_hello(&buf).expect("the cap-sized hello decodes");
        assert_eq!(used, HEAD_CAP);
        assert_eq!(hello.auth, &auth[..]);
        assert!(
            !keep_chunk(&mut buf, &[3u8]),
            "a hello past the cap is refused"
        );
        assert_eq!(buf.len(), 0, "the refused hello leaves no buffer behind");
        let over = vec![4u8; HEAD_CAP + 1];
        assert!(!keep_chunk(&mut buf, &over), "one chunk past the cap");
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn a_v1_session_carries_a_tcp_echo() {
        // Loopback coverage lives with the proxy's dispatch test; this only pins the module's own request framing.
        let mut request = Vec::new();
        let _ = wire::encode_client_request(
            &wire::ClientRequest {
                udp: false,
                host: "localhost",
                port: 80,
            },
            &[],
            &mut request,
        );
        assert_eq!(
            wire::decode_client_request(&request)
                .expect("decodes")
                .0
                .port,
            80
        );
    }

    /// The reply the reader sends is the socks5 head over the arena's own bytes: the slice handed
    /// to the send is the one the defrag returned, never a copy, and the framed bytes are the
    /// reference frame for both address families.
    #[test]
    fn a_reply_is_the_socks_head_and_the_arenas_own_bytes() {
        let payload: Vec<u8> = (0..1400).map(|i| (i % 251) as u8).collect();
        for destination in [
            "203.0.113.7:5353".parse::<SocketAddr>().expect("v4"),
            "[2001:db8::7]:5353".parse::<SocketAddr>().expect("v6"),
        ] {
            for want in [1usize, 7, 1400] {
                let message = UdpMessage {
                    session: 3,
                    host: "edge.example",
                    port: 5353,
                    packet: 9,
                    frag: 0,
                    frags: 1,
                    payload: &payload[..want],
                };
                let mut defrag = Defrag::new();
                let mut assembled = Vec::new();
                let whole = defrag
                    .feed(&message, &mut assembled)
                    .expect("a whole datagram")
                    .expect("nothing was missing");
                let mut head = Vec::with_capacity(22);
                let (front, tail) =
                    crate::proxy::socks_udp_parts(&mut head, &destination, whole.payload);
                assert_eq!(
                    tail.as_ptr(),
                    message.payload.as_ptr(),
                    "a single fragment is the caller's own bytes"
                );
                let mut framed = front.to_vec();
                framed.extend_from_slice(tail);
                let mut reference = vec![0u8, 0, 0];
                match destination {
                    SocketAddr::V4(address) => {
                        reference.push(1);
                        reference.extend_from_slice(&address.ip().octets());
                    }
                    SocketAddr::V6(address) => {
                        reference.push(4);
                        reference.extend_from_slice(&address.ip().octets());
                    }
                }
                reference.extend_from_slice(&destination.port().to_be_bytes());
                reference.extend_from_slice(&payload[..want]);
                assert_eq!(framed, reference, "the framed reply is the reference frame");
            }

            let mut defrag = Defrag::new();
            let mut assembled = Vec::new();
            let (first, second) = payload.split_at(700);
            for (frag, chunk) in [(0u8, first), (1u8, second)] {
                let message = UdpMessage {
                    session: 3,
                    host: "edge.example",
                    port: 5353,
                    packet: 9,
                    frag,
                    frags: 2,
                    payload: chunk,
                };
                match defrag.feed(&message, &mut assembled).expect("a fragment") {
                    None => assert_eq!(frag, 0, "the first fragment only waits"),
                    Some(whole) => {
                        assert_eq!(frag, 1, "only the second fragment completes it");
                        assert_eq!(
                            whole.payload,
                            &payload[..],
                            "the reassembled body is the bytes"
                        );
                        assert_eq!(
                            whole.payload.as_ptr(),
                            assembled.as_ptr(),
                            "the arena holds it"
                        );
                    }
                }
            }
            assert_eq!(assembled, payload, "the arena holds the whole datagram");
            let armed = assembled.as_ptr();
            let mut head = Vec::with_capacity(22);
            let (_, tail) = crate::proxy::socks_udp_parts(&mut head, &destination, &assembled);
            assert_eq!(
                tail.as_ptr(),
                armed,
                "a reassembled reply is the arena's base"
            );
        }
    }

    /// A reply's head, however long the destination's address, is one write into the scratch and
    /// nothing else: the payload never enters it.
    #[test]
    fn a_reply_costs_no_allocation() {
        let destination: SocketAddr = "203.0.113.7:5353".parse().expect("addr");
        let payload = [5u8; 1400];
        let mut head = Vec::with_capacity(22);
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..512 {
                let (front, tail) =
                    crate::proxy::socks_udp_parts(&mut head, &destination, &payload);
                assert_eq!(tail.as_ptr(), payload.as_ptr(), "the body is not copied");
                assert_eq!(front.len(), 10);
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "a reply's head is one write into the scratch and its body is the caller's"
        );
        assert!(head.capacity() >= 22, "the scratch held every head");
    }

    #[test]
    fn a_finished_stream_leaves_the_served_and_wake_maps() {
        let live = Arc::new(StreamWake::new());
        let mut wakes: HashMap<u64, Arc<StreamWake>> = HashMap::new();
        wakes.insert(4, Arc::clone(&live));
        wakes.insert(8, StreamWake::new());
        let mut served: HashSet<u64> = HashSet::from([4, 8]);
        prune_finished_wakes(&mut wakes, &mut served);
        assert!(
            wakes.contains_key(&4) && served.contains(&4),
            "a held stream stays"
        );
        assert!(
            !wakes.contains_key(&8) && !served.contains(&8),
            "a finished stream is pruned from both maps"
        );
    }

    #[test]
    fn an_insecure_v1_dial_accepts_an_untrusted_chain() {
        let dial = |insecure| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: ferrox_core::hysteria::Config {
                version: 1,
                insecure,
                ..ferrox_core::hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        assert!(
            client_config(&dial(true)).is_some(),
            "allowInsecure leaves no root to stage"
        );
        assert!(
            client_config(&dial(false)).is_none(),
            "a verifying v1 dial still refuses an empty trust store"
        );
        let pinned = Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: ferrox_core::hysteria::Config {
                version: 1,
                ..ferrox_core::hysteria::Config::default()
            },
            roots: Some(crate::config::HysteriaTls {
                roots: None,
                cert_pins: Arc::from(vec![[1u8; 32]]),
            }),
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        assert!(
            client_config(&pinned).is_some(),
            "a pinned v1 dial stages no root and verifies the leaf after the handshake"
        );
    }

    #[test]
    fn a_v1_verify_name_requirement_is_its_own_pool_key() {
        // A pooled lane proves its leaf against the dial's names, so a dial naming another peer must not ride it.
        let dial = |names: Arc<[String]>| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "a".to_owned(),
                ..ferrox_core::hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: names,
        };
        assert_eq!(
            server_of(&dial(Arc::default())),
            server_of(&dial(Arc::default())),
            "plain reuses plain"
        );
        assert_eq!(
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            "the same name reuses itself"
        );
        assert_ne!(
            server_of(&dial(Arc::default())),
            server_of(&dial(Arc::from(["tls.test".to_owned()]))),
            "a name requirement never rides an unchecked connection"
        );
    }

    #[test]
    fn a_v1_tuned_plan_is_its_own_pool_key() {
        // A controller or profile chosen for one lane may not ride a connection negotiated under another.
        let dial = |quic: Option<ferrox_core::hysteria::QuicParams>| Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 443,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "a".to_owned(),
                quic,
                ..ferrox_core::hysteria::Config::default()
            },
            roots: None,
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let bbr = ferrox_core::hysteria::QuicParams {
            bbr_profile: ferrox_core::hysteria::BbrProfile::Aggressive,
            ..ferrox_core::hysteria::QuicParams::default()
        };
        let cubic = ferrox_core::hysteria::QuicParams {
            cc: Some(ferrox_core::hysteria::Congestion::Cubic),
            ..ferrox_core::hysteria::QuicParams::default()
        };
        assert_eq!(
            server_of(&dial(Some(bbr))),
            server_of(&dial(Some(bbr))),
            "a tuned lane reuses itself"
        );
        assert_ne!(
            server_of(&dial(Some(bbr))),
            server_of(&dial(Some(cubic))),
            "a different profile or controller is a different lane"
        );
        assert_ne!(
            server_of(&dial(None)),
            server_of(&dial(Some(cubic))),
            "a tuned lane never rides a plain connection"
        );
        let mut untrusted = dial(None);
        untrusted.config.insecure = true;
        assert_ne!(
            server_of(&untrusted),
            server_of(&dial(None)),
            "an unverified lane is not reused by a verifying dial"
        );
    }

    #[test]
    fn a_new_initial_does_not_ride_another_clients_source_cid() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        config
            .set_application_protos(&[wire::ALPN])
            .expect("negotiates");
        let local: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let peer: SocketAddr = "127.0.0.1:1".parse().expect("addr");
        let mut make_inbound = |seed: u8, initial: Vec<u8>| {
            let scid = [seed; SCID_LEN];
            let cid = quiche::ConnectionId::from_ref(&scid);
            let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
                None,
                &cid,
                local,
                peer,
                &mut config,
            )
            .expect("connects");
            Inbound {
                conn: Arc::new(Mutex::new(conn)),
                authed: true,
                auth_buf: Vec::new(),
                hello_pending: Vec::new(),
                hello_ok: true,
                peer_recv_bps: 0,
                negotiated_recv_bps: 0,
                served: HashSet::new(),
                wakes: HashMap::new(),
                send: StreamWake::new(),
                udp: Arc::new(Mutex::new(UdpLane::default())),
                next_udp: 1,
                initial_dcid: initial,
                source_ids: Vec::new(),
                peer: "127.0.0.1:1".parse().expect("peer"),
            }
        };
        let first_key = vec![1u8; SCID_LEN];
        let second_key = vec![2u8; SCID_LEN];
        let mut table = HashMap::new();
        table.insert(first_key.clone(), make_inbound(1, vec![4u8; 8]));
        table.insert(second_key.clone(), make_inbound(2, vec![6u8; 8]));
        let mut by_original = HashMap::new();
        let peer: SocketAddr = "127.0.0.1:1".parse().expect("peer");
        by_original.insert((vec![4u8; 8], peer), first_key.clone());
        by_original.insert((vec![6u8; 8], peer), second_key.clone());
        let auths: Vec<String> = Vec::new();
        let handler: Serve = Arc::new(|_, _, _| {});
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        let router = Router {
            sock: Arc::new(crate::quic::Datagram::plain(sock)),
            local,
            auths: &auths,
            serve: &handler,
            udp_idle: Duration::from_secs(60),
            brutal_up: 0,
            brutal_down: 0,
            plan: None,
            routes: table,
            by_initial_dcid: by_original,
        };
        assert_eq!(
            router.initial_route(&[9u8; 8], peer),
            None,
            "an unknown initial DCID cannot ride a matching client source CID"
        );
        assert_eq!(
            router.initial_route(&[4u8; 8], peer),
            Some(first_key),
            "a retransmitted Initial still reaches its own route"
        );
        assert_eq!(
            router.initial_route(&[4u8; 8], "203.0.113.1:1".parse().expect("other peer")),
            None,
            "the same initial DCID from another peer cannot ride this route"
        );
    }

    #[test]
    fn a_rotated_client_cid_reaches_the_lane_it_names() {
        let (identity, _) = minted_identity();
        let mut template = server_config(&identity, ferrox_core::hysteria::Congestion::Bbr, None)
            .expect("configures");
        let local: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let peer: SocketAddr = "127.0.0.1:1".parse().expect("addr");
        let mut client = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        client
            .set_application_protos(&[wire::ALPN])
            .expect("negotiates");
        let client_scid = [5u8; SCID_LEN];
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_scid),
            local,
            peer,
            &mut client,
        )
        .expect("connects");
        let mut initial = [0u8; crate::quic::MAX_DATAGRAM];
        let (n, _) = conn.send(&mut initial).expect("sends");
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
        let auths: Vec<String> = Vec::new();
        let handler: Serve = Arc::new(|_, _, _| {});
        let mut router = Router {
            sock: Arc::new(crate::quic::Datagram::plain(sock)),
            local,
            auths: &auths,
            serve: &handler,
            udp_idle: Duration::from_secs(60),
            brutal_up: 0,
            brutal_down: 0,
            plan: None,
            routes: HashMap::new(),
            by_initial_dcid: HashMap::new(),
        };
        router.accept(&mut initial[..n], peer, &mut template, &client_scid);
        let key = router
            .initial_route(&client_scid, peer)
            .expect("the initial DCID names its lane");
        let ids: Vec<Vec<u8>> = router
            .routes
            .get(&key)
            .expect("accepted")
            .conn
            .lock()
            .expect("lock")
            .source_ids()
            .map(|id| id.as_ref().to_vec())
            .collect();
        assert!(!ids.is_empty(), "the server issues source ids to the peer");
        for id in ids {
            assert_eq!(
                router.initial_route(&id, peer),
                Some(key.clone()),
                "a peer that rotates onto a server source id reaches its lane"
            );
        }
    }

    #[test]
    fn a_v1_datagram_association_reaps_on_the_configured_idle() {
        // The v1 server's reaper takes the stream's `udpIdleTimeout` too: a six-second-old association dies at five and lives at sixty.
        let stamp = now_nanos();
        let reaps = |udp_idle: Duration, age: u64| {
            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
            config
                .set_application_protos(&[wire::ALPN])
                .expect("negotiates");
            let scid = [7u8; SCID_LEN];
            let cid = quiche::ConnectionId::from_ref(&scid);
            let local: SocketAddr = "127.0.0.1:0".parse().expect("addr");
            let peer: SocketAddr = "127.0.0.1:1".parse().expect("addr");
            let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
                None,
                &cid,
                local,
                peer,
                &mut config,
            )
            .expect("connects");
            let stop = Arc::new(AtomicBool::new(false));
            let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
            let mut lane = UdpLane::default();
            lane.sessions.insert(1);
            lane.flows.insert(
                1,
                UdpFlow {
                    target: Arc::new(target),
                    assocs: Assocs::default(),
                    last: Arc::new(AtomicU64::new(stamp)),
                    stop: Arc::clone(&stop),
                    generation: 0,
                },
            );
            let auths: Vec<String> = Vec::new();
            let handler: Serve = Arc::new(|_, _, _| {});
            let mut by_scid = HashMap::new();
            by_scid.insert(
                vec![1u8; SCID_LEN],
                Inbound {
                    conn: Arc::new(Mutex::new(conn)),
                    authed: true,
                    auth_buf: Vec::new(),
                    hello_pending: Vec::new(),
                    hello_ok: true,
                    peer_recv_bps: 0,
                    negotiated_recv_bps: 0,
                    served: HashSet::new(),
                    wakes: HashMap::new(),
                    send: StreamWake::new(),
                    udp: Arc::new(Mutex::new(lane)),
                    next_udp: 2,
                    initial_dcid: vec![3u8; 8],
                    source_ids: Vec::new(),
                    peer,
                },
            );
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds");
            let mut router = Router {
                sock: Arc::new(crate::quic::Datagram::plain(sock)),
                local,
                auths: &auths,
                serve: &handler,
                udp_idle,
                brutal_up: 0,
                brutal_down: 0,
                plan: None,
                routes: by_scid,
                by_initial_dcid: HashMap::new(),
            };
            router.idle_at(stamp + age);
            stop.load(Ordering::Relaxed)
        };
        assert!(
            reaps(Duration::from_secs(5), 6_000_000_000),
            "five seconds reaps a six-second-old association"
        );
        assert!(
            !reaps(Duration::from_secs(5), 4_000_000_000),
            "five seconds keeps a four-second-old association"
        );
        assert!(
            !reaps(Duration::from_secs(60), 6_000_000_000),
            "sixty seconds keeps it"
        );
    }

    /// A stranded pending resolution is reaped with the flows: its association slot frees and a late resolver completion finds no entry.
    #[test]
    fn a_stranded_pending_resolution_is_reaped() {
        let mut lane = UdpLane::default();
        lane.pending.insert(
            7,
            PendingUdp {
                token: 1,
                assocs: Assocs::default(),
                stamp: 0,
            },
        );
        lane.reap_pending(1_000_000_000, 5_000_000_000);
        assert_eq!(
            lane.pending.len(),
            1,
            "a one-second-old pending survives a five-second budget"
        );
        lane.reap_pending(6_000_000_000, 5_000_000_000);
        assert!(
            lane.pending.is_empty(),
            "a six-second-old pending is reaped"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn an_unknown_udp_session_never_reaches_its_destination() {
        let canary = UdpSocket::bind("127.0.0.1:0").expect("binds");
        canary
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let canary_port = canary.local_addr().expect("addr").port();

        let (port, roots) = v1_server(60);

        let dial = Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "v1-auth".to_owned(),
                cc: ferrox_core::hysteria::Congestion::Bbr,
                obfs_password: String::new(),
                hop: None,
                gecko: None,
                ..ferrox_core::hysteria::Config::default()
            },
            roots: Some(roots.into()),
            ech: None,
            verify_names: std::sync::Arc::default(),
        };
        let session = connect(&dial).expect("connects");
        let (_flow, udp_session) =
            open_udp_flow(&session, "127.0.0.1", canary_port).expect("opens a UDP flow");
        let mut datagram = Vec::new();
        wire::encode_udp(
            &UdpMessage {
                session: u32::MAX,
                host: "127.0.0.1",
                port: canary_port,
                packet: 1,
                frag: 0,
                frags: 1,
                payload: b"forged",
            },
            &mut datagram,
        )
        .expect("encodes");
        {
            let mut conn = session.shared.lock().expect("locks");
            conn.dgram_send(&datagram).expect("sends");
            crate::quic::flush_egress(&mut conn, &session.sock);
        }
        let mut buf = [0u8; 64];
        canary
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        assert!(
            canary.recv_from(&mut buf).is_err(),
            "unknown session reached its destination"
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            crate::hysteria::drive_once(&session, Duration::from_millis(20));
            if session.shared.lock().expect("locks").is_closed() {
                break;
            }
        }
        assert!(
            !session.shared.lock().expect("locks").is_closed(),
            "a late datagram closed the carrier"
        );
        let mut valid = Vec::new();
        wire::encode_udp(
            &UdpMessage {
                session: udp_session,
                host: "127.0.0.1",
                port: canary_port,
                packet: 2,
                frag: 0,
                frags: 1,
                payload: b"valid",
            },
            &mut valid,
        )
        .expect("encodes");
        {
            let mut conn = session.shared.lock().expect("locks");
            conn.dgram_send(&valid)
                .expect("the carrier accepts the next datagram");
            crate::quic::flush_egress(&mut conn, &session.sock);
        }
        canary
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let (n, _) = canary
            .recv_from(&mut buf)
            .expect("the carrier survives an unknown session");
        assert_eq!(&buf[..n], b"valid");
    }

    fn minted_identity() -> (ferrox_core::tls::TlsServerConfig, Vec<Vec<u8>>) {
        let minted =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        let identity = ferrox_core::tls::TlsServerConfig {
            certs: vec![ferrox_core::tls::CertEntry {
                cert_chain: roots.clone(),
                key_der: minted.signing_key.serialize_der(),
                key_kind: ferrox_core::tls::ServerKeyKind::Pkcs8,
                reload: None,
                ocsp: None,
            }],
            alpn: Vec::new(),
            min_version: None,
            max_version: None,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            send_tickets: true,
            reject_unknown_sni: false,
            client_ca: None,
            server_config_cache: std::sync::Arc::default(),
            issuer: None,
            ech_server_keys: None,
            master_key_log: None,
            kernel_tx: false,
            kernel_rx: false,
        };
        (identity, roots)
    }

    fn v1_server(udp_idle: u64) -> (u16, Vec<Vec<u8>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let port = sock.local_addr().expect("addr").port();
        let (identity, roots) = minted_identity();
        let serve: Serve = Arc::new(|_, _, _| {});
        let (ready, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            serve_bound(
                sock,
                &["v1-auth".to_owned()],
                &identity,
                &serve,
                &ferrox_core::hysteria::Config {
                    version: 1,
                    cc: ferrox_core::hysteria::Congestion::Bbr,
                    udp_idle,
                    ..ferrox_core::hysteria::Config::default()
                },
                Some(&|| {
                    let _ = ready.send(());
                }),
            );
        });
        wait.recv_timeout(Duration::from_secs(10))
            .expect("the v1 server is ready");
        (port, roots)
    }

    #[test]
    fn a_v1_dial_refuses_a_verify_name_the_leaf_does_not_carry() {
        let (port, roots) = v1_server(30);
        let dial = Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "v1-auth".to_owned(),
                ..ferrox_core::hysteria::Config::default()
            },
            roots: Some(roots.into()),
            ech: None,
            verify_names: Arc::from(["not-localhost.invalid".to_owned()]),
        };
        assert!(
            connect(&dial).is_none(),
            "a configured peer name that the leaf does not carry refuses the dial before auth"
        );
    }

    #[test]
    fn a_v1_leaf_pin_ignores_verify_names() {
        use sha2::Digest as _;

        let (port, roots) = v1_server(30);
        let pin: [u8; 32] = sha2::Sha256::digest(&roots[0]).into();
        let dial = Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "v1-auth".to_owned(),
                ..ferrox_core::hysteria::Config::default()
            },
            roots: Some(crate::config::HysteriaTls {
                roots: Some(roots.into()),
                cert_pins: Arc::from(vec![pin]),
            }),
            ech: None,
            verify_names: Arc::from(["not-localhost.invalid".to_owned()]),
        };
        assert!(
            connect(&dial).is_some(),
            "a leaf pin accepts on the pin alone, as the reference's verifyPeerCert does"
        );
    }

    #[test]
    fn a_v1_dial_applies_a_malformed_ech_list() {
        let (port, roots) = v1_server(30);
        let dial = Dial {
            host: "localhost".to_owned(),
            address: "127.0.0.1".to_owned(),
            port,
            config: ferrox_core::hysteria::Config {
                version: 1,
                auth: "v1-auth".to_owned(),
                ..ferrox_core::hysteria::Config::default()
            },
            roots: Some(roots.into()),
            ech: Some(Arc::from([0u8, 1, 2, 3])),
            verify_names: std::sync::Arc::default(),
        };
        assert!(
            connect(&dial).is_none(),
            "a configured ECH list is applied, not silently ignored"
        );
    }

    #[test]
    fn a_v6only_lane_binds_the_quic_socket_v6_only() {
        let sock = bind_lane("[::]:0", true).expect("binds a v6-only lane");
        assert!(
            socket2::SockRef::from(&sock)
                .only_v6()
                .expect("reads the option")
        );
    }

    #[test]
    fn a_v1_server_advertises_the_room_it_reads() {
        let (identity, _) = minted_identity();
        let mut server = server_config(&identity, ferrox_core::hysteria::Congestion::Bbr, None)
            .expect("a server config");
        let mut client_config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        client_config.verify_peer(false);
        client_config
            .set_application_protos(&[wire::ALPN])
            .expect("negotiates");
        client_config.set_max_send_udp_payload_size(1452);
        let client_addr = "127.0.0.1:50002".parse().expect("addr");
        let server_addr = "127.0.0.1:443".parse().expect("addr");
        let client_cid = [9u8; SCID_LEN];
        let server_cid = [10u8; SCID_LEN];
        let mut client = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &quiche::ConnectionId::from_ref(&client_cid),
            client_addr,
            server_addr,
            &mut client_config,
        )
        .expect("connects");
        let mut server = quiche::accept_with_buf_factory::<crate::quic::BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&server_cid),
            None,
            server_addr,
            client_addr,
            &mut server,
        )
        .expect("accepts");
        let mut up = Unfilled::<{ crate::quic::MAX_DATAGRAM }>::new();
        let mut down = Unfilled::<{ crate::quic::MAX_DATAGRAM }>::new();
        for _ in 0..8 {
            while let Ok((n, _)) = client.send(up.as_mut()) {
                server
                    .recv(
                        &mut up.as_mut()[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    )
                    .expect("drives the server");
            }
            while let Ok((n, _)) = server.send(down.as_mut()) {
                client
                    .recv(
                        &mut down.as_mut()[..n],
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    )
                    .expect("drives the client");
            }
            if client.is_established() && server.is_established() {
                break;
            }
        }
        assert!(client.is_established() && server.is_established());
        let params = client
            .peer_transport_params()
            .expect("the server's shape arrived");
        assert_eq!(
            params.max_udp_payload_size,
            crate::quic::MAX_DATAGRAM as u64,
            "the server advertises the payload room its reader keeps"
        );
        assert_eq!(
            server.max_send_udp_payload_size(),
            crate::quic::MAX_DATAGRAM,
            "the server sends within that same room"
        );
    }

    #[test]
    fn a_stopped_reader_leaves_its_target_queue_alone() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let scid = [7u8; SCID_LEN];
        let cid = quiche::ConnectionId::from_ref(&scid);
        let local = "127.0.0.1:0".parse().expect("addr");
        let peer = "127.0.0.1:1".parse().expect("addr");
        let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &cid,
            local,
            peer,
            &mut config,
        )
        .expect("connects");
        let shared = Arc::new(Mutex::new(conn));
        let sock = Arc::new(crate::quic::Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds the lane"),
        ));

        let target = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("binds the target"));
        target
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds the sender");
        sender
            .send_to(b"late", target.local_addr().expect("target address"))
            .expect("queues a datagram");

        let stop = AtomicBool::new(true);
        let last = Arc::new(AtomicU64::new(now_nanos()));
        let reader = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let sock = Arc::clone(&sock);
            let target = Arc::clone(&target);
            move || udp_reader(&shared, &sock, &target, &last, &stop, None, 7)
        });
        reader.join().expect("the reader ends");

        let mut buf = [0u8; 8];
        let (n, _) = target
            .recv_from(&mut buf)
            .expect("a stopped reader leaves its target's queue intact");
        assert_eq!(&buf[..n], b"late");
    }

    #[test]
    fn a_stop_while_the_reader_waits_is_not_forwarded() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("configures");
        config
            .set_application_protos(&[crate::quic::ALPN])
            .expect("negotiates");
        let scid = [8u8; SCID_LEN];
        let cid = quiche::ConnectionId::from_ref(&scid);
        let local = "127.0.0.1:0".parse().expect("addr");
        let peer = "127.0.0.1:1".parse().expect("addr");
        let conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            None,
            &cid,
            local,
            peer,
            &mut config,
        )
        .expect("connects");
        let shared = Arc::new(Mutex::new(conn));
        let sock = Arc::new(crate::quic::Datagram::plain(
            UdpSocket::bind("127.0.0.1:0").expect("binds the lane"),
        ));

        let target = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("binds the target"));
        target
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("binds the sender");

        let stop = Arc::new(AtomicBool::new(false));
        let last = Arc::new(AtomicU64::new(now_nanos()));
        let reader = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let sock = Arc::clone(&sock);
            let target = Arc::clone(&target);
            let last = Arc::clone(&last);
            let stop = Arc::clone(&stop);
            move || udp_reader(&shared, &sock, &target, &last, stop.as_ref(), None, 7)
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!reader.is_finished(), "the reader should be waiting");

        let guard = shared.lock().expect("locks");
        stop.store(true, Ordering::Relaxed);
        sender
            .send_to(b"late", target.local_addr().expect("target address"))
            .expect("wakes the reader");
        let deadline = Instant::now() + Duration::from_secs(1);
        while !reader.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let finished = reader.is_finished();
        drop(guard);
        reader.join().expect("the reader ends");
        assert!(
            finished,
            "the reader waited for the connection lock after its flow stopped"
        );
    }
    #[test]
    fn an_idle_destination_is_evicted_at_the_association_cap() {
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let mut flow = UdpFlow {
            target: Arc::new(target),
            assocs: Assocs::default(),
            last: Arc::new(AtomicU64::new(now_nanos())),
            stop: Arc::new(AtomicBool::new(false)),
            generation: 0,
        };
        let old = now_nanos().saturating_sub(1_000_000_000);
        for index in 0..MAX_UDP_ASSOCIATIONS {
            let host = format!("old{index}.test");
            let at = flow.assocs.insert(&host, 53, old).expect("room");
            flow.assocs.list[at].dest = Some(SocketAddr::from(([127, 0, 0, 1], 53)));
        }
        let at = flow
            .slot("new.test", 53, now_nanos())
            .expect("an idle slot is evicted");
        assert!(flow.assocs.list[at].is("new.test", 53));
        assert_eq!(flow.assocs.list.len(), MAX_UDP_ASSOCIATIONS);
        let kept = (0..MAX_UDP_ASSOCIATIONS)
            .filter(|index| flow.assocs.find(&format!("old{index}.test"), 53).is_some())
            .count();
        assert_eq!(
            kept,
            MAX_UDP_ASSOCIATIONS - 1,
            "one idle association made room"
        );
        assert_eq!(flow.assocs.start_waiting(1), Vec::new());
    }

    /// A destination holding datagrams is never evicted to make room, so a flow at the cap
    /// refuses the new destination instead of dropping reassembly state.
    #[test]
    fn a_waiting_association_is_not_evicted_for_a_fresh_one() {
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let mut flow = UdpFlow {
            target: Arc::new(target),
            assocs: Assocs::default(),
            last: Arc::new(AtomicU64::new(now_nanos())),
            stop: Arc::new(AtomicBool::new(false)),
            generation: 0,
        };
        for index in 0..MAX_UDP_ASSOCIATIONS {
            let host = format!("held{index}.test");
            let at = flow.assocs.insert(&host, 53, 0).expect("room");
            flow.assocs.enqueue(at, &[1]);
        }
        assert_eq!(flow.assocs.waiting, MAX_UDP_ASSOCIATIONS);
        assert!(
            flow.slot("new.test", 53, now_nanos()).is_none(),
            "a queue no eviction may drop refuses the new destination"
        );
        let waiting = flow.assocs.start_waiting(MAX_UDP_ASSOCIATIONS);
        assert_eq!(waiting.len(), MAX_UDP_ASSOCIATIONS);
        let mut drained = 0usize;
        flow.assocs.drain(0, |_| drained += 1);
        assert_eq!(drained, 1, "a resolution takes the queue it waited on");
        assert_eq!(flow.assocs.waiting, MAX_UDP_ASSOCIATIONS - 1);
    }

    /// A resolver that started for one flow must not write its address into the flow that replaced
    /// it under the same session id.
    #[test]
    fn a_stale_dns_result_does_not_land_on_a_new_flow_generation() {
        let lane = Arc::new(Mutex::new(UdpLane::default()));
        let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let mut flow = UdpFlow {
            target: Arc::new(target),
            assocs: Assocs::default(),
            last: Arc::new(AtomicU64::new(now_nanos())),
            stop: Arc::new(AtomicBool::new(false)),
            generation: 7,
        };
        let at = flow.assocs.insert("127.0.0.1", 53, 0).expect("room");
        flow.assocs.list[at].resolving = true;
        lane.lock().expect("lane").flows.insert(1, flow);
        resolve_dest(Arc::clone(&lane), 1, "127.0.0.1".to_owned(), 53, 8);
        let lane = lane.lock().expect("lane");
        let flow = lane.flows.get(&1).expect("flow");
        assert!(
            flow.assocs.list[0].dest.is_none(),
            "a result from generation 8 must not land on generation 7"
        );
    }

    /// A datagram that queued no payload does not walk the waiting lists, and a queued one walks
    /// only its own flow.
    #[test]
    fn a_datagram_that_queued_nothing_does_not_walk_the_waiting_lists() {
        let mut lane = UdpLane::default();
        for session in 0..2u32 {
            let target = UdpSocket::bind("127.0.0.1:0").expect("binds");
            let mut flow = UdpFlow {
                target: Arc::new(target),
                assocs: Assocs::default(),
                last: Arc::new(AtomicU64::new(now_nanos())),
                stop: Arc::new(AtomicBool::new(false)),
                generation: 0,
            };
            let at = flow.assocs.insert("queued.test", 53, 0).expect("room");
            flow.assocs.enqueue(at, &[1]);
            lane.flows.insert(session, flow);
        }
        assert_eq!(lane.resume_if(0, false), Vec::new());
        let walked: usize = lane.flows.values().map(|flow| flow.assocs.waited).sum();
        assert_eq!(walked, 0, "a datagram that queued nothing walked no list");
        let spawn = lane.resume_if(0, true);
        assert_eq!(spawn.len(), 1, "only the sending flow's queue is started");
        assert_eq!(spawn[0].0, 0, "the spawn names the sending session");
        assert_eq!(spawn[0].3, 0, "the spawn names the flow generation");
        let walked: usize = lane.flows.values().map(|flow| flow.assocs.waited).sum();
        assert_eq!(walked, 1, "a due sweep walks one flow, not every flow");
    }

    /// A queued reply is its bytes in the association's arena: a burst is handed back on the drain,
    /// and a steady lane at the kept room then cycles without allocating or moving either buffer.
    #[test]
    fn a_drained_queue_keeps_the_room_a_steady_lane_needs() {
        let mut assocs = Assocs::default();
        let at = assocs.insert("queued.test", 53, 0).expect("room");
        let burst = [7u8; 1200];
        for _ in 0..MAX_PENDING_DATAGRAMS {
            assert!(assocs.enqueue(at, &burst));
        }
        let mut sent = 0usize;
        let mut framed = Vec::new();
        assocs.drain(at, |payload| {
            sent += 1;
            framed.extend_from_slice(payload);
        });
        assert_eq!(sent, MAX_PENDING_DATAGRAMS);
        assert_eq!(
            framed.len(),
            MAX_PENDING_DATAGRAMS * burst.len(),
            "every queued byte came back"
        );
        assert!(framed.chunks(burst.len()).all(|chunk| chunk == &burst[..]));
        assert_eq!(assocs.waiting, 0);
        assert_eq!(
            assocs.list[at].waiting.arena.capacity(),
            QUEUED_ARENA_KEEP,
            "the drain gives the burst back"
        );

        let payload = [9u8; 1200];
        let room = QUEUED_ARENA_KEEP / payload.len();
        let mut sent = 0usize;
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..room {
                assert!(assocs.enqueue(at, &payload));
            }
            assocs.drain(at, |body| {
                assert_eq!(body, &payload[..], "the bytes came back");
                sent += 1;
            });
        });
        assert_eq!(sent, room);
        assert_eq!(
            counts.allocs, 0,
            "a steady lane at the kept room allocates nothing"
        );
        assert_eq!(assocs.list[at].waiting.arena.capacity(), QUEUED_ARENA_KEEP);
        assert_eq!(
            assocs.list[at].waiting.spans.capacity(),
            MAX_PENDING_DATAGRAMS,
            "the span list is still the one the burst grew"
        );
        assert_eq!(assocs.waiting, 0);
    }

    /// A datagram on a known association finds its destination in place: no key is cloned and no
    /// table is rewritten.
    #[test]
    fn an_established_destination_costs_no_key_and_no_insert() {
        let host = "example.test";
        let port = 53u16;
        let peer: SocketAddr = "203.0.113.9:53".parse().expect("addr");
        let mut assocs = Assocs::default();
        let at = assocs.insert(host, port, 0).expect("room");
        assocs.list[at].dest = Some(peer);
        let (found, counts) = ferrox_core::alloc_count::measure(|| assocs.find(host, port));
        assert_eq!(found, Some(at));
        assert_eq!(counts.allocs, 0, "the established destination costs no key");
        assert_eq!(counts.bytes, 0);

        let mut used = HashMap::new();
        used.insert((host.to_owned(), port), at);
        let mut defrags = HashMap::new();
        defrags.insert((host.to_owned(), port), Defrag::new());
        let ((), before) = ferrox_core::alloc_count::measure(|| {
            let key = (host.to_owned(), port);
            let _ = used.entry(key.clone()).or_insert(at);
            let _ = defrags.entry(key.clone()).or_insert_with(Defrag::new);
        });
        assert!(
            before.allocs >= 3,
            "the old shape built a key and cloned it per table"
        );

        let payload = [1u8, 2, 3];
        let datagram = UdpMessage {
            session: 1,
            host,
            port,
            packet: 0,
            frag: 0,
            frags: 1,
            payload: &payload,
        };
        let mut assembled = Vec::new();
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..8 {
                let whole = assocs.list[at]
                    .defrag
                    .feed(&datagram, &mut assembled)
                    .expect("a whole datagram")
                    .expect("nothing was missing");
                assert_eq!(whole.payload, &payload[..]);
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "a whole datagram costs no key and no copy"
        );

        let mut waiting: HashMap<(String, u16), Vec<Vec<u8>>> = HashMap::new();
        let ((), before) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..8 {
                let key = (host.to_owned(), port);
                waiting.entry(key.clone()).or_default().push(Vec::new());
            }
        });
        assert!(
            before.allocs >= 8,
            "the old shape cloned the key to queue a datagram"
        );
        assocs.list[at].waiting.spans.reserve(8);
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..8 {
                assert!(assocs.enqueue(at, &[]));
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "a queued datagram costs no key and no span growth"
        );
        assert_eq!(assocs.waiting, 8);
    }

    /// A run of datagrams for one destination probes one association rather than walking the
    /// list, and a hint left behind by an eviction is rejected by the walk's own test.
    #[test]
    fn a_known_destination_is_one_comparison_not_a_walk() {
        let mut assocs = Assocs::default();
        for index in 0..8 {
            let host = format!("host{index}.test");
            let at = assocs.insert(&host, 53, 0).expect("room");
            assocs.list[at].dest = Some(SocketAddr::from(([127, 0, 0, 1], 53)));
        }
        assocs.probes = 0;
        assert_eq!(assocs.find("host3.test", 53), Some(3));
        assert_eq!(
            assocs.probes, 5,
            "the hint misses once, then the walk reaches the third association"
        );
        assocs.probes = 0;
        for _ in 0..64 {
            assert_eq!(assocs.find("host3.test", 53), Some(3));
        }
        assert_eq!(
            assocs.probes, 64,
            "each later lookup probes one association"
        );
        for index in 0..8 {
            let host = format!("host{index}.test");
            let walked = assocs.list.iter().position(|assoc| assoc.is(&host, 53));
            assert_eq!(assocs.find(&host, 53), walked);
        }
        assocs.hit = Some(3);
        assocs.evict(3);
        assert!(
            assocs.list[3].is("host7.test", 53),
            "the tail moved into the hole"
        );
        assert!(
            assocs.find("host3.test", 53).is_none(),
            "an evicted association is not answered from a stale hint"
        );
        assert_eq!(
            assocs.find("host7.test", 53),
            Some(3),
            "the moved association is found where it lives now"
        );
    }

    /// The host a datagram's message carries is the address's own text, written into a stack
    /// room, so a datagram that names a literal costs no heap.
    #[test]
    fn a_datagram_host_is_the_address_text_without_the_heap() {
        let mut room = [0u8; HOST_ROOM];
        let ip: IpAddr = "2001:db8::1".parse().expect("an address");
        let (mine, counts) = ferrox_core::alloc_count::measure(|| host_of(ip, &mut room));
        assert_eq!(counts.allocs, 0, "the host is written into the room");
        assert_eq!(mine, Some("2001:db8::1"), "and it is the address's text");
        let (text, before) = ferrox_core::alloc_count::measure(|| ip.to_string());
        assert!(
            before.allocs > counts.allocs,
            "the old shape allocated the text"
        );
        assert_eq!(
            &text[..],
            mine.expect("the room's text"),
            "of the same text"
        );
        for text in [
            "10.0.0.2",
            "::1",
            "::ffff:10.0.0.2",
            "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
        ] {
            let ip: IpAddr = text.parse().expect("an address");
            assert_eq!(
                host_of(ip, &mut room),
                Some(ip.to_string().as_str()),
                "{text}"
            );
        }
    }
}
