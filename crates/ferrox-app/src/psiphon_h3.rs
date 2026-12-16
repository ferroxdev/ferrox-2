//! HTTP/3 over QUIC for the CDN-fronted meek entries that carry QUIC.

use crate::psiphon_webrtc::WebRtcStream;
use crate::quic::QuicheConnection;
use quiche::h3::NameValue as _;
use std::io;
use std::io::{Read as _, Write};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MAX_DATAGRAM: usize = 1350;
/// How long a handshake still waits for a real datagram after an ICMP error.
/// A refused front is skipped quickly, but a stale ICMP must not kill a
/// connection whose `ServerHello` is already in flight.
const DEAD_FRONT_GRACE: Duration = Duration::from_millis(500);
/// The pause between receives while an ICMP error is being confirmed, so a
/// socket that keeps reporting the same error cannot spin the loop.
const DEAD_FRONT_POLL: Duration = Duration::from_millis(10);

/// One HTTP/3 response's head; the body streams to the caller's sink.
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
}

/// What one datagram receive reported when it returned no datagram.
enum ReceiveError {
    /// The read timeout elapsed; QUIC's own timer must be driven.
    Timeout,
    /// A connected UDP socket reported an ICMP error for its peer. The front
    /// is a dead candidate, but a real datagram can still be in flight.
    DeadFront(io::Error),
    /// A genuine socket failure still aborts this dial.
    Fatal(io::Error),
}

/// Classify a receive error the way both the handshake and response loops
/// must treat it. A connected UDP socket reports an ICMP port-unreachable as
/// `ConnectionRefused`; ending the relay there leaves the front rotation with
/// nothing to rotate to. A WebRTC data channel reports `ConnectionAborted`
/// when it breaks, which is a real transport failure, not a stale ICMP.
fn classify_receive(error: io::Error, udp: bool) -> ReceiveError {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ReceiveError::Timeout,
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
            if udp =>
        {
            ReceiveError::DeadFront(error)
        }
        _ => ReceiveError::Fatal(error),
    }
}

/// The short window in which one ICMP report is allowed to be stale.
#[derive(Default)]
struct DeadFront(Option<(Instant, String)>);

impl DeadFront {
    /// Fold a receive error into the window. Only a UDP socket's ICMP report
    /// gets the grace window; every other outcome is a QUIC timeout or a real
    /// transport failure that must surface at once.
    fn receive(&mut self, error: io::Error, label: &str, udp: bool) -> Result<(), String> {
        match classify_receive(error, udp) {
            ReceiveError::Timeout => Ok(()),
            ReceiveError::DeadFront(error) => {
                self.0.get_or_insert_with(|| {
                    (
                        Instant::now() + DEAD_FRONT_GRACE,
                        format!("psiphon h3 dead front: {error}"),
                    )
                });
                std::thread::sleep(DEAD_FRONT_POLL);
                Ok(())
            }
            ReceiveError::Fatal(error) => Err(format!("psiphon h3 {label}: {error}")),
        }
    }

    /// A real datagram proves the ICMP was stale; start fresh afterwards.
    fn datagram(&mut self) {
        self.0 = None;
    }

    /// The clean reason to return when the window expires without a datagram.
    fn expired(&self, now: Instant) -> Option<String> {
        self.0
            .as_ref()
            .filter(|(until, _)| now >= *until)
            .map(|(_, why)| why.clone())
    }

    /// Cap the socket's read timeout at the grace window.
    fn cap(&self, wait: Duration, now: Instant) -> Duration {
        self.0.as_ref().map_or(wait, |(until, _)| {
            wait.min(until.saturating_duration_since(now))
                .max(Duration::from_millis(1))
        })
    }
}

/// A datagram path for QUIC: a UDP socket or an in-proxy WebRTC channel.
enum Link {
    Udp(UdpSocket),
    WebRtc(WebRtcStream),
    Quic(FramedQuic),
}

/// Carry one QUIC datagram per two-byte length-prefixed record on a reliable
/// inner stream, so a byte-stream read cannot merge or split datagrams.
struct FramedQuic {
    stream: crate::psiphon_quic::QuicStream,
    header: [u8; 2],
    header_at: usize,
    record: Vec<u8>,
    record_at: usize,
}

impl FramedQuic {
    fn new(stream: crate::psiphon_quic::QuicStream) -> Self {
        Self {
            stream,
            header: [0; 2],
            header_at: 0,
            record: Vec::new(),
            record_at: 0,
        }
    }

    fn send(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let length = u16::try_from(buffer.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "psiphon h3 datagram too large")
        })?;
        let header = length.to_be_bytes();
        let bufs = [
            std::io::IoSlice::new(&header),
            std::io::IoSlice::new(buffer),
        ];
        let expected = header.len() + buffer.len();
        if self.stream.write_vectored(&bufs)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "psiphon h3 short datagram write",
            ));
        }
        Ok(buffer.len())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.record.is_empty() {
            if self.header_at < self.header.len() {
                match self.stream.read(&mut self.header[self.header_at..]) {
                    Ok(0) if self.header_at == 0 => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "psiphon h3 stream closed",
                        ));
                    }
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "psiphon h3 truncated datagram header",
                        ));
                    }
                    Ok(count) => self.header_at += count,
                    Err(error) => return Err(error),
                }
            }
            if self.header_at < self.header.len() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let length = usize::from(u16::from_be_bytes(self.header));
            self.header_at = 0;
            if length == 0 || length > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "psiphon h3 invalid datagram record",
                ));
            }
            self.record.resize(length, 0);
            self.record_at = 0;
        }
        match self.stream.read(&mut self.record[self.record_at..]) {
            Ok(0) => {
                self.record.clear();
                self.record_at = 0;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "psiphon h3 truncated datagram record",
                ));
            }
            Ok(count) => self.record_at += count,
            Err(error) => return Err(error),
        }
        if self.record_at < self.record.len() {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        if self.record.len() > buffer.len() {
            self.record.clear();
            self.record_at = 0;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "psiphon h3 datagram record exceeds the buffer",
            ));
        }
        buffer[..self.record.len()].copy_from_slice(&self.record);
        let length = self.record.len();
        self.record.clear();
        self.record_at = 0;
        Ok(length)
    }
}

impl Link {
    fn send(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.send(buffer),
            Self::WebRtc(stream) => stream.write(buffer),
            Self::Quic(stream) => stream.send(buffer),
        }
    }

    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.recv(buffer),
            Self::WebRtc(stream) => stream.read(buffer),
            Self::Quic(stream) => stream.receive(buffer),
        }
    }

    fn set_read_timeout(&mut self, wait: Duration) -> io::Result<()> {
        match self {
            Self::Udp(socket) => socket.set_read_timeout(Some(wait)),
            Self::WebRtc(stream) => {
                stream.set_read_timeout(Some(wait));
                Ok(())
            }
            Self::Quic(stream) => {
                stream.stream.set_read_timeout(Some(wait));
                Ok(())
            }
        }
    }

    fn addresses(&self) -> io::Result<(SocketAddr, SocketAddr)> {
        match self {
            Self::Udp(socket) => Ok((socket.local_addr()?, socket.peer_addr()?)),
            Self::WebRtc(_) | Self::Quic(_) => Ok((
                SocketAddr::from(([0, 0, 0, 0], 0)),
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )),
        }
    }

    fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_))
    }
}

/// A persistent HTTP/3 connection to one front.
pub(crate) struct H3 {
    link: Link,
    /// Only a UDP socket reports an ICMP error for its peer.
    udp: bool,
    peer: SocketAddr,
    local: SocketAddr,
    conn: QuicheConnection,
    http3: quiche::h3::Connection,
    stream: Option<u64>,
    response: Response,
    finished: bool,
    read_chunk: usize,
    read_buf: Vec<u8>,
    chunk_buf: Vec<u8>,
}

impl H3 {
    /// Open a QUIC connection carrying HTTP/3 to one already-resolved front
    /// address. The caller owns the candidate list so a refused address can be
    /// followed by the next resolved IP instead of ending the relay. `timeout`
    /// bounds only this candidate's handshake; `idle` is the whole connection's
    /// QUIC idle timeout and must not shrink with the rotation budget.
    pub(crate) fn connect_address(
        peer: SocketAddr,
        dial: &str,
        sni: &str,
        timeout: Duration,
        idle: Duration,
    ) -> Result<Self, String> {
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        // Underlay-bound like every other carrier dial: a plain bind+connect would egress from the real IP under a live capture.
        let socket = {
            use socket2::{Domain, Protocol, SockAddr, Socket, Type};
            let domain = if peer.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|error| format!("psiphon h3 bind: {error}"))?;
            crate::sockopt::apply_underlay(None, &sock, peer, false)
                .map_err(|error| format!("psiphon h3 bind: {error}"))?;
            let bind_addr: std::net::SocketAddr = bind
                .parse()
                .map_err(|error| format!("psiphon h3 bind: {error}"))?;
            sock.bind(&SockAddr::from(bind_addr))
                .and_then(|()| sock.connect(&SockAddr::from(peer)))
                .map_err(|error| format!("psiphon h3 connect {dial}: {error}"))?;
            std::net::UdpSocket::from(sock)
        };
        socket
            .set_read_timeout(Some(timeout))
            .and_then(|()| socket.set_write_timeout(Some(idle)))
            .map_err(|error| format!("psiphon h3 socket: {error}"))?;
        Self::connect_link(Link::Udp(socket), dial, sni, timeout, idle)
    }

    /// Open HTTP/3 over an in-proxy WebRTC datagram channel. There is no front
    /// rotation here, so the dial budget and the idle budget are the same.
    pub(crate) fn connect_over(
        stream: WebRtcStream,
        dial: &str,
        sni: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::connect_link(Link::WebRtc(stream), dial, sni, timeout, timeout)
    }

    /// Open HTTP/3 over one reliable media-track QUIC layer.
    pub(crate) fn connect_reliable(
        stream: crate::psiphon_quic::QuicStream,
        dial: &str,
        sni: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::connect_link(
            Link::Quic(FramedQuic::new(stream)),
            dial,
            sni,
            timeout,
            timeout,
        )
    }

    /// Open HTTP/3 over one datagram path.
    #[allow(clippy::too_many_lines)]
    fn connect_link(
        mut link: Link,
        dial: &str,
        sni: &str,
        timeout: Duration,
        idle: Duration,
    ) -> Result<Self, String> {
        let (local, peer) = link
            .addresses()
            .map_err(|error| format!("psiphon h3 local address: {error}"))?;
        let udp = link.is_udp();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)
            .map_err(|error| format!("psiphon h3 config: {error}"))?;
        // The front certificate is cover; the inner SSH host key authenticates the server.
        config.verify_peer(false);
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .map_err(|error| format!("psiphon h3 protocol: {error}"))?;
        config.set_max_idle_timeout(millis(idle));
        config.set_max_recv_udp_payload_size(MAX_DATAGRAM);
        config.set_max_send_udp_payload_size(MAX_DATAGRAM);
        config.set_initial_max_data(16 * 1024 * 1024);
        config.set_initial_max_stream_data_bidi_local(4 * 1024 * 1024);
        config.set_initial_max_stream_data_bidi_remote(4 * 1024 * 1024);
        config.set_initial_max_stream_data_uni(4 * 1024 * 1024);
        config.set_initial_max_streams_bidi(16);
        config.set_initial_max_streams_uni(16);
        config.set_disable_active_migration(true);
        let scid = crate::psiphon_ssh::random::<{ quiche::MAX_CONN_ID_LEN }>();
        let scid = quiche::ConnectionId::from_ref(&scid);
        let sni = (!sni.is_empty()).then_some(sni);
        let mut conn = quiche::connect_with_buffer_factory::<crate::quic::BytesBufFactory>(
            sni,
            &scid,
            local,
            peer,
            &mut config,
        )
        .map_err(|error| format!("psiphon h3 start {dial}: {error}"))?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_hours(100 * 365 * 24));
        let mut buffer = crate::proxy::udp_buffer();
        let mut out = [0u8; MAX_DATAGRAM];
        let mut dead = DeadFront::default();
        while !conn.is_established() {
            loop {
                match conn.send(&mut out) {
                    Ok((write, _)) => {
                        if let Err(error) = link.send(&out[..write]) {
                            dead.receive(error, "send", udp)?;
                            break;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(error) => return Err(format!("psiphon h3 send: {error}")),
                }
            }
            let now = Instant::now();
            if let Some(why) = dead.expired(now) {
                return Err(why);
            }
            if now >= deadline || conn.is_closed() {
                return Err(format!("psiphon h3 handshake {dial} timed out"));
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(conn.timeout().unwrap_or(Duration::ZERO))
                .max(Duration::from_millis(1));
            link.set_read_timeout(dead.cap(wait, now))
                .map_err(|error| format!("psiphon h3 socket: {error}"))?;
            match link.receive(&mut buffer) {
                Ok(read) => {
                    dead.datagram();
                    let info = quiche::RecvInfo {
                        from: peer,
                        to: local,
                    };
                    conn.recv(&mut buffer[..read], info)
                        .map_err(|error| format!("psiphon h3 receive: {error}"))?;
                }
                Err(error) => {
                    dead.receive(error, "receive", udp)?;
                    conn.on_timeout();
                }
            }
        }
        let http3_config =
            quiche::h3::Config::new().map_err(|error| format!("psiphon h3 settings: {error}"))?;
        let http3 = quiche::h3::Connection::with_transport(&mut conn, &http3_config)
            .map_err(|error| format!("psiphon h3 transport: {error}"))?;
        Ok(Self {
            link,
            udp,
            peer,
            local,
            conn,
            http3,
            stream: None,
            response: Response {
                status: 0,
                headers: Vec::new(),
            },
            finished: false,
            read_chunk: 16 * 1024,
            read_buf: Vec::new(),
            chunk_buf: Vec::new(),
        })
    }

    /// Whether the peer closed the QUIC connection.
    pub(crate) fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// Send one request, streaming a 200 or resumed 206 response's body into `sink` as it arrives (bounded by `max_wire` wire bytes); any other body is counted and discarded.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn round_trip_to(
        &mut self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[&[u8]],
        timeout: Duration,
        read_chunk: usize,
        sink: &mut dyn Write,
        max_wire: usize,
        range_from: Option<u64>,
    ) -> Result<(u16, Vec<(String, String)>), String> {
        let response = self.round_trip_inner(
            host, path, headers, body, timeout, read_chunk, sink, max_wire, true, range_from,
        )?;
        Ok((response.status, response.headers))
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn round_trip_inner(
        &mut self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[&[u8]],
        timeout: Duration,
        read_chunk: usize,
        sink: &mut dyn Write,
        max_wire: usize,
        streaming: bool,
        range_from: Option<u64>,
    ) -> Result<Response, String> {
        self.read_chunk = read_chunk.max(1);
        let mut list = Vec::with_capacity(4 + headers.len());
        list.push(quiche::h3::Header::new(b":method", b"POST"));
        list.push(quiche::h3::Header::new(b":scheme", b"https"));
        list.push(quiche::h3::Header::new(b":authority", host.as_bytes()));
        list.push(quiche::h3::Header::new(b":path", path.as_bytes()));
        for (name, value) in headers {
            list.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
        }
        let mut buffer = std::mem::take(&mut self.read_buf);
        buffer.resize(65_535, 0);
        let mut wire = 0usize;
        let result = (|| {
            self.response = Response {
                status: 0,
                headers: Vec::new(),
            };
            self.finished = false;
            self.stream = None;
            let all_empty = body.iter().all(|part| part.is_empty());
            let stream = self
                .http3
                .send_request(&mut self.conn, &list, all_empty)
                .map_err(|error| format!("psiphon h3 request: {error}"))?;
            self.stream = Some(stream);
            let deadline = Instant::now()
                .checked_add(timeout)
                .unwrap_or_else(|| Instant::now() + Duration::from_hours(100 * 365 * 24));
            let mut out = [0u8; MAX_DATAGRAM];
            let mut dead = DeadFront::default();
            if !all_empty {
                for (index, part) in body.iter().enumerate() {
                    let final_part = index + 1 == body.len();
                    if final_part && part.is_empty() {
                        loop {
                            match self.http3.send_body(&mut self.conn, stream, &[], true) {
                                Ok(_) => break,
                                Err(quiche::h3::Error::Done) => {
                                    self.flush(&mut out, &mut dead)?;
                                    self.receive(
                                        &mut buffer,
                                        deadline,
                                        &mut dead,
                                        sink,
                                        max_wire,
                                        &mut wire,
                                        streaming,
                                        range_from,
                                    )?;
                                }
                                Err(error) => return Err(format!("psiphon h3 body: {error}")),
                            }
                        }
                        continue;
                    }
                    let mut sent = 0;
                    while sent < part.len() {
                        match self.http3.send_body(
                            &mut self.conn,
                            stream,
                            &part[sent..],
                            final_part,
                        ) {
                            Ok(0) => return Err("psiphon h3 body was not sent".to_owned()),
                            Ok(wrote) => sent += wrote,
                            Err(quiche::h3::Error::Done) => {
                                self.flush(&mut out, &mut dead)?;
                                self.receive(
                                    &mut buffer,
                                    deadline,
                                    &mut dead,
                                    sink,
                                    max_wire,
                                    &mut wire,
                                    streaming,
                                    range_from,
                                )?;
                            }
                            Err(error) => return Err(format!("psiphon h3 body: {error}")),
                        }
                    }
                }
            }
            self.flush(&mut out, &mut dead)?;
            while !self.finished {
                self.receive(
                    &mut buffer,
                    deadline,
                    &mut dead,
                    sink,
                    max_wire,
                    &mut wire,
                    streaming,
                    range_from,
                )?;
                self.flush(&mut out, &mut dead)?;
            }
            if self.response.status == 0 {
                return Err("psiphon h3 response had no status".to_owned());
            }
            Ok(std::mem::replace(
                &mut self.response,
                Response {
                    status: 0,
                    headers: Vec::new(),
                },
            ))
        })();
        self.read_buf = buffer;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn receive(
        &mut self,
        buffer: &mut [u8],
        deadline: Instant,
        dead: &mut DeadFront,
        sink: &mut dyn Write,
        max_wire: usize,
        wire: &mut usize,
        streaming: bool,
        range_from: Option<u64>,
    ) -> Result<(), String> {
        let now = Instant::now();
        if let Some(why) = dead.expired(now) {
            return Err(why);
        }
        if now >= deadline || self.conn.is_closed() {
            return Err("psiphon h3 response timed out".to_owned());
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(self.conn.timeout().unwrap_or(Duration::ZERO))
            .max(Duration::from_millis(1));
        self.link
            .set_read_timeout(dead.cap(wait, now))
            .map_err(|error| format!("psiphon h3 socket: {error}"))?;
        match self.link.receive(buffer) {
            Ok(read) => {
                dead.datagram();
                let info = quiche::RecvInfo {
                    from: self.peer,
                    to: self.local,
                };
                self.conn
                    .recv(&mut buffer[..read], info)
                    .map_err(|error| format!("psiphon h3 receive: {error}"))?;
            }
            Err(error) => {
                dead.receive(error, "receive", self.udp)?;
                self.conn.on_timeout();
            }
        }
        self.poll(sink, max_wire, wire, streaming, range_from)
    }

    /// Write every queued QUIC packet to the peer.
    fn flush(&mut self, out: &mut [u8], dead: &mut DeadFront) -> Result<(), String> {
        loop {
            match self.conn.send(out) {
                Ok((write, _)) => {
                    if let Err(error) = self.link.send(&out[..write]) {
                        dead.receive(error, "send", self.udp)?;
                        break;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(error) => return Err(format!("psiphon h3 send: {error}")),
            }
        }
        Ok(())
    }

    fn poll(
        &mut self,
        sink: &mut dyn Write,
        max_wire: usize,
        wire: &mut usize,
        streaming: bool,
        range_from: Option<u64>,
    ) -> Result<(), String> {
        let Some(stream) = self.stream else {
            return Ok(());
        };
        loop {
            match self.http3.poll(&mut self.conn) {
                Ok((id, quiche::h3::Event::Headers { list, .. })) if id == stream => {
                    for header in list {
                        let name = header.name();
                        if name == b":status" {
                            self.response.status = std::str::from_utf8(header.value())
                                .ok()
                                .and_then(|value| value.parse().ok())
                                .unwrap_or(0);
                        } else if !name.starts_with(b":") {
                            self.response.headers.push((
                                String::from_utf8_lossy(name).to_string(),
                                String::from_utf8_lossy(header.value()).to_string(),
                            ));
                        }
                    }
                }
                Ok((id, quiche::h3::Event::Data)) if id == stream => {
                    let mut chunk = std::mem::take(&mut self.chunk_buf);
                    chunk.resize(16 * 1024, 0);
                    let limit = self.read_chunk.min(chunk.len()).max(1);
                    let slice = &mut chunk[..limit];
                    loop {
                        match self.http3.recv_body(&mut self.conn, stream, slice) {
                            Ok(0) | Err(quiche::h3::Error::Done) => break,
                            Ok(read) => {
                                *wire = wire.saturating_add(read);
                                if *wire > max_wire {
                                    return Err("psiphon h3 response is too large".to_owned());
                                }
                                let accept = matches!(
                                    (self.response.status, range_from),
                                    (200, None | Some(0)) | (206, Some(_))
                                );
                                if !streaming || accept {
                                    sink.write_all(&slice[..read]).map_err(|error| {
                                        format!("psiphon h3 response body: {error}")
                                    })?;
                                }
                            }
                            Err(error) => {
                                return Err(format!("psiphon h3 response body: {error}"));
                            }
                        }
                    }
                    self.chunk_buf = chunk;
                }
                Ok((id, quiche::h3::Event::Finished)) if id == stream => {
                    self.finished = true;
                    self.stream = None;
                    break;
                }
                Ok((id, quiche::h3::Event::Reset(code))) if id == stream => {
                    return Err(format!("psiphon h3 response reset {code}"));
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(error) => return Err(format!("psiphon h3 response: {error}")),
            }
        }
        Ok(())
    }
}

/// Clamp a duration to the millisecond field a QUIC setting takes.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_error(kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, "probe")
    }

    fn armed(until: Instant) -> DeadFront {
        DeadFront(Some((until, "psiphon h3 dead front: probe".to_owned())))
    }

    #[test]
    fn a_refused_front_is_a_dead_candidate_not_a_fatal_receive() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert!(matches!(
                classify_receive(io_error(kind), true),
                ReceiveError::DeadFront(_)
            ));
        }
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            assert!(matches!(
                classify_receive(io_error(kind), true),
                ReceiveError::Timeout
            ));
        }
        assert!(matches!(
            classify_receive(io_error(io::ErrorKind::PermissionDenied), true),
            ReceiveError::Fatal(_)
        ));
    }

    /// A WebRTC data channel reports `ConnectionAborted` when it breaks; it is
    /// a terminal transport failure, not an ICMP report about a dead front.
    #[test]
    fn a_failed_webrtc_channel_is_not_a_dead_front() {
        assert!(matches!(
            classify_receive(io_error(io::ErrorKind::ConnectionAborted), false),
            ReceiveError::Fatal(_)
        ));
        assert!(matches!(
            classify_receive(io_error(io::ErrorKind::TimedOut), false),
            ReceiveError::Timeout
        ));
        let mut dead = DeadFront::default();
        assert_eq!(
            dead.receive(io_error(io::ErrorKind::ConnectionAborted), "receive", false)
                .expect_err("a broken channel fails at once"),
            "psiphon h3 receive: probe"
        );
        assert!(dead.0.is_none(), "no grace window is armed");
    }

    #[test]
    fn a_refused_front_drives_the_quic_timeout_path() {
        let mut dead = DeadFront::default();
        assert!(
            dead.receive(io_error(io::ErrorKind::ConnectionRefused), "receive", true)
                .is_ok()
        );
        assert!(dead.0.is_some(), "the dead-front window is armed");
        let why = dead.0.as_ref().map_or_default(|(_, why)| why.as_str());
        assert!(why.starts_with("psiphon h3 dead front: "));
        assert!(!why.contains("psiphon h3 receive:"));
    }

    #[test]
    fn a_real_datagram_clears_a_late_icmp() {
        let mut dead = armed(Instant::now() + DEAD_FRONT_GRACE);
        dead.datagram();
        assert!(dead.expired(Instant::now()).is_none());
        assert_eq!(
            dead.cap(Duration::from_secs(5), Instant::now()),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn an_expired_grace_returns_a_clean_reason_and_caps_the_wait() {
        let until = Instant::now();
        let dead = armed(until);
        let now = until + Duration::from_millis(1);
        assert_eq!(
            dead.expired(now).as_deref(),
            Some("psiphon h3 dead front: probe")
        );
        assert!(dead.cap(Duration::from_secs(5), now) <= Duration::from_millis(1));
    }

    #[test]
    fn a_real_socket_failure_still_aborts_the_dial() {
        let mut dead = DeadFront::default();
        assert_eq!(
            dead.receive(io_error(io::ErrorKind::PermissionDenied), "receive", true)
                .expect_err("fatal"),
            "psiphon h3 receive: probe"
        );
        assert_eq!(
            DeadFront::default()
                .receive(io_error(io::ErrorKind::PermissionDenied), "send", true)
                .expect_err("fatal"),
            "psiphon h3 send: probe"
        );
        assert!(dead.0.is_none());
    }

    /// The socket that produced `Connection refused (os error 61)`: a connected
    /// UDP socket whose peer has no listener. Whatever the platform calls the
    /// ICMP report, it must not surface as a fatal receive error again.
    #[test]
    fn a_refused_udp_front_never_reports_a_fatal_receive() {
        use std::net::Ipv4Addr;

        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a probe");
        let dead = probe.local_addr().expect("probe address");
        drop(probe);
        let Err(why) = H3::connect_address(
            dead,
            "127.0.0.1",
            "",
            Duration::from_secs(1),
            Duration::from_secs(20),
        ) else {
            panic!("a closed UDP port cannot handshake");
        };
        assert!(!why.contains("psiphon h3 receive: "), "{why}");
        assert!(
            why.starts_with("psiphon h3 dead front: ") || why.ends_with("timed out"),
            "{why}"
        );
    }

    /// A front that silently drops every datagram must not hold the rotation
    /// for the connection's whole idle budget: the handshake has its own cap.
    #[test]
    fn a_silent_udp_front_expires_with_the_handshake_budget() {
        use std::net::Ipv4Addr;

        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a silent front");
        let peer = silent.local_addr().expect("front address");
        let started = Instant::now();
        let Err(why) = H3::connect_address(
            peer,
            "127.0.0.1",
            "",
            Duration::from_millis(300),
            Duration::from_secs(20),
        ) else {
            panic!("a silent UDP port cannot handshake");
        };
        assert!(why.ends_with("timed out"), "{why}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the idle budget held the handshake"
        );
        drop(silent);
    }

    #[test]
    /// A closed inner stream is end-of-stream, not an empty datagram.
    fn a_closed_inner_stream_is_eof_not_an_empty_datagram() {
        let mut framed = super::FramedQuic::new(crate::psiphon_quic::QuicStream::eof_for_test());
        let mut buffer = [0u8; 64];
        let error = framed.receive(&mut buffer).expect_err("closed stream");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
