//! The server role: answers queries under the zone and dials each stream's destination.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::Res;
use super::crypto::{server_hello, sign, unknown_session_msg};
use super::dns::{self, Query, Zone};
use super::session::Session;

enum Dest {
    Idle,
    Pending(std::sync::mpsc::Receiver<Option<TcpStream>>),
    Ready(TcpStream),
    Failed,
}

struct Entry {
    session: Arc<Mutex<Session>>,
    dest: Dest,
    write_closed: bool,
    last_seen: Instant,
}

const MAX_SESSIONS: usize = 4096;

pub(crate) struct SoarServer {
    zone: Zone,
    seed: [u8; 32],
    socket: UdpSocket,
    sessions: HashMap<u16, Entry>,
}

impl SoarServer {
    pub(crate) fn bind(zone: &str, seed: [u8; 32], addr: &str) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let socket = UdpSocket::bind(addr).map_err(io_string)?;
        Ok(SoarServer {
            zone,
            seed,
            socket,
            sessions: HashMap::new(),
        })
    }

    pub(crate) fn local_addr(&self) -> Res<SocketAddr> {
        self.socket.local_addr().map_err(io_string)
    }

    pub(crate) fn run(&mut self) -> Res<()> {
        let mut buf = [0u8; 4096];
        loop {
            let (n, addr) = match self.socket.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_string(error)),
            };
            let message = buf[..n].to_vec();
            self.handle(&message, addr);
        }
    }

    fn handle(&mut self, message: &[u8], addr: SocketAddr) {
        let Ok(q) = dns::parse_query(message, &self.zone) else {
            return;
        };
        if !q.in_zone {
            reply(&self.socket, &q, addr, 5, None);
            return;
        }
        if q.qtype != dns::TYPE_TXT && q.qtype != dns::TYPE_AAAA {
            no_data(&self.socket, &q, &self.zone, addr);
            return;
        }
        let Some(payload) = q.payload.clone() else {
            no_data(&self.socket, &q, &self.zone, addr);
            return;
        };
        if payload.len() < 2 {
            no_data(&self.socket, &q, &self.zone, addr);
            return;
        }
        let sid = u16::from_be_bytes([payload[0], payload[1]]);
        if sid == 0 {
            self.hello(&q, addr, &payload[2..]);
            return;
        }
        let Some(entry) = self.sessions.get_mut(&sid) else {
            let signature = sign(&self.seed, &unknown_session_msg(&q.question)).ok();
            reply(
                &self.socket,
                &q,
                addr,
                3,
                signature.as_ref().map(|s| s.as_slice()),
            );
            return;
        };
        if payload.len() < 16 {
            no_data(&self.socket, &q, &self.zone, addr);
            return;
        }
        Self::data(&self.socket, q, addr, &payload, entry);
    }

    fn hello(&mut self, q: &Query, addr: SocketAddr, eph: &[u8]) {
        if eph.len() < 32 {
            no_data(&self.socket, q, &self.zone, addr);
            return;
        }
        let mut client_eph = [0u8; 32];
        client_eph.copy_from_slice(&eph[..32]);
        let sid = loop {
            let sid = u16::from_be_bytes(crate::psiphon_ssh::random::<2>());
            if sid != 0 && !self.sessions.contains_key(&sid) {
                break sid;
            }
        };
        if self.sessions.len() >= MAX_SESSIONS
            && let Some((&oldest, _)) = self
                .sessions
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
        {
            if let Some(entry) = self.sessions.remove(&oldest) {
                retire(entry);
            }
        }
        match server_hello(&self.seed, &client_eph, sid) {
            Ok((reply_bytes, keys)) => {
                self.sessions.insert(
                    sid,
                    Entry {
                        session: Arc::new(Mutex::new(Session::server(sid, keys))),
                        dest: Dest::Idle,
                        write_closed: false,
                        last_seen: Instant::now(),
                    },
                );
                reply(&self.socket, q, addr, 0, Some(&reply_bytes));
            }
            Err(_) => no_data(&self.socket, q, &self.zone, addr),
        }
    }

    fn data(socket: &UdpSocket, q: Query, addr: SocketAddr, payload: &[u8], entry: &mut Entry) {
        entry.last_seen = Instant::now();
        let shared = Arc::clone(&entry.session);
        let mut session = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(up) = session.receive(payload, 0, 1) else {
            return;
        };
        if !session.has_dest()
            && let Some(dest) = session.take_dest()
        {
            let (tx, rx) = std::sync::mpsc::channel();
            thread::spawn(move || {
                let _ = tx.send(TcpStream::connect(&dest).ok());
            });
            entry.dest = Dest::Pending(rx);
        }
        let dialed = if let Dest::Pending(rx) = &entry.dest {
            match rx.try_recv() {
                Ok(Some(stream)) => Some(Ok(stream)),
                Ok(None) | Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err(())),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            }
        } else {
            None
        };
        match dialed {
            Some(Ok(stream)) => {
                session.opened_frame(0);
                if let Ok(reader) = stream.try_clone() {
                    let shared = Arc::clone(&shared);
                    thread::spawn(move || pump_read(shared, reader));
                }
                entry.dest = Dest::Ready(stream);
            }
            Some(Err(())) => {
                session.reset_stream(1);
                entry.dest = Dest::Failed;
            }
            None => {}
        }
        let ready = matches!(&entry.dest, Dest::Ready(_));
        let inbound = if ready {
            session.take_read()
        } else {
            Vec::new()
        };
        let fin = ready && session.peer_fin() && !entry.write_closed;
        if fin {
            entry.write_closed = true;
        }
        session.expire(Instant::now(), Duration::from_millis(800));
        let limit = if q.has_opt { q.edns.max(512) } else { 512 };
        let capacity = dns::capacity(&q, limit);
        let frames = capacity.saturating_sub(2 + super::TAG + 2);
        let backlog = if capacity > 2 + super::TAG {
            (session.pending_bytes() / (capacity - 2 - super::TAG)).min(255) as u8
        } else {
            0
        };
        let (_, wire) = session.build(&[0, backlog], frames, Instant::now(), up);
        drop(session);
        if let Dest::Ready(dest) = &mut entry.dest {
            if !inbound.is_empty() {
                let _ = dest.write_all(&inbound);
            }
            if fin {
                let _ = dest.shutdown(std::net::Shutdown::Write);
            }
        }
        reply(socket, &q, addr, 0, Some(&wire));
    }
}

fn retire(entry: Entry) {
    if let Dest::Ready(dest) = &entry.dest {
        let _ = dest.shutdown(std::net::Shutdown::Both);
    }
}

fn pump_read(shared: Arc<Mutex<Session>>, mut reader: TcpStream) {
    let mut buf = [0u8; 16384];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => match shared.lock() {
                Ok(mut session) => session.write(&buf[..n]),
                Err(_) => return,
            },
            Err(_) => break,
        }
    }
    if let Ok(mut session) = shared.lock() {
        session.finish();
    }
}

fn reply(socket: &UdpSocket, q: &Query, addr: SocketAddr, rcode: u8, payload: Option<&[u8]>) {
    let mut message = Vec::with_capacity(512);
    dns::append_answer(&mut message, q, rcode, payload);
    let _ = socket.send_to(&message, addr);
}

fn no_data(socket: &UdpSocket, q: &Query, zone: &Zone, addr: SocketAddr) {
    let mut message = Vec::with_capacity(256);
    dns::append_no_data(&mut message, q, zone);
    let _ = socket.send_to(&message, addr);
}

fn io_string(error: io::Error) -> String {
    error.to_string()
}
