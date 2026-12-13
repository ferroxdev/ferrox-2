//! The client role: handshake through a resolver, then one stream over the tunnel.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use x25519_dalek::StaticSecret;

use super::Res;
use super::crypto::{client_finish, public};
use super::dns::{self, Zone};
use super::session::Session;

const TIMEOUT: Duration = Duration::from_millis(800);

pub(crate) struct SoarClient {
    zone: Zone,
    resolver: SocketAddr,
    socket: UdpSocket,
    txn: u16,
    session: Session,
    recv: Vec<u8>,
}

impl SoarClient {
    pub(crate) fn connect(
        zone: &str,
        server_key: [u8; 32],
        resolver: SocketAddr,
        dest: &str,
    ) -> Res<Self> {
        let zone = Zone::parse(zone)?;
        let socket = UdpSocket::bind(("0.0.0.0", 0)).map_err(io_string)?;
        socket.set_read_timeout(Some(TIMEOUT)).map_err(io_string)?;
        let secret = StaticSecret::from(crate::psiphon_ssh::random::<32>());
        let mut hello = vec![0u8, 0];
        hello.extend_from_slice(public(&secret).as_bytes());
        let mut txn = 0u16;
        let reply = exchange(&socket, &zone, resolver, &mut txn, &hello, dns::TYPE_TXT)?
            .ok_or_else(|| "soar: no hello reply".to_owned())?;
        let (sid, keys) = client_finish(&server_key, &secret, &reply)?;
        let mut session = Session::client(sid, keys);
        session.begin(dest)?;
        let mut client = SoarClient {
            zone,
            resolver,
            socket,
            txn,
            session,
            recv: Vec::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(code) = client.session.opened {
                if code == 0 {
                    return Ok(client);
                }
                return Err(format!("soar: destination dial failed (code {code})"));
            }
            if let Some(error) = &client.session.reset {
                return Err(error.clone());
            }
            if Instant::now() > deadline {
                return Err("soar: connect timeout".to_owned());
            }
            client.drive_once()?;
        }
    }

    pub(crate) fn flush(&mut self, data: &[u8]) -> Res<()> {
        self.session.write(data);
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.session.pending_send() {
            if Instant::now() > deadline {
                return Err("soar: write timeout".to_owned());
            }
            self.drive_once()?;
        }
        Ok(())
    }

    pub(crate) fn read(&mut self, out: &mut [u8]) -> Res<usize> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if !self.recv.is_empty() {
                let n = out.len().min(self.recv.len());
                out[..n].copy_from_slice(&self.recv[..n]);
                self.recv.drain(..n);
                return Ok(n);
            }
            if self.session.eof() {
                return Ok(0);
            }
            if let Some(error) = &self.session.reset {
                return Err(error.clone());
            }
            if Instant::now() > deadline {
                return Err("soar: read timeout".to_owned());
            }
            self.drive_once()?;
            self.recv.extend(self.session.take_read());
        }
    }

    pub(crate) fn read_timeout(&mut self, out: &mut [u8], timeout: Duration) -> Res<usize> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.recv.is_empty() {
                let n = out.len().min(self.recv.len());
                out[..n].copy_from_slice(&self.recv[..n]);
                self.recv.drain(..n);
                return Ok(n);
            }
            if self.session.eof() {
                return Ok(0);
            }
            if let Some(error) = &self.session.reset {
                return Err(error.clone());
            }
            if Instant::now() >= deadline {
                return Ok(0);
            }
            self.drive_once()?;
            self.recv.extend(self.session.take_read());
        }
    }

    pub(crate) fn eof(&self) -> bool {
        self.session.eof()
    }

    pub(crate) fn close_write(&mut self) -> Res<()> {
        self.session.finish();
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.session.pending_send() {
            if Instant::now() > deadline {
                return Err("soar: write timeout".to_owned());
            }
            self.drive_once()?;
        }
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        let _ = self.close_write();
    }

    fn drive_once(&mut self) -> Res<bool> {
        let budget = self
            .zone
            .max_payload(253)
            .saturating_sub(4 + super::TAG + 1);
        let (pn, wire) = self.session.build(&[0], budget, Instant::now(), 0);
        match exchange(
            &self.socket,
            &self.zone,
            self.resolver,
            &mut self.txn,
            &wire,
            dns::TYPE_TXT,
        )? {
            Some(payload) if payload.len() > 2 + super::TAG => {
                if self.session.receive(&payload, pn, 2).is_some() {
                    self.session.ack_upstream(pn);
                    return Ok(true);
                }
                self.session.expire(Instant::now(), TIMEOUT);
                Ok(false)
            }
            _ => {
                self.session.expire(Instant::now(), TIMEOUT);
                Ok(false)
            }
        }
    }
}

fn exchange(
    socket: &UdpSocket,
    zone: &Zone,
    resolver: SocketAddr,
    txn: &mut u16,
    payload: &[u8],
    qtype: u16,
) -> Res<Option<Vec<u8>>> {
    *txn = txn.wrapping_add(1);
    let message = dns::append_query(*txn, payload, zone, qtype, 1232);
    for _ in 0..3 {
        socket.send_to(&message, resolver).map_err(io_string)?;
        let deadline = Instant::now() + TIMEOUT;
        let mut buf = [0u8; 4096];
        loop {
            if Instant::now() > deadline {
                break;
            }
            match socket.recv_from(&mut buf) {
                Ok((n, _)) => {
                    let Ok(answer) = dns::parse_answer(&buf[..n]) else {
                        continue;
                    };
                    if answer.txn != *txn {
                        continue;
                    }
                    if answer.truncated {
                        return Ok(None);
                    }
                    return Ok(if answer.has_txt {
                        Some(answer.txt)
                    } else {
                        None
                    });
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(error) => return Err(io_string(error)),
            }
        }
    }
    Ok(None)
}

fn io_string(error: io::Error) -> String {
    error.to_string()
}
