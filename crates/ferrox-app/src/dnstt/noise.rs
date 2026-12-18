//! Noise NK over KCP with two-byte length-prefixed transport messages.

#[cfg(test)]
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use snow::params::NoiseParams;
use snow::{Builder, TransportState};

use super::kcp::KcpConn;
use super::{ByteIo, Res};

const PROLOGUE: &[u8] = b"dnstt 2020-04-13";
const MAX_CHUNK: usize = 4096;
const MAX_MESSAGE: usize = 65535;

struct NoiseState {
    transport: TransportState,
    pending: Vec<u8>,
    pending_start: usize,
    pending_end: usize,
}

pub(crate) struct NoiseStream {
    io: Arc<dyn ByteIo>,
    state: Mutex<NoiseState>,
    read_buf: Mutex<Vec<u8>>,
    write_buf: Mutex<Vec<u8>>,
}

impl ByteIo for KcpConn {
    fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        while offset < buf.len() {
            let n = self.read_some(&mut buf[offset..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "kcp read zero",
                ));
            }
            offset += n;
        }
        Ok(())
    }

    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        self.write_all_data(buf)
    }

    fn close(&self) {
        KcpConn::close(self);
    }
}

impl ByteIo for NoiseStream {
    fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            {
                let mut state = self.state.lock().unwrap();
                let available = state.pending_end - state.pending_start;
                if available > 0 {
                    let take = available.min(buf.len() - filled);
                    let start = state.pending_start;
                    buf[filled..filled + take].copy_from_slice(&state.pending[start..start + take]);
                    filled += take;
                    state.pending_start += take;
                    if state.pending_start == state.pending_end {
                        state.pending_start = 0;
                        state.pending_end = 0;
                    }
                    continue;
                }
            }
            self.fill_pending()?;
        }
        Ok(())
    }

    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut frame = self.write_buf.lock().unwrap();
        let needed = 2 + MAX_CHUNK + 16;
        if frame.len() < needed {
            frame.resize(needed, 0);
        }
        for chunk in buf.chunks(MAX_CHUNK) {
            let n = {
                let mut state = self.state.lock().unwrap();
                state
                    .transport
                    .write_message(chunk, &mut frame[2..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            };
            let len = u16::try_from(n).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "noise message too long")
            })?;
            frame[..2].copy_from_slice(&len.to_be_bytes());
            self.io.write_all(&frame[..2 + n])?;
        }
        Ok(())
    }

    fn close(&self) {
        self.io.close();
    }
}

impl NoiseStream {
    fn fill_pending(&self) -> io::Result<()> {
        let mut cipher = self.read_buf.lock().unwrap();
        let mut len = [0u8; 2];
        self.io.read_exact(&mut len)?;
        let length = usize::from(u16::from_be_bytes(len));
        if length > MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "noise message too long",
            ));
        }
        if cipher.len() < length {
            cipher.resize(length, 0);
        }
        self.io.read_exact(&mut cipher[..length])?;
        let mut state = self.state.lock().unwrap();
        if state.pending.len() < length {
            state.pending.resize(length, 0);
        }
        let NoiseState {
            transport, pending, ..
        } = &mut *state;
        let n = transport
            .read_message(&cipher[..length], &mut pending[..length])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        state.pending_start = 0;
        state.pending_end = n;
        Ok(())
    }
}

fn read_framed(io: &dyn ByteIo) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    io.read_exact(&mut len)?;
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
    io.read_exact(&mut msg)?;
    Ok(msg)
}

fn write_framed(io: &dyn ByteIo, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "handshake message too long"))?;
    let mut frame = Vec::with_capacity(msg.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(msg);
    io.write_all(&frame)
}

fn params() -> io::Result<NoiseParams> {
    "Noise_NK_25519_ChaChaPoly_BLAKE2s"
        .parse()
        .map_err(|e: snow::Error| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn noise_err(error: snow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(crate) fn client_handshake(
    conn: Arc<KcpConn>,
    pubkey: [u8; 32],
) -> io::Result<Arc<NoiseStream>> {
    let io: Arc<dyn ByteIo> = conn;
    client_handshake_io(io, &pubkey, None)
}

fn client_handshake_io(
    io: Arc<dyn ByteIo>,
    pubkey: &[u8; 32],
    fixed_ephemeral: Option<&[u8; 32]>,
) -> io::Result<Arc<NoiseStream>> {
    let params = params()?;
    let mut builder = Builder::new(params).prologue(PROLOGUE).map_err(noise_err)?;
    if let Some(ephemeral) = fixed_ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    let mut handshake = builder
        .remote_public_key(pubkey)
        .map_err(noise_err)?
        .build_initiator()
        .map_err(noise_err)?;
    let mut msg = vec![0u8; 1024];
    let n = handshake.write_message(&[], &mut msg).map_err(noise_err)?;
    write_framed(io.as_ref(), &msg[..n])?;
    let msg = read_framed(io.as_ref())?;
    let mut payload = vec![0u8; msg.len()];
    let n = handshake
        .read_message(&msg, &mut payload)
        .map_err(noise_err)?;
    if n != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected server payload",
        ));
    }
    let transport = handshake.into_transport_mode().map_err(noise_err)?;
    Ok(Arc::new(NoiseStream {
        io,
        state: Mutex::new(NoiseState {
            transport,
            pending: Vec::new(),
            pending_start: 0,
            pending_end: 0,
        }),
        read_buf: Mutex::new(Vec::new()),
        write_buf: Mutex::new(Vec::new()),
    }))
}

pub(crate) fn server_handshake(
    conn: Arc<KcpConn>,
    privkey: [u8; 32],
) -> io::Result<Arc<NoiseStream>> {
    let io: Arc<dyn ByteIo> = conn;
    server_handshake_io(io, &privkey, None)
}

fn server_handshake_io(
    io: Arc<dyn ByteIo>,
    privkey: &[u8; 32],
    fixed_ephemeral: Option<&[u8; 32]>,
) -> io::Result<Arc<NoiseStream>> {
    let params = params()?;
    let mut builder = Builder::new(params).prologue(PROLOGUE).map_err(noise_err)?;
    if let Some(ephemeral) = fixed_ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    let mut handshake = builder
        .local_private_key(privkey)
        .map_err(noise_err)?
        .build_responder()
        .map_err(noise_err)?;
    let msg = read_framed(io.as_ref())?;
    let mut payload = vec![0u8; msg.len()];
    let n = handshake
        .read_message(&msg, &mut payload)
        .map_err(noise_err)?;
    if n != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected client payload",
        ));
    }
    let mut msg = vec![0u8; 1024];
    let n = handshake.write_message(&[], &mut msg).map_err(noise_err)?;
    write_framed(io.as_ref(), &msg[..n])?;
    let transport = handshake.into_transport_mode().map_err(noise_err)?;
    Ok(Arc::new(NoiseStream {
        io,
        state: Mutex::new(NoiseState {
            transport,
            pending: Vec::new(),
            pending_start: 0,
            pending_end: 0,
        }),
        read_buf: Mutex::new(Vec::new()),
        write_buf: Mutex::new(Vec::new()),
    }))
}

pub(crate) fn parse_key(hex: &str) -> Res<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err("key must be 64 hex characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        let hi = nibble(pair[0]).ok_or("key is not hex")?;
        let lo = nibble(pair[1]).ok_or("key is not hex")?;
        *slot = hi << 4 | lo;
    }
    Ok(out)
}

pub(crate) fn public_key(privkey: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*privkey);
    *x25519_dalek::PublicKey::from(&secret).as_bytes()
}

#[cfg(test)]
pub(crate) fn test_handshake_pair(
    privkey: &[u8; 32],
    client_ephemeral: &[u8; 32],
    server_ephemeral: &[u8; 32],
) -> (Arc<NoiseStream>, Arc<NoiseStream>) {
    struct Pipe {
        incoming: Mutex<VecDeque<u8>>,
        cv: std::sync::Condvar,
        closed: std::sync::atomic::AtomicBool,
    }
    impl ByteIo for Pipe {
        fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
            let mut offset = 0;
            let mut guard = self.incoming.lock().unwrap();
            while offset < buf.len() {
                while guard.is_empty() {
                    if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                    }
                    guard = self.cv.wait(guard).unwrap();
                }
                let byte = guard.pop_front().unwrap();
                buf[offset] = byte;
                offset += 1;
            }
            Ok(())
        }
        fn write_all(&self, _buf: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn close(&self) {}
    }
    struct Wire {
        a_to_b: Arc<Pipe>,
        b_to_a: Arc<Pipe>,
    }
    struct End {
        incoming: Arc<Pipe>,
        outgoing: Arc<Pipe>,
    }
    impl ByteIo for End {
        fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
            self.incoming.read_exact(buf)
        }
        fn write_all(&self, buf: &[u8]) -> io::Result<()> {
            let mut guard = self.outgoing.incoming.lock().unwrap();
            guard.extend(buf.iter().copied());
            self.outgoing.cv.notify_all();
            Ok(())
        }
        fn close(&self) {
            self.outgoing
                .closed
                .store(true, std::sync::atomic::Ordering::Release);
            self.outgoing.cv.notify_all();
        }
    }
    let a_to_b = Arc::new(Pipe {
        incoming: Mutex::new(VecDeque::new()),
        cv: std::sync::Condvar::new(),
        closed: std::sync::atomic::AtomicBool::new(false),
    });
    let b_to_a = Arc::new(Pipe {
        incoming: Mutex::new(VecDeque::new()),
        cv: std::sync::Condvar::new(),
        closed: std::sync::atomic::AtomicBool::new(false),
    });
    let client_io: Arc<dyn ByteIo> = Arc::new(End {
        incoming: Arc::clone(&b_to_a),
        outgoing: Arc::clone(&a_to_b),
    });
    let server_io: Arc<dyn ByteIo> = Arc::new(End {
        incoming: Arc::clone(&a_to_b),
        outgoing: Arc::clone(&b_to_a),
    });
    let _ = Wire { a_to_b, b_to_a };
    let server_key = *privkey;
    let server_eph = *server_ephemeral;
    let server_thread = std::thread::spawn(move || {
        server_handshake_io(server_io, &server_key, Some(&server_eph)).unwrap()
    });
    let client =
        client_handshake_io(client_io, &public_key(privkey), Some(client_ephemeral)).unwrap();
    let server = server_thread.join().unwrap();
    (client, server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_nk_kat_transport() {
        let mut privkey = [0u8; 32];
        for (i, byte) in privkey.iter_mut().enumerate() {
            *byte = 0x10 + i as u8;
        }
        assert_eq!(
            hex(&public_key(&privkey)),
            "d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66"
        );
        let mut client_ephemeral = [0u8; 32];
        let mut server_ephemeral = [0u8; 32];
        for i in 0..32 {
            client_ephemeral[i] = 0x40 + i as u8;
            server_ephemeral[i] = 0x60 + i as u8;
        }
        let (client, server) = test_handshake_pair(&privkey, &client_ephemeral, &server_ephemeral);
        client.write_all(b"dnstt client transport").unwrap();
        let mut got = vec![0u8; 22];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"dnstt client transport");
        server.write_all(b"dnstt server transport").unwrap();
        let mut got = vec![0u8; 22];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"dnstt server transport");
    }

    #[test]
    fn the_transport_reuses_its_message_and_frame_buffers() {
        let privkey = [0x11u8; 32];
        let mut client_ephemeral = [0u8; 32];
        let mut server_ephemeral = [0u8; 32];
        for i in 0..32 {
            client_ephemeral[i] = 0x40 + i as u8;
            server_ephemeral[i] = 0x60 + i as u8;
        }
        let (client, server) = test_handshake_pair(&privkey, &client_ephemeral, &server_ephemeral);
        client.write_all(b"first").unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"first");
        server.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
        let write_ptr = client.write_buf.lock().unwrap().as_ptr();
        let write_cap = client.write_buf.lock().unwrap().capacity();
        let read_ptr = server.read_buf.lock().unwrap().as_ptr();
        let read_cap = server.read_buf.lock().unwrap().capacity();
        let pending_ptr = server.state.lock().unwrap().pending.as_ptr();
        let pending_cap = server.state.lock().unwrap().pending.capacity();
        let server_write_ptr = server.write_buf.lock().unwrap().as_ptr();
        let server_write_cap = server.write_buf.lock().unwrap().capacity();
        let client_read_ptr = client.read_buf.lock().unwrap().as_ptr();
        let client_read_cap = client.read_buf.lock().unwrap().capacity();
        let client_pending_ptr = client.state.lock().unwrap().pending.as_ptr();
        let client_pending_cap = client.state.lock().unwrap().pending.capacity();
        client.write_all(b"other").unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"other");
        server.write_all(b"world").unwrap();
        let mut got = [0u8; 5];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"world");
        assert!(std::ptr::eq(
            client.write_buf.lock().unwrap().as_ptr(),
            write_ptr
        ));
        assert_eq!(client.write_buf.lock().unwrap().capacity(), write_cap);
        assert!(std::ptr::eq(
            server.read_buf.lock().unwrap().as_ptr(),
            read_ptr
        ));
        assert_eq!(server.read_buf.lock().unwrap().capacity(), read_cap);
        assert!(std::ptr::eq(
            server.state.lock().unwrap().pending.as_ptr(),
            pending_ptr
        ));
        assert_eq!(server.state.lock().unwrap().pending.capacity(), pending_cap);
        assert!(std::ptr::eq(
            server.write_buf.lock().unwrap().as_ptr(),
            server_write_ptr
        ));
        assert_eq!(
            server.write_buf.lock().unwrap().capacity(),
            server_write_cap
        );
        assert!(std::ptr::eq(
            client.read_buf.lock().unwrap().as_ptr(),
            client_read_ptr
        ));
        assert_eq!(client.read_buf.lock().unwrap().capacity(), client_read_cap);
        assert!(std::ptr::eq(
            client.state.lock().unwrap().pending.as_ptr(),
            client_pending_ptr
        ));
        assert_eq!(
            client.state.lock().unwrap().pending.capacity(),
            client_pending_cap
        );
    }

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[allow(dead_code)]
    fn _read_write_object_safe(stream: &dyn ByteIo) {
        let mut b = [0u8; 1];
        let _ = stream.read_exact(&mut b);
        let _ = stream.write_all(&b);
    }
}
