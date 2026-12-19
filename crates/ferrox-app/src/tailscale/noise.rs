#![allow(dead_code)]

use std::io::{self, Read, Write};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

use crate::proxy::{Accepted, FrameWrite, Settle};

use super::keys::KeyPair;

const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"Tailscale Control Protocol v130";
const MSG_INITIATION: u8 = 0x01;
const MSG_ERROR: u8 = 0x03;
const MSG_RECORD: u8 = 0x04;
const RECORD_HEADER: usize = 3;
const TAG: usize = 16;
const MAX_RECORD_WIRE: usize = 4096;
const MAX_RECORD_PAYLOAD: usize = MAX_RECORD_WIRE - RECORD_HEADER - TAG;
const INITIATION_PAYLOAD: usize = 96;
const RESPONSE_PAYLOAD: usize = 48;

pub(crate) struct Initiator {
    state: snow::HandshakeState,
}

impl Initiator {
    pub(crate) fn new(
        local: &KeyPair,
        remote_public: &[u8; 32],
        capability: u16,
    ) -> Result<(Self, Vec<u8>), String> {
        let params = NOISE_PARAMS
            .parse()
            .map_err(|_| "tailscale: invalid noise parameters".to_owned())?;
        let mut state = snow::Builder::new(params)
            .local_private_key(&local.private)
            .and_then(|builder| builder.remote_public_key(remote_public))
            .and_then(|builder| builder.prologue(PROLOGUE))
            .and_then(snow::Builder::build_initiator)
            .map_err(|error| format!("tailscale: noise initiator: {error}"))?;
        let mut message = [0u8; INITIATION_PAYLOAD];
        let written = state
            .write_message(&[], &mut message)
            .map_err(|error| format!("tailscale: noise message one: {error}"))?;
        if written != INITIATION_PAYLOAD {
            return Err("tailscale: unexpected noise initiation length".to_owned());
        }
        let mut initiation = Vec::with_capacity(2 + RECORD_HEADER + INITIATION_PAYLOAD);
        initiation.extend_from_slice(&capability.to_be_bytes());
        initiation.push(MSG_INITIATION);
        initiation.extend_from_slice(&(INITIATION_PAYLOAD as u16).to_be_bytes());
        initiation.extend_from_slice(&message);
        Ok((Self { state }, initiation))
    }

    pub(crate) fn finish(mut self, response: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
        if response.len() != RESPONSE_PAYLOAD {
            return Err("tailscale: unexpected noise response".to_owned());
        }
        let mut payload = [0u8; 0];
        self.state
            .read_message(response, &mut payload)
            .map_err(|error| format!("tailscale: noise handshake: {error}"))?;
        if !self.state.is_handshake_finished() {
            return Err("tailscale: noise handshake is incomplete".to_owned());
        }
        let (send, receive) = self.state.dangerously_get_raw_split();
        Ok((send, receive))
    }
}

fn cipher_key(key: &[u8; 32]) -> Result<LessSafeKey, String> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| "tailscale: invalid noise key".to_owned())?;
    Ok(LessSafeKey::new(unbound))
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn timeout_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "tailscale control: read is waiting for a record",
    )
}

pub(crate) struct NoiseReader<R> {
    inner: R,
    key: LessSafeKey,
    record: Vec<u8>,
    need: usize,
    plain: Vec<u8>,
    at: usize,
    counter: u64,
    eof: bool,
}

impl<R: Read> NoiseReader<R> {
    pub(crate) fn new(inner: R, key: &[u8; 32]) -> Result<Self, String> {
        Ok(Self {
            inner,
            key: cipher_key(key)?,
            record: Vec::new(),
            need: 0,
            plain: Vec::new(),
            at: 0,
            counter: 0,
            eof: false,
        })
    }

    pub(crate) fn push_front(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut joined = Vec::with_capacity(bytes.len() + self.plain.len() - self.at);
        joined.extend_from_slice(bytes);
        if self.at < self.plain.len() {
            joined.extend_from_slice(&self.plain[self.at..]);
        }
        self.plain = joined;
        self.at = 0;
    }

    fn take_plain(&mut self, out: &mut [u8]) -> usize {
        let available = self.plain.len() - self.at;
        let count = available.min(out.len());
        out[..count].copy_from_slice(&self.plain[self.at..self.at + count]);
        self.at += count;
        if self.at == self.plain.len() {
            self.plain.clear();
            self.at = 0;
        }
        count
    }

    fn fill(&mut self, want: usize) -> io::Result<()> {
        let old = self.record.len();
        self.record.resize(want, 0);
        let result = self.inner.read(&mut self.record[old..want]);
        match result {
            Ok(0) => {
                self.record.truncate(old);
                if old == 0 {
                    self.eof = true;
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tailscale control: eof",
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tailscale control: truncated record",
                    ))
                }
            }
            Ok(count) => {
                self.record.truncate(old + count);
                Ok(())
            }
            Err(error) => {
                self.record.truncate(old);
                Err(error)
            }
        }
    }

    fn decrypt_record(&mut self, total: usize) -> io::Result<()> {
        let nonce = Nonce::assume_unique_for_key(nonce_bytes(self.counter));
        let rec = &mut self.record;
        let key = &self.key;
        let plain = key
            .open_in_place(nonce, Aad::empty(), &mut rec[RECORD_HEADER..total])
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "tailscale control: bad record")
            })?;
        self.plain.clear();
        self.at = 0;
        self.plain.extend_from_slice(plain);
        self.counter = self.counter.wrapping_add(1);
        self.record.clear();
        self.need = 0;
        Ok(())
    }
}

impl<R: Read> Read for NoiseReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.at < self.plain.len() {
            return Ok(self.take_plain(out));
        }
        if self.eof {
            return Ok(0);
        }
        loop {
            let want = if self.need == 0 {
                RECORD_HEADER
            } else {
                self.need
            };
            if self.record.len() < want {
                if let Err(error) = self.fill(want) {
                    if error.kind() == io::ErrorKind::UnexpectedEof && self.eof {
                        return Ok(0);
                    }
                    return Err(error);
                }
                if self.record.len() < want {
                    continue;
                }
            }
            if self.need == 0 {
                let kind = self.record[0];
                let len = usize::from(u16::from_be_bytes([self.record[1], self.record[2]]));
                match kind {
                    MSG_RECORD => {
                        if len < TAG || len > MAX_RECORD_WIRE - RECORD_HEADER {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "tailscale control: invalid record length",
                            ));
                        }
                        self.need = RECORD_HEADER + len;
                    }
                    MSG_ERROR => self.need = RECORD_HEADER + len,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "tailscale control: unknown message type",
                        ));
                    }
                }
                if self.record.len() < self.need {
                    continue;
                }
            }
            if self.record[0] == MSG_ERROR {
                let message =
                    String::from_utf8_lossy(&self.record[RECORD_HEADER..self.need]).into_owned();
                self.record.clear();
                self.need = 0;
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, message));
            }
            let total = self.need;
            self.decrypt_record(total)?;
            if self.at < self.plain.len() {
                return Ok(self.take_plain(out));
            }
        }
    }
}

pub(crate) struct NoiseWriter<W: FrameWrite> {
    inner: W,
    key: LessSafeKey,
    out: Vec<u8>,
    counter: u64,
}

impl<W: FrameWrite> NoiseWriter<W> {
    pub(crate) fn new(inner: W, key: &[u8; 32]) -> Result<Self, String> {
        Ok(Self {
            inner,
            key: cipher_key(key)?,
            out: Vec::new(),
            counter: 0,
        })
    }

    fn encrypt(&mut self, parts: &[&[u8]]) -> Option<u64> {
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        let mut counter = self.counter;
        for part in parts {
            let mut left = *part;
            while !left.is_empty() {
                let take = left.len().min(MAX_RECORD_PAYLOAD);
                let start = out.len();
                out.resize(start + RECORD_HEADER + take + TAG, 0);
                out[start] = MSG_RECORD;
                let len = u16::try_from(take + TAG).ok()?;
                out[start + 1..start + 3].copy_from_slice(&len.to_be_bytes());
                out[start + 3..start + 3 + take].copy_from_slice(&left[..take]);
                let nonce = Nonce::assume_unique_for_key(nonce_bytes(counter));
                let tag = self
                    .key
                    .seal_in_place_separate_tag(
                        nonce,
                        Aad::empty(),
                        &mut out[start + 3..start + 3 + take],
                    )
                    .ok()?;
                out[start + 3 + take..start + 3 + take + TAG].copy_from_slice(tag.as_ref());
                counter = counter.wrapping_add(1);
                left = &left[take..];
            }
        }
        self.out = out;
        Some(counter)
    }
}

impl<W: FrameWrite> Write for NoiseWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if <Self as FrameWrite>::write_slices(self, &[buf]) {
            Ok(buf.len())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tailscale control: record write failed",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: FrameWrite> FrameWrite for NoiseWriter<W> {
    fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
        let Some(next) = self.encrypt(parts) else {
            return false;
        };
        let ok = self.out.is_empty() || self.inner.write_slices(&[self.out.as_slice()]);
        self.out.clear();
        if ok {
            self.counter = next;
        }
        ok
    }

    fn ready_is_partial(&self) -> bool {
        false
    }

    fn offer_slices(&mut self, parts: &[&[u8]]) -> Accepted {
        let Some(next) = self.encrypt(parts) else {
            return Accepted::Lost;
        };
        if self.out.is_empty() {
            self.counter = next;
            return Accepted::All;
        }
        let accepted = self.inner.offer_slices(&[self.out.as_slice()]);
        if matches!(accepted, Accepted::All) {
            self.counter = next;
        }
        self.out.clear();
        accepted
    }

    fn room(&self) -> u64 {
        self.inner.room()
    }

    fn wait_room(&self, turn: std::time::Duration) {
        self.inner.wait_room(turn);
    }

    fn settle(&mut self) -> Settle {
        self.inner.settle()
    }

    fn arm_write(&mut self, timeout: std::time::Duration) {
        self.inner.arm_write(timeout);
    }

    fn clear_write_timeout(&mut self) {
        self.inner.clear_write_timeout();
    }

    fn shutdown_both(&mut self) {
        self.inner.shutdown_both();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Ok(mut bytes) = self.0.lock() {
                bytes.extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl FrameWrite for Capture {
        fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
            for part in parts {
                if self.write(part).is_err() {
                    return false;
                }
            }
            true
        }
    }

    #[test]
    fn records_round_trip_and_resume_after_partial() {
        let tx = [7u8; 32];
        let wire = Arc::new(Mutex::new(Vec::new()));
        let mut writer = NoiseWriter::new(Capture(Arc::clone(&wire)), &tx).unwrap();
        let mut payload = vec![0u8; MAX_RECORD_PAYLOAD * 2 + 17];
        for (at, byte) in payload.iter_mut().enumerate() {
            *byte = (at % 251) as u8;
        }
        writer.write_all(&payload).unwrap();
        let bytes = wire.lock().unwrap().clone();
        let mut reader = NoiseReader::new(&bytes[..], &tx).unwrap();
        reader.push_front(b"HEAD");
        let mut got = vec![0u8; 4];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"HEAD");
        let mut decoded = Vec::new();
        let mut chunk = [0u8; 61];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => decoded.extend_from_slice(&chunk[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("{error}"),
            }
        }
        assert_eq!(decoded, payload);
    }
}
