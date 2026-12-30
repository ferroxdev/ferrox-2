//! Hysteria version 1 framing: the bytes around the QUIC streams and datagrams — a binary control stream carries the version, rates and credential; every TCP flow is one bidirectional stream opening with a `udp` flag and a `host:port`; and the UDP lane rides QUIC datagrams each carrying a session id, an address and fragment metadata.

use crate::hysteria::RequestError;

/// The version byte that opens the control stream; a peer naming any other refuses the connection.
pub const PROTOCOL_VERSION: u8 = 3;

/// The ALPN every Hysteria v1 connection names.
pub const ALPN: &[u8] = b"hysteria";

/// The largest credential a hello may carry: the length field's own ceiling.
pub const MAX_AUTH: usize = u16::MAX as usize;

/// The largest address a request or datagram may name: the length field's own ceiling.
pub const MAX_ADDRESS: usize = u16::MAX as usize;

/// The largest UDP payload one datagram may carry.
pub const MAX_UDP_PAYLOAD: usize = 65535;

/// Bytes of random salt in front of every xplus-obfuscated datagram.
pub const XPLUS_SALT: usize = 16;

/// The SHA-256 keystream block, tiled cyclically over a payload.
const XPLUS_KEY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello<'a> {
    pub send_bps: u64,
    pub recv_bps: u64,
    pub auth: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHello<'a> {
    pub ok: bool,
    pub send_bps: u64,
    pub recv_bps: u64,
    pub message: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientRequest<'a> {
    pub udp: bool,
    pub host: &'a str,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerResponse<'a> {
    pub ok: bool,
    pub udp_session_id: u32,
    pub message: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpMessage<'a> {
    pub session: u32,
    pub host: &'a str,
    pub port: u16,
    pub packet: u16,
    pub frag: u8,
    pub frags: u8,
    pub payload: &'a [u8],
}

impl UdpMessage<'_> {
    #[must_use]
    pub fn header_len(&self) -> usize {
        14 + self.host.len()
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        !self.host.is_empty()
            && self.host.len() <= MAX_ADDRESS
            && self.payload.len() <= MAX_UDP_PAYLOAD
            && self.frags != 0
            && self.frag < self.frags
            && (self.frags == 1 || self.packet != 0)
    }
}

fn take<'a>(packet: &'a [u8], at: &mut usize, len: usize) -> Result<&'a [u8], RequestError> {
    let end = at.checked_add(len).ok_or(RequestError::Invalid)?;
    let bytes = packet.get(*at..end).ok_or(RequestError::Incomplete)?;
    *at = end;
    Ok(bytes)
}

fn take_u8(packet: &[u8], at: &mut usize) -> Result<u8, RequestError> {
    Ok(take(packet, at, 1)?[0])
}

fn take_u16(packet: &[u8], at: &mut usize) -> Result<u16, RequestError> {
    let bytes = take(packet, at, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take_u32(packet: &[u8], at: &mut usize) -> Result<u32, RequestError> {
    let bytes = take(packet, at, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_u64(packet: &[u8], at: &mut usize) -> Result<u64, RequestError> {
    let bytes = take(packet, at, 8)?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

pub fn encode_client_hello(hello: &ClientHello<'_>, out: &mut Vec<u8>) -> Result<(), RequestError> {
    let auth_len = u16::try_from(hello.auth.len()).map_err(|_| RequestError::Invalid)?;
    let start = out.len();
    out.reserve(19 + hello.auth.len());
    // SAFETY: reserve made room for the nineteen-byte head and the credential.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(PROTOCOL_VERSION);
        dst.add(1)
            .cast::<[u8; 8]>()
            .write_unaligned(hello.send_bps.to_be_bytes());
        dst.add(9)
            .cast::<[u8; 8]>()
            .write_unaligned(hello.recv_bps.to_be_bytes());
        dst.add(17)
            .cast::<[u8; 2]>()
            .write_unaligned(auth_len.to_be_bytes());
        std::ptr::copy_nonoverlapping(hello.auth.as_ptr(), dst.add(19), hello.auth.len());
        out.set_len(start + 19 + hello.auth.len());
    }
    Ok(())
}

/// Read the version byte, the rates and the credential; `used` is the bytes consumed, so a caller can hand the rest of the stream to the flow that follows.
pub fn decode_client_hello(packet: &[u8]) -> Result<(ClientHello<'_>, usize), RequestError> {
    let mut at = 0usize;
    let version = take_u8(packet, &mut at)?;
    if version != PROTOCOL_VERSION {
        return Err(RequestError::Invalid);
    }
    let send_bps = take_u64(packet, &mut at)?;
    let recv_bps = take_u64(packet, &mut at)?;
    if send_bps == 0 || recv_bps == 0 {
        return Err(RequestError::Invalid);
    }
    let auth_len = usize::from(take_u16(packet, &mut at)?);
    if auth_len > MAX_AUTH {
        return Err(RequestError::Invalid);
    }
    let auth = take(packet, &mut at, auth_len)?;
    Ok((
        ClientHello {
            send_bps,
            recv_bps,
            auth,
        },
        at,
    ))
}

pub fn encode_server_hello(hello: &ServerHello<'_>, out: &mut Vec<u8>) -> Result<(), RequestError> {
    let message_len = u16::try_from(hello.message.len()).map_err(|_| RequestError::Invalid)?;
    let start = out.len();
    out.reserve(19 + hello.message.len());
    // SAFETY: reserve made room for the nineteen-byte head and the message.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(u8::from(hello.ok));
        dst.add(1)
            .cast::<[u8; 8]>()
            .write_unaligned(hello.send_bps.to_be_bytes());
        dst.add(9)
            .cast::<[u8; 8]>()
            .write_unaligned(hello.recv_bps.to_be_bytes());
        dst.add(17)
            .cast::<[u8; 2]>()
            .write_unaligned(message_len.to_be_bytes());
        std::ptr::copy_nonoverlapping(hello.message.as_ptr(), dst.add(19), hello.message.len());
        out.set_len(start + 19 + hello.message.len());
    }
    Ok(())
}

pub fn decode_server_hello(packet: &[u8]) -> Result<(ServerHello<'_>, usize), RequestError> {
    let mut at = 0usize;
    let ok = take_u8(packet, &mut at)? != 0;
    let send_bps = take_u64(packet, &mut at)?;
    let recv_bps = take_u64(packet, &mut at)?;
    let message_len = usize::from(take_u16(packet, &mut at)?);
    if message_len > MAX_AUTH {
        return Err(RequestError::Invalid);
    }
    let message = take(packet, &mut at, message_len)?;
    Ok((
        ServerHello {
            ok,
            send_bps,
            recv_bps,
            message,
        },
        at,
    ))
}

pub fn encode_client_request(
    request: &ClientRequest<'_>,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let host_len = u16::try_from(request.host.len()).map_err(|_| RequestError::Invalid)?;
    let total = 5 + request.host.len() + payload.len();
    let start = out.len();
    out.reserve(total);
    // SAFETY: reserve made room for the flag, host length, host, port and payload.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(u8::from(request.udp));
        dst.add(1)
            .cast::<[u8; 2]>()
            .write_unaligned(host_len.to_be_bytes());
        std::ptr::copy_nonoverlapping(request.host.as_ptr(), dst.add(3), request.host.len());
        dst.add(3 + request.host.len())
            .cast::<[u8; 2]>()
            .write_unaligned(request.port.to_be_bytes());
        std::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            dst.add(5 + request.host.len()),
            payload.len(),
        );
        out.set_len(start + total);
    }
    Ok(())
}

/// Read a request and report how many bytes it took; the stream payload follows it untouched.
pub fn decode_client_request(packet: &[u8]) -> Result<(ClientRequest<'_>, usize), RequestError> {
    let mut at = 0usize;
    let udp = take_u8(packet, &mut at)? != 0;
    let host_len = usize::from(take_u16(packet, &mut at)?);
    if host_len > MAX_ADDRESS {
        return Err(RequestError::Invalid);
    }
    let raw = take(packet, &mut at, host_len)?;
    let host = std::str::from_utf8(raw).map_err(|_| RequestError::Invalid)?;
    let port = take_u16(packet, &mut at)?;
    if !udp && host.is_empty() {
        return Err(RequestError::Invalid);
    }
    Ok((ClientRequest { udp, host, port }, at))
}

pub fn encode_server_response(
    response: &ServerResponse<'_>,
    out: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let message_len = u16::try_from(response.message.len()).map_err(|_| RequestError::Invalid)?;
    let start = out.len();
    out.reserve(7 + response.message.len());
    // SAFETY: reserve made room for the seven-byte head and the message.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.write(u8::from(response.ok));
        dst.add(1)
            .cast::<[u8; 4]>()
            .write_unaligned(response.udp_session_id.to_be_bytes());
        dst.add(5)
            .cast::<[u8; 2]>()
            .write_unaligned(message_len.to_be_bytes());
        std::ptr::copy_nonoverlapping(
            response.message.as_ptr(),
            dst.add(7),
            response.message.len(),
        );
        out.set_len(start + 7 + response.message.len());
    }
    Ok(())
}

pub fn decode_server_response(packet: &[u8]) -> Result<(ServerResponse<'_>, usize), RequestError> {
    let mut at = 0usize;
    let ok = take_u8(packet, &mut at)? != 0;
    let udp_session_id = take_u32(packet, &mut at)?;
    let message_len = usize::from(take_u16(packet, &mut at)?);
    if message_len > MAX_AUTH {
        return Err(RequestError::Invalid);
    }
    let message = take(packet, &mut at, message_len)?;
    Ok((
        ServerResponse {
            ok,
            udp_session_id,
            message,
        },
        at,
    ))
}

pub fn encode_udp(message: &UdpMessage<'_>, out: &mut Vec<u8>) -> Result<(), RequestError> {
    if !message.validate() {
        return Err(RequestError::Invalid);
    }
    encode_udp_unchecked(message, out);
    Ok(())
}

/// The bytes `encode_udp` writes, without the validation [`encode_udp`] made first. A caller that
/// already validated its whole message once — the relay's [`fragments_udp`], whose every fragment
/// shares the whole's host and slices its payload — must not pay the same check per fragment.
pub fn encode_udp_unchecked(message: &UdpMessage<'_>, out: &mut Vec<u8>) {
    let start = out.len();
    out.reserve(message.header_len() + message.payload.len());
    let head = u64::from(message.session) << 32 | u64::from(message.host.len() as u16) << 16;
    let tail = u64::from(message.port) << 48
        | u64::from(message.packet) << 32
        | u64::from(message.frag) << 24
        | u64::from(message.frags) << 16
        | u64::from(message.payload.len() as u16);
    let total = message.header_len() + message.payload.len();
    // SAFETY: reserve made room for the fourteen-byte head, the host and the payload; the overlapping eight-byte head word stays inside the head and is trimmed by the host or tail.
    unsafe {
        let dst = out.as_mut_ptr().add(start);
        dst.cast::<[u8; 8]>().write_unaligned(head.to_be_bytes());
        std::ptr::copy_nonoverlapping(message.host.as_ptr(), dst.add(6), message.host.len());
        dst.add(6 + message.host.len())
            .cast::<[u8; 8]>()
            .write_unaligned(tail.to_be_bytes());
        std::ptr::copy_nonoverlapping(
            message.payload.as_ptr(),
            dst.add(14 + message.host.len()),
            message.payload.len(),
        );
        out.set_len(start + total);
    }
}

pub fn decode_udp(packet: &[u8]) -> Result<UdpMessage<'_>, RequestError> {
    // The six-byte front, the host and the eight-byte tail are three slices, so a datagram costs three length checks instead of one per field.
    let front = packet.get(..6).ok_or(RequestError::Incomplete)?;
    let session = u32::from_be_bytes([front[0], front[1], front[2], front[3]]);
    let host_len = usize::from(u16::from_be_bytes([front[4], front[5]]));
    if host_len > MAX_ADDRESS {
        return Err(RequestError::Invalid);
    }
    let rest = packet.get(6..).ok_or(RequestError::Incomplete)?;
    let raw = rest.get(..host_len).ok_or(RequestError::Incomplete)?;
    let host = std::str::from_utf8(raw).map_err(|_| RequestError::Invalid)?;
    let tail = rest
        .get(host_len..host_len + 8)
        .ok_or(RequestError::Incomplete)?;
    let port = u16::from_be_bytes([tail[0], tail[1]]);
    let packet_id = u16::from_be_bytes([tail[2], tail[3]]);
    let frag = tail[4];
    let frags = tail[5];
    let data_len = usize::from(u16::from_be_bytes([tail[6], tail[7]]));
    let payload = rest
        .get(host_len + 8..host_len + 8 + data_len)
        .ok_or(RequestError::Incomplete)?;
    if host_len + 8 + data_len != rest.len() {
        return Err(RequestError::Invalid);
    }
    let message = UdpMessage {
        session,
        host,
        port,
        packet: packet_id,
        frag,
        frags,
        payload,
    };
    if !message.validate() {
        return Err(RequestError::Invalid);
    }
    Ok(message)
}

/// One message's fragments, walked in order without a list: every payload chunk borrows the message's own bytes.
#[derive(Debug)]
pub struct Fragments<'a> {
    message: UdpMessage<'a>,
    chunks: core::slice::Chunks<'a, u8>,
    next: u8,
    total: u8,
    empty: bool,
}

impl<'a> Iterator for Fragments<'a> {
    type Item = UdpMessage<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.empty {
            self.empty = false;
            return Some(UdpMessage {
                frag: 0,
                frags: 1,
                payload: &[],
                ..self.message
            });
        }
        let payload = self.chunks.next()?;
        let message = UdpMessage {
            frag: self.next,
            frags: self.total,
            payload,
            ..self.message
        };
        self.next += 1;
        Some(message)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.empty {
            (1, Some(1))
        } else {
            self.chunks.size_hint()
        }
    }
}

pub fn fragments_udp<'a>(
    message: &UdpMessage<'a>,
    max: usize,
) -> Result<Fragments<'a>, RequestError> {
    if !message.validate() || message.frags != 1 {
        return Err(RequestError::Invalid);
    }
    let room = max
        .checked_sub(message.header_len())
        .ok_or(RequestError::Invalid)?;
    if !message.payload.is_empty() && room == 0 {
        return Err(RequestError::Invalid);
    }
    let total = if message.payload.is_empty() {
        1
    } else {
        u8::try_from(message.payload.len().div_ceil(room)).map_err(|_| RequestError::Invalid)?
    };
    if total > 1 && message.packet == 0 {
        return Err(RequestError::Invalid);
    }
    Ok(Fragments {
        message: *message,
        chunks: message.payload.chunks(room.max(1)),
        next: 0,
        total,
        empty: message.payload.is_empty(),
    })
}

/// Reassembly of one session's datagrams: at most one incomplete packet, a new packet id discarding the previous partial, fragments delivered in id order once every slot fills.
#[derive(Debug, Default)]
pub struct Defrag {
    session: u32,
    packet: u16,
    host: String,
    port: u16,
    slots: Vec<Option<(usize, usize)>>,
    arena: Vec<u8>,
    have: usize,
    in_order: bool,
    next_frag: u8,
    #[cfg(test)]
    copies: usize,
}

impl Defrag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold one message in; `Some(message)` when a datagram is whole. A single fragment passes straight through, borrowing the caller's datagram. Reassembly writes each fragment into the one arena the association keeps and hands that arena to the caller, so a steady run allocates nothing and copies each byte once.
    pub fn feed<'a>(
        &mut self,
        message: &UdpMessage<'a>,
        out: &'a mut Vec<u8>,
    ) -> Result<Option<UdpMessage<'a>>, RequestError> {
        if !message.validate() {
            return Err(RequestError::Invalid);
        }
        if message.frags == 1 {
            return Ok(Some(*message));
        }
        if self.slots.is_empty() || self.packet != message.packet || self.session != message.session
        {
            self.packet = message.packet;
            self.session = message.session;
            message.host.clone_into(&mut self.host);
            self.port = message.port;
            self.slots.clear();
            self.slots.resize(usize::from(message.frags), None);
            self.arena.clear();
            self.have = 0;
            self.in_order = true;
            self.next_frag = 0;
        }
        if self.host != message.host
            || self.port != message.port
            || self.slots.len() != usize::from(message.frags)
        {
            self.reset();
            return Err(RequestError::Invalid);
        }
        let slot = &mut self.slots[usize::from(message.frag)];
        if slot.is_some() {
            return Ok(None);
        }
        if message.frag == self.next_frag {
            self.next_frag += 1;
        } else {
            self.in_order = false;
        }
        let Some(size) = self.arena.len().checked_add(message.payload.len()) else {
            self.reset();
            return Err(RequestError::Invalid);
        };
        if size > MAX_UDP_PAYLOAD {
            self.reset();
            return Err(RequestError::Invalid);
        }
        let at = self.arena.len();
        let len = message.payload.len();
        self.arena.extend_from_slice(message.payload);
        *slot = Some((at, len));
        #[cfg(test)]
        {
            self.copies += len;
        }
        self.have += 1;
        if self.have != self.slots.len() {
            return Ok(None);
        }
        if self.in_order {
            out.clear();
            std::mem::swap(out, &mut self.arena);
        } else {
            out.clear();
            out.reserve(self.arena.len());
            for &(at, len) in self.slots.iter().flatten() {
                out.extend_from_slice(&self.arena[at..at + len]);
                #[cfg(test)]
                {
                    self.copies += len;
                }
            }
        }
        self.slots.clear();
        self.have = 0;
        Ok(Some(UdpMessage {
            session: message.session,
            host: message.host,
            port: message.port,
            packet: message.packet,
            frag: 0,
            frags: 1,
            payload: out,
        }))
    }

    fn reset(&mut self) {
        self.session = 0;
        self.packet = 0;
        self.host.clear();
        self.port = 0;
        self.slots.clear();
        self.arena.clear();
        self.have = 0;
        self.in_order = false;
        self.next_frag = 0;
    }
}

/// `XPlus`, the Hysteria v1 datagram obfuscation.
///
/// Every datagram on the wire becomes `salt (16 random bytes) || payload XORed against the keystream`, where the keystream is `SHA-256(password || salt)` tiled cyclically over the payload.
#[derive(Clone)]
pub struct XPlus {
    prefix: sha2::Sha256,
}

impl core::fmt::Debug for XPlus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XPlus(..)")
    }
}

impl XPlus {
    /// `None` when the password is empty, which the references treat as no obfuscation rather than a key.
    #[must_use]
    pub fn new(password: &str) -> Option<Self> {
        use sha2::Digest;
        if password.is_empty() {
            return None;
        }
        let mut prefix = sha2::Sha256::new();
        prefix.update(password.as_bytes());
        Some(Self { prefix })
    }

    fn keystream(&self, salt: [u8; XPLUS_SALT]) -> [u8; XPLUS_KEY] {
        use sha2::Digest;
        let mut hash = self.prefix.clone();
        hash.update(salt);
        hash.finalize().into()
    }

    /// Prepend `salt`, then append `plain` masked by its keystream.
    pub fn obfuscate_with_salt(&self, salt: &[u8; XPLUS_SALT], plain: &[u8], out: &mut Vec<u8>) {
        let key = self.keystream(*salt);
        let body = out.len() + XPLUS_SALT;
        out.reserve(XPLUS_SALT + plain.len());
        out.extend_from_slice(salt);
        out.extend_from_slice(plain);
        crate::keystream::apply(&mut out[body..], &key);
    }

    /// Obfuscate `plain` under a fresh random salt appended to `out`; `None` only when the system RNG fails.
    pub fn obfuscate(&self, plain: &[u8], out: &mut Vec<u8>) -> Option<()> {
        let mut salt = [0u8; XPLUS_SALT];
        getrandom::fill(&mut salt).ok()?;
        self.obfuscate_with_salt(&salt, plain, out);
        Some(())
    }

    /// Write the masked `plain` behind `salt` into the front of `out` and return the total length.
    #[must_use]
    pub fn obfuscate_into(&self, salt: &[u8; XPLUS_SALT], plain: &[u8], out: &mut [u8]) -> usize {
        let Some(need) = plain.len().checked_add(XPLUS_SALT) else {
            return 0;
        };
        if out.len() < need {
            return 0;
        }
        let key = self.keystream(*salt);
        out[..XPLUS_SALT].copy_from_slice(salt);
        let body = &mut out[XPLUS_SALT..XPLUS_SALT + plain.len()];
        crate::keystream::encrypt(body, plain, &key);
        XPLUS_SALT + plain.len()
    }

    /// Seal one outgoing datagram into `out`, returning the written length.
    pub fn seal_into(&self, plain: &[u8], out: &mut [u8]) -> Option<usize> {
        let need = plain.len().checked_add(XPLUS_SALT)?;
        if out.len() < need {
            return None;
        }
        let mut salt = [0u8; XPLUS_SALT];
        getrandom::fill(&mut salt).ok()?;
        Some(self.obfuscate_into(&salt, plain, out))
    }

    /// Undo [`XPlus::obfuscate`] on one whole datagram in place, moving the payload to the front.
    pub fn deobfuscate_in_place(&self, datagram: &mut [u8]) -> Option<usize> {
        if datagram.len() <= XPLUS_SALT {
            return None;
        }
        let mut salt = [0u8; XPLUS_SALT];
        salt.copy_from_slice(&datagram[..XPLUS_SALT]);
        let key = self.keystream(salt);
        Some(crate::keystream::unshift(datagram, XPLUS_SALT, &key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_hello_is_the_exact_bytes_the_reference_emits() {
        let mut out = Vec::new();
        let _ = encode_client_hello(
            &ClientHello {
                send_bps: 0x0102_0304_0506_0708,
                recv_bps: 0x1112_1314_1516_1718,
                auth: b"pw",
            },
            &mut out,
        );
        assert_eq!(
            out,
            [
                3, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0, 2,
                b'p', b'w'
            ]
        );
        let (hello, used) = decode_client_hello(&out).expect("decodes");
        assert_eq!(used, out.len());
        assert_eq!(hello.auth, b"pw");
        assert_eq!(hello.send_bps, 0x0102_0304_0506_0708);
        assert_eq!(hello.recv_bps, 0x1112_1314_1516_1718);
    }

    #[test]
    fn a_server_hello_and_response_are_the_exact_bytes_the_reference_emits() {
        let mut hello = Vec::new();
        let _ = encode_server_hello(
            &ServerHello {
                ok: true,
                send_bps: 7,
                recv_bps: 9,
                message: b"",
            },
            &mut hello,
        );
        assert_eq!(
            hello,
            [1, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0]
        );
        let mut response = Vec::new();
        let _ = encode_server_response(
            &ServerResponse {
                ok: true,
                udp_session_id: 0x0102_0304,
                message: b"",
            },
            &mut response,
        );
        assert_eq!(response, [1, 1, 2, 3, 4, 0, 0]);
    }

    #[test]
    fn a_client_request_is_the_exact_bytes_the_reference_emits() {
        let mut tcp = Vec::new();
        let _ = encode_client_request(
            &ClientRequest {
                udp: false,
                host: "example.org",
                port: 443,
            },
            b"",
            &mut tcp,
        );
        assert_eq!(
            tcp,
            [
                0, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'o', b'r', b'g', 1, 187
            ]
        );
        let (request, used) = decode_client_request(&tcp).expect("decodes");
        assert_eq!(used, tcp.len());
        assert!(!request.udp);
        assert_eq!(request.host, "example.org");
        assert_eq!(request.port, 443);
        let mut udp = Vec::new();
        let _ = encode_client_request(
            &ClientRequest {
                udp: true,
                host: "",
                port: 0,
            },
            b"",
            &mut udp,
        );
        assert_eq!(udp, [1, 0, 0, 0, 0]);
        assert!(decode_client_request(&udp).expect("decodes").0.udp);
    }

    /// A lone fragment must name index zero on this parser too.
    #[test]
    fn a_lone_fragment_with_a_nonzero_index_is_invalid_v1() {
        let bad = UdpMessage {
            session: 3,
            host: "example.org",
            port: 53,
            packet: 0,
            frag: 1,
            frags: 1,
            payload: b"x",
        };
        assert!(!bad.validate());
        let good = UdpMessage { frag: 0, ..bad };
        assert!(good.validate());
    }

    #[test]
    fn a_udp_message_is_the_exact_bytes_the_reference_emits() {
        let message = UdpMessage {
            session: 0x0102_0304,
            host: "a",
            port: 53,
            packet: 0,
            frag: 0,
            frags: 1,
            payload: b"hi",
        };
        let mut out = Vec::new();
        encode_udp(&message, &mut out).expect("encodes");
        assert_eq!(
            out,
            [1, 2, 3, 4, 0, 1, b'a', 0, 53, 0, 0, 0, 1, 0, 2, b'h', b'i']
        );
        let decoded = decode_udp(&out).expect("decodes");
        assert_eq!(decoded, message);
    }

    #[test]
    fn an_empty_udp_payload_is_one_empty_fragment() {
        let message = UdpMessage {
            session: 3,
            host: "example.org",
            port: 53,
            packet: 0,
            frag: 0,
            frags: 1,
            payload: &[],
        };
        let fragments: Vec<_> = fragments_udp(&message, 40).expect("fragments").collect();
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].frag, 0);
        assert_eq!(fragments[0].frags, 1);
        assert_eq!(fragments[0].payload, &[] as &[u8]);
        let mut wire = Vec::new();
        encode_udp(&fragments[0], &mut wire).expect("encodes");
        assert_eq!(decode_udp(&wire).expect("decodes").payload, &[] as &[u8]);
    }

    #[test]
    fn an_empty_udp_payload_fits_a_datagram_exactly_as_large_as_its_header() {
        let message = UdpMessage {
            session: 3,
            host: "a",
            port: 53,
            packet: 0,
            frag: 0,
            frags: 1,
            payload: &[],
        };
        let fragments: Vec<_> = fragments_udp(&message, message.header_len())
            .expect("fragments")
            .collect();
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].payload, &[] as &[u8]);
    }

    #[test]
    fn every_length_survives_fragment_then_defrag_intact() {
        for len in 0..=200usize {
            let payload = vec![len as u8; len];
            let message = UdpMessage {
                session: 9,
                host: "example.org",
                port: 443,
                packet: 7,
                frag: 0,
                frags: 1,
                payload: &payload,
            };
            let mut defrag = Defrag::new();
            let mut out = Vec::new();
            let mut seen = 0usize;
            for fragment in fragments_udp(&message, 40).expect("fragments") {
                let mut wire = Vec::new();
                encode_udp(&fragment, &mut wire).expect("encodes");
                let decoded = decode_udp(&wire).expect("decodes");
                seen += decoded.payload.len();
                if let Some(whole) = defrag.feed(&decoded, &mut out).expect("feeds") {
                    assert_eq!(whole.payload, payload.as_slice());
                }
            }
            assert_eq!(seen, len);
        }
    }

    #[test]
    fn a_fragmented_v1_datagram_assembles_in_one_buffer_without_a_fresh_allocation() {
        let payload = vec![0x5au8; 4096];
        let mut defrag = Defrag::new();
        let mut out = Vec::new();
        // Two packets, because the ordered handover swaps the arena with the caller's buffer: after the second swap both hold a 4096-byte capacity.
        run_fragmented_v1(&mut defrag, &mut out, 1, &payload);
        run_fragmented_v1(&mut defrag, &mut out, 2, &payload);
        let copies = defrag.copies;
        let ((), counts) = crate::alloc_count::measure(|| {
            for packet in 3..=10u16 {
                run_fragmented_v1(&mut defrag, &mut out, packet, &payload);
            }
        });
        assert_eq!(
            counts.allocs, 0,
            "the arena, its slots and the caller's buffer are reused, never reallocated"
        );
        assert_eq!(
            defrag.copies - copies,
            8 * payload.len(),
            "each payload byte reaches the arena once and the ordered handover moves the buffer instead of copying it"
        );
    }

    /// Drives one 4096-byte datagram in order through a 1200-byte window.
    fn run_fragmented_v1(defrag: &mut Defrag, out: &mut Vec<u8>, packet: u16, payload: &[u8]) {
        let message = UdpMessage {
            session: 9,
            host: "example.org",
            port: 443,
            packet,
            frag: 0,
            frags: 1,
            payload,
        };
        let mut whole = false;
        for fragment in fragments_udp(&message, 1200).expect("fragments") {
            if let Some(got) = defrag.feed(&fragment, out).expect("feeds") {
                assert_eq!(got.payload, payload, "reassembles to the datagram's bytes");
                whole = true;
            }
        }
        assert!(whole, "reassembles exactly once");
    }

    #[inline(never)]
    fn udp_unchecked_old(message: &UdpMessage<'_>, out: &mut Vec<u8>) {
        out.reserve(message.header_len() + message.payload.len());
        let head = u64::from(message.session) << 16 | u64::from(message.host.len() as u16);
        out.extend_from_slice(&head.to_be_bytes()[2..]);
        out.extend_from_slice(message.host.as_bytes());
        let tail = u64::from(message.port) << 48
            | u64::from(message.packet) << 32
            | u64::from(message.frag) << 24
            | u64::from(message.frags) << 16
            | u64::from(message.payload.len() as u16);
        out.extend_from_slice(&tail.to_be_bytes());
        out.extend_from_slice(message.payload);
    }

    #[inline(never)]
    fn udp_unchecked_new(message: &UdpMessage<'_>, out: &mut Vec<u8>) {
        encode_udp_unchecked(message, out);
    }

    #[test]
    fn the_udp_header_writes_in_one_reserved_window() {
        let payload = [0x5a; 96];
        let message = UdpMessage {
            session: 0x0102_0304,
            host: "edge.example",
            port: 443,
            packet: 0x1122,
            frag: 1,
            frags: 3,
            payload: &payload,
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        udp_unchecked_old(&message, &mut old);
        udp_unchecked_new(&message, &mut new);
        assert_eq!(old, new);
        let mut old_fold = 0usize;
        for _ in 0..4096 {
            old.clear();
            udp_unchecked_old(std::hint::black_box(&message), &mut old);
            old_fold = old_fold.wrapping_add(std::hint::black_box(old.len()));
        }
        let mut new_fold = 0usize;
        for _ in 0..4096 {
            new.clear();
            udp_unchecked_new(std::hint::black_box(&message), &mut new);
            new_fold = new_fold.wrapping_add(std::hint::black_box(new.len()));
        }
        assert_eq!(old_fold, new_fold);
    }

    #[test]
    fn the_unchecked_v1_fragment_costs_the_bytes_and_nothing_else() {
        let payload: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let message = UdpMessage {
            session: 7,
            host: "edge.example",
            port: 443,
            packet: 42,
            frag: 0,
            frags: 1,
            payload: &payload,
        };
        let mut wire = Vec::with_capacity(1200);
        let mut fold = 0u32;
        for _ in 0..512 {
            for frag in fragments_udp(std::hint::black_box(&message), 1200).expect("fragments") {
                wire.clear();
                encode_udp_unchecked(std::hint::black_box(&frag), &mut wire);
                fold = fold.wrapping_add(wire.len() as u32);
            }
        }
        assert!(fold > 0, "the fragments were written");
    }

    /// The same 3000-byte datagram read 512 times, so one ops job reports the decode frame and the
    /// encode frame above and only their difference is a claim about the fields.
    #[test]
    fn the_v1_udp_decode_costs_the_bytes_and_nothing_else() {
        let payload: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let message = UdpMessage {
            session: 7,
            host: "edge.example",
            port: 443,
            packet: 42,
            frag: 0,
            frags: 1,
            payload: &payload,
        };
        let mut wire = Vec::with_capacity(1200);
        encode_udp(&message, &mut wire).expect("encodes");
        let mut fold = 0u32;
        for _ in 0..512 {
            let decoded = decode_udp(std::hint::black_box(&wire)).expect("decodes");
            fold = fold.wrapping_add(decoded.payload.len() as u32);
        }
        assert!(fold > 0, "the datagrams were read");
    }

    /// The unchecked fragment writes what the checked one wrote for every fragment the v1 fragmenter
    /// produced, at payload lengths that are and are not multiples of the fragment capacity.
    #[test]
    fn an_unchecked_v1_fragment_is_the_bytes_the_checked_encode_wrote() {
        for len in 1..=200usize {
            let payload = vec![len as u8; len];
            let message = UdpMessage {
                session: 7,
                host: "example.org",
                port: 443,
                packet: 7,
                frag: 0,
                frags: 1,
                payload: &payload,
            };
            let mut checked = Vec::new();
            let mut bare = Vec::new();
            for fragment in fragments_udp(&message, 40).expect("fragments") {
                checked.clear();
                bare.clear();
                encode_udp(&fragment, &mut checked).expect("encodes");
                encode_udp_unchecked(&fragment, &mut bare);
                assert_eq!(bare, checked, "length {len}");
            }
        }
    }

    #[test]
    fn a_decoded_datagram_leaves_its_payload_where_it_landed() {
        let mut wire = Vec::new();
        let message = UdpMessage {
            session: 1,
            host: "example.org",
            port: 443,
            packet: 0,
            frag: 0,
            frags: 1,
            payload: b"payload",
        };
        encode_udp(&message, &mut wire).expect("encodes");
        let base = wire.as_ptr();
        let decoded = decode_udp(&wire).expect("decodes");
        assert_eq!(
            decoded.payload.as_ptr(),
            base.wrapping_add(decoded.header_len())
        );
    }

    #[test]
    fn the_xplus_mask_wraps_every_phase_identically() {
        let xplus = XPlus::new("Vaundy").expect("key");
        let salt: [u8; XPLUS_SALT] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let key = xplus.keystream(salt);
        for len in 1..=160usize {
            let plain: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let mut want = salt.to_vec();
            want.extend((0..len).map(|i| plain[i] ^ key[i % XPLUS_KEY]));
            let mut out = Vec::new();
            xplus.obfuscate_with_salt(&salt, &plain, &mut out);
            assert_eq!(out, want, "vec form at {len}");
            let mut stack = vec![0u8; XPLUS_SALT + len];
            assert_eq!(xplus.obfuscate_into(&salt, &plain, &mut stack), want.len());
            assert_eq!(stack, want, "stack form at {len}");
            let n = xplus.deobfuscate_in_place(&mut out).expect("unmasks");
            assert_eq!(&out[..n], &plain[..], "round trip at {len}");
        }
    }

    #[test]
    fn the_xplus_mask_matches_an_independent_sha256_computation() {
        let xplus = XPlus::new("Vaundy").expect("key");
        let salt: [u8; XPLUS_SALT] = core::array::from_fn(|i| i as u8);
        let mut out = Vec::new();
        xplus.obfuscate_with_salt(&salt, b"HelloWorld", &mut out);
        assert_eq!(
            out,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x79, 0x80, 0x9b, 0x32, 0xab,
                0x70, 0x83, 0xbd, 0x7d, 0x9b
            ]
        );
        let mut wire = out;
        let plain = xplus.deobfuscate_in_place(&mut wire).expect("unmasks");
        assert_eq!(&wire[..plain], b"HelloWorld");
    }

    #[test]
    #[allow(
        clippy::let_unit_value,
        clippy::unit_arg,
        clippy::ignored_unit_patterns
    )]
    fn an_oversized_field_is_refused_before_it_changes_the_wire() {
        let auth = vec![0u8; MAX_AUTH + 1];
        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(encode_client_hello(
            &ClientHello {
                send_bps: 1,
                recv_bps: 1,
                auth: &auth,
            },
            &mut out,
        ));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized credential leaves the wire untouched"
        );

        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(encode_server_hello(
            &ServerHello {
                ok: true,
                send_bps: 1,
                recv_bps: 1,
                message: &auth,
            },
            &mut out,
        ));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized server message leaves the wire untouched"
        );

        let host = "a".repeat(MAX_ADDRESS + 1);
        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(encode_client_request(
            &ClientRequest {
                udp: false,
                host: &host,
                port: 443,
            },
            b"",
            &mut out,
        ));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized request host leaves the wire untouched"
        );

        let mut out = vec![0xaa, 0xbb];
        let _ = std::hint::black_box(encode_server_response(
            &ServerResponse {
                ok: true,
                udp_session_id: 1,
                message: &auth,
            },
            &mut out,
        ));
        assert_eq!(
            out,
            [0xaa, 0xbb],
            "an oversized response leaves the wire untouched"
        );
    }

    #[test]
    fn a_whole_datagram_keeps_a_pending_fragment() {
        let mut defrag = Defrag::new();
        let mut out = Vec::new();
        let first = UdpMessage {
            session: 9,
            host: "example.org",
            port: 443,
            packet: 7,
            frag: 0,
            frags: 2,
            payload: b"a",
        };
        assert!(defrag.feed(&first, &mut out).expect("feeds").is_none());
        let whole = UdpMessage {
            frag: 0,
            frags: 1,
            payload: b"whole",
            ..first
        };
        let passthrough = defrag
            .feed(&whole, &mut out)
            .expect("feeds")
            .expect("whole");
        assert_eq!(passthrough.payload, b"whole");
        let second = UdpMessage {
            frag: 1,
            payload: b"b",
            ..first
        };
        let assembled = defrag
            .feed(&second, &mut out)
            .expect("feeds")
            .expect("the pending fragment completes");
        assert_eq!(assembled.payload, b"ab");
    }
    #[inline(never)]
    fn xplus_keystream_old(password: &str, salt: [u8; XPLUS_SALT]) -> [u8; XPLUS_KEY] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(password.as_bytes());
        hash.update(salt);
        hash.finalize().into()
    }

    #[inline(never)]
    fn xplus_keystream_new(xplus: &XPlus, salt: [u8; XPLUS_SALT]) -> [u8; XPLUS_KEY] {
        xplus.keystream(salt)
    }

    #[test]
    fn the_xplus_prefix_is_hashed_once() {
        let password = "p".repeat(1024);
        let xplus = XPlus::new(&password).expect("a key");
        let salts: Vec<[u8; XPLUS_SALT]> = (0..64u8)
            .map(|i| core::array::from_fn(|j| i.wrapping_mul(7).wrapping_add(j as u8)))
            .collect();
        for salt in &salts {
            assert_eq!(
                xplus_keystream_old(&password, *salt),
                xplus_keystream_new(&xplus, *salt)
            );
        }
        let mut old = 0u8;
        for _ in 0..128 {
            for salt in &salts {
                old ^= xplus_keystream_old(&password, *salt)[0];
            }
        }
        let mut new = 0u8;
        for _ in 0..128 {
            for salt in &salts {
                new ^= xplus_keystream_new(&xplus, *salt)[0];
            }
        }
        assert_eq!(std::hint::black_box(old), std::hint::black_box(new));
    }

    #[inline(never)]
    fn client_hello_old(hello: &ClientHello<'_>, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let auth_len = u16::try_from(hello.auth.len()).expect("auth fits");
            out.push(PROTOCOL_VERSION);
            out.extend_from_slice(&hello.send_bps.to_be_bytes());
            out.extend_from_slice(&hello.recv_bps.to_be_bytes());
            out.extend_from_slice(&auth_len.to_be_bytes());
            out.extend_from_slice(hello.auth);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn client_hello_new(hello: &ClientHello<'_>, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_client_hello(hello, out).expect("auth fits");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_client_hello_header_is_one_write() {
        let hello = ClientHello {
            send_bps: 1,
            recv_bps: 2,
            auth: &[0x5a; 32],
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        client_hello_old(&hello, &mut old, 1);
        client_hello_new(&hello, &mut new, 1);
        assert_eq!(old, new);
        let old_spent = client_hello_old(&hello, &mut old, 4096);
        let new_spent = client_hello_new(&hello, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[inline(never)]
    fn server_hello_old(hello: &ServerHello<'_>, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let message_len = u16::try_from(hello.message.len()).expect("message fits");
            out.push(u8::from(hello.ok));
            out.extend_from_slice(&hello.send_bps.to_be_bytes());
            out.extend_from_slice(&hello.recv_bps.to_be_bytes());
            out.extend_from_slice(&message_len.to_be_bytes());
            out.extend_from_slice(hello.message);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn server_hello_new(hello: &ServerHello<'_>, out: &mut Vec<u8>, rounds: usize) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_server_hello(hello, out).expect("message fits");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_server_hello_header_is_one_write() {
        let hello = ServerHello {
            ok: true,
            send_bps: 3,
            recv_bps: 4,
            message: &[0xa5; 32],
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        server_hello_old(&hello, &mut old, 1);
        server_hello_new(&hello, &mut new, 1);
        assert_eq!(old, new);
        let old_spent = server_hello_old(&hello, &mut old, 4096);
        let new_spent = server_hello_new(&hello, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[inline(never)]
    fn server_response_old(
        response: &ServerResponse<'_>,
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let message_len = u16::try_from(response.message.len()).expect("message fits");
            out.push(u8::from(response.ok));
            out.extend_from_slice(&response.udp_session_id.to_be_bytes());
            out.extend_from_slice(&message_len.to_be_bytes());
            out.extend_from_slice(response.message);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn server_response_new(
        response: &ServerResponse<'_>,
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_server_response(response, out).expect("message fits");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_server_response_header_is_one_write() {
        let response = ServerResponse {
            ok: true,
            udp_session_id: 0x0102_0304,
            message: &[0x5a; 32],
        };
        let mut old = Vec::new();
        let mut new = Vec::new();
        server_response_old(&response, &mut old, 1);
        server_response_new(&response, &mut new, 1);
        assert_eq!(old, new);
        let old_spent = server_response_old(&response, &mut old, 4096);
        let new_spent = server_response_new(&response, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[inline(never)]
    fn client_request_old(
        request: &ClientRequest<'_>,
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            let host_len = u16::try_from(request.host.len()).expect("host fits");
            out.reserve(1 + 2 + request.host.len() + 2 + payload.len());
            out.push(u8::from(request.udp));
            out.extend_from_slice(&host_len.to_be_bytes());
            out.extend_from_slice(request.host.as_bytes());
            out.extend_from_slice(&request.port.to_be_bytes());
            out.extend_from_slice(payload);
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[inline(never)]
    fn client_request_new(
        request: &ClientRequest<'_>,
        payload: &[u8],
        out: &mut Vec<u8>,
        rounds: usize,
    ) -> usize {
        let mut spent = 0usize;
        for _ in 0..rounds {
            out.clear();
            encode_client_request(request, payload, out).expect("host fits");
            spent = spent.wrapping_add(std::hint::black_box(out.len()));
        }
        spent
    }

    #[test]
    fn a_client_request_header_is_one_write() {
        let request = ClientRequest {
            udp: false,
            host: "edge.example",
            port: 443,
        };
        let payload = [0x5a; 96];
        let mut old = Vec::new();
        let mut new = Vec::new();
        let old_spent = client_request_old(&request, &payload, &mut old, 1);
        let new_spent = client_request_new(&request, &payload, &mut new, 1);
        assert_eq!(old, new);
        assert_eq!(old_spent, new_spent);
        let old_spent = client_request_old(&request, &payload, &mut old, 4096);
        let new_spent = client_request_new(&request, &payload, &mut new, 4096);
        assert_eq!(old_spent, new_spent);
    }

    #[test]
    fn the_reserved_header_writes_append_the_same_bytes_at_every_length() {
        for len in [0usize, 1, 2, 3, 7, 15, 16, 17, 31, 32, 255, 4096] {
            let body: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let hello = ClientHello {
                send_bps: 0x0102_0304_0506_0708,
                recv_bps: 0xf1f2_f3f4_f5f6_f7f8,
                auth: &body,
            };
            let mut want = vec![0xaa, 0xbb];
            want.push(PROTOCOL_VERSION);
            want.extend_from_slice(&hello.send_bps.to_be_bytes());
            want.extend_from_slice(&hello.recv_bps.to_be_bytes());
            want.extend_from_slice(&(len as u16).to_be_bytes());
            want.extend_from_slice(&body);
            let mut got = vec![0xaa, 0xbb];
            encode_client_hello(&hello, &mut got).expect("auth fits");
            assert_eq!(got, want, "client hello {len}");

            let reply = ServerHello {
                ok: len % 2 == 0,
                send_bps: hello.send_bps,
                recv_bps: hello.recv_bps,
                message: &body,
            };
            let mut want = vec![0xaa, 0xbb];
            want.push(u8::from(reply.ok));
            want.extend_from_slice(&reply.send_bps.to_be_bytes());
            want.extend_from_slice(&reply.recv_bps.to_be_bytes());
            want.extend_from_slice(&(len as u16).to_be_bytes());
            want.extend_from_slice(&body);
            let mut got = vec![0xaa, 0xbb];
            encode_server_hello(&reply, &mut got).expect("message fits");
            assert_eq!(got, want, "server hello {len}");

            let response = ServerResponse {
                ok: reply.ok,
                udp_session_id: 0x0102_0304,
                message: &body,
            };
            let mut want = vec![0xaa, 0xbb];
            want.push(u8::from(response.ok));
            want.extend_from_slice(&response.udp_session_id.to_be_bytes());
            want.extend_from_slice(&(len as u16).to_be_bytes());
            want.extend_from_slice(&body);
            let mut got = vec![0xaa, 0xbb];
            encode_server_response(&response, &mut got).expect("message fits");
            assert_eq!(got, want, "server response {len}");

            let datagram = UdpMessage {
                session: 0x0102_0304,
                host: "edge.example",
                port: 443,
                packet: 0x1122,
                frag: 1,
                frags: 3,
                payload: &body,
            };
            let mut want = vec![0xaa, 0xbb];
            want.extend_from_slice(&datagram.session.to_be_bytes());
            want.extend_from_slice(&(datagram.host.len() as u16).to_be_bytes());
            want.extend_from_slice(datagram.host.as_bytes());
            want.extend_from_slice(&datagram.port.to_be_bytes());
            want.extend_from_slice(&datagram.packet.to_be_bytes());
            want.push(datagram.frag);
            want.push(datagram.frags);
            want.extend_from_slice(&(len as u16).to_be_bytes());
            want.extend_from_slice(&body);
            let mut got = vec![0xaa, 0xbb];
            encode_udp_unchecked(&datagram, &mut got);
            assert_eq!(got, want, "udp {len}");
        }
        let empty = UdpMessage {
            session: 0x0102_0304,
            host: "",
            port: 0x0102,
            packet: 0x0304,
            frag: 0,
            frags: 1,
            payload: b"",
        };
        let mut want = vec![0xaa];
        want.extend_from_slice(&empty.session.to_be_bytes());
        want.extend_from_slice(&0u16.to_be_bytes());
        want.extend_from_slice(&empty.port.to_be_bytes());
        want.extend_from_slice(&empty.packet.to_be_bytes());
        want.push(empty.frag);
        want.push(empty.frags);
        want.extend_from_slice(&0u16.to_be_bytes());
        let mut got = vec![0xaa];
        encode_udp_unchecked(&empty, &mut got);
        assert_eq!(got, want, "empty udp");
    }
    #[test]
    fn fragments_out_of_order_still_assemble() {
        let mut defrag = Defrag::new();
        let mut out = Vec::new();
        let base = UdpMessage {
            session: 9,
            host: "example.org",
            port: 443,
            packet: 7,
            frag: 0,
            frags: 3,
            payload: b"a",
        };
        assert!(
            defrag
                .feed(
                    &UdpMessage {
                        frag: 1,
                        payload: b"b",
                        ..base
                    },
                    &mut out
                )
                .expect("feeds")
                .is_none()
        );
        assert!(
            defrag
                .feed(
                    &UdpMessage {
                        frag: 0,
                        payload: b"a",
                        ..base
                    },
                    &mut out
                )
                .expect("feeds")
                .is_none()
        );
        let whole = defrag
            .feed(
                &UdpMessage {
                    frag: 2,
                    payload: b"c",
                    ..base
                },
                &mut out,
            )
            .expect("feeds")
            .expect("the packet completes");
        assert_eq!(whole.payload, b"abc");
    }
    #[inline(never)]
    fn ordered_scan_old(slots: &[Option<(usize, usize)>], rounds: usize) -> bool {
        let mut ordered = false;
        for _ in 0..rounds {
            let mut next = 0usize;
            ordered = slots.iter().all(|slot| match *slot {
                Some((at, len)) if at == next => {
                    next += len;
                    true
                }
                _ => false,
            });
            ordered = std::hint::black_box(ordered);
        }
        ordered
    }

    #[inline(never)]
    fn ordered_scan_new(defrag: &Defrag, rounds: usize) -> bool {
        let mut ordered = false;
        for _ in 0..rounds {
            ordered = std::hint::black_box(defrag.in_order);
        }
        ordered
    }

    #[test]
    fn the_ordered_walk_is_a_flag() {
        let mut defrag = Defrag::new();
        let mut out = Vec::new();
        let base = UdpMessage {
            session: 9,
            host: "example.org",
            port: 443,
            packet: 7,
            frag: 0,
            frags: 3,
            payload: b"a",
        };
        assert!(defrag.feed(&base, &mut out).expect("feeds").is_none());
        assert!(
            defrag
                .feed(
                    &UdpMessage {
                        frag: 1,
                        payload: b"b",
                        ..base
                    },
                    &mut out
                )
                .expect("feeds")
                .is_none()
        );
        assert!(
            defrag
                .feed(
                    &UdpMessage {
                        frag: 2,
                        payload: b"c",
                        ..base
                    },
                    &mut out
                )
                .expect("feeds")
                .is_some()
        );
        let slots = [Some((0, 1)), Some((1, 1)), Some((2, 1))];
        assert_eq!(
            ordered_scan_old(&slots, 1),
            ordered_scan_new(&defrag, 1),
            "the in-order packet leaves the flag set"
        );
        let old_spent = ordered_scan_old(&slots, 4096);
        let new_spent = ordered_scan_new(&defrag, 4096);
        assert_eq!(old_spent, new_spent);
    }
}
