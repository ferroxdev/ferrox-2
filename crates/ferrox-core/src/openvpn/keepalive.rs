//! The keepalive ping and the OCC control payloads.

/// The sixteen bytes an `OpenVPN` peer sends as a keepalive ping.
pub const DATA_CHANNEL_PING: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

/// The sixteen bytes every OCC payload starts with.
pub const OCC_MAGIC: [u8; 16] = [
    0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
];

/// The opcode asking the peer for its options.
pub const OCC_REQUEST: u8 = 0;
/// The opcode answering an options request.
pub const OCC_REPLY: u8 = 1;
/// The opcode asking the peer to exit.
pub const OCC_EXIT: u8 = 6;

const OCC_PAYLOAD_LENGTH: usize = OCC_MAGIC.len() + 1;

/// The opcode an OCC payload carries, when it carries one at all.
#[must_use]
pub fn occ_opcode(payload: &[u8]) -> Option<u8> {
    if payload.len() < OCC_PAYLOAD_LENGTH || !payload.starts_with(&OCC_MAGIC) {
        return None;
    }
    Some(payload[OCC_MAGIC.len()])
}

/// The payload that asks the peer for its options.
#[must_use]
pub fn occ_request() -> Vec<u8> {
    let mut payload = Vec::with_capacity(OCC_PAYLOAD_LENGTH);
    payload.extend_from_slice(&OCC_MAGIC);
    payload.push(OCC_REQUEST);
    payload
}

/// The payload that answers an options request with a NUL-terminated string.
#[must_use]
pub fn occ_reply(options: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(OCC_PAYLOAD_LENGTH + options.len() + 1);
    payload.extend_from_slice(&OCC_MAGIC);
    payload.push(OCC_REPLY);
    payload.extend_from_slice(options);
    payload.push(0);
    payload
}

/// The payload that asks the peer to exit.
#[must_use]
pub fn occ_exit() -> Vec<u8> {
    let mut payload = Vec::with_capacity(OCC_PAYLOAD_LENGTH);
    payload.extend_from_slice(&OCC_MAGIC);
    payload.push(OCC_EXIT);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ping_is_exactly_sixteen_bytes() {
        assert_eq!(DATA_CHANNEL_PING.len(), 16);
        assert_eq!(&DATA_CHANNEL_PING[..4], &[0x2a, 0x18, 0x7b, 0xf3]);
        assert_eq!(&DATA_CHANNEL_PING[12..], &[0x98, 0x1f, 0xc7, 0x48]);
    }

    #[test]
    fn each_occ_payload_round_trips_its_opcode() {
        assert_eq!(occ_opcode(&occ_request()), Some(OCC_REQUEST));
        assert_eq!(occ_opcode(&occ_reply(b"V4,dev-type tun")), Some(OCC_REPLY));
        assert_eq!(occ_opcode(&occ_exit()), Some(OCC_EXIT));
    }

    #[test]
    fn a_short_or_foreign_payload_has_no_opcode() {
        assert_eq!(occ_opcode(&OCC_MAGIC[..15]), None);
        assert_eq!(occ_opcode(&OCC_MAGIC), None);
        let mut foreign = occ_request();
        foreign[0] ^= 0xff;
        assert_eq!(occ_opcode(&foreign), None);
    }

    #[test]
    fn a_reply_is_magic_opcode_options_and_nul() {
        let reply = occ_reply(b"V4,cipher AES-256-GCM");
        assert_eq!(&reply[..16], &OCC_MAGIC);
        assert_eq!(reply[16], OCC_REPLY);
        assert_eq!(&reply[17..reply.len() - 1], b"V4,cipher AES-256-GCM");
        assert_eq!(reply.last(), Some(&0));
    }

    #[test]
    fn request_and_exit_carry_no_trailing_nul() {
        assert_eq!(occ_request(), [&OCC_MAGIC[..], &[OCC_REQUEST]].concat());
        assert_eq!(occ_exit(), [&OCC_MAGIC[..], &[OCC_EXIT]].concat());
        assert_eq!(occ_request().len(), 17);
        assert_eq!(occ_exit().len(), 17);
    }
}
