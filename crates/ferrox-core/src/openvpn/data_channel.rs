//! The data channel: `P_DATA_V1`/`P_DATA_V2` framing around one AEAD slot.

use super::{DataCodec, Opcode, Packet, PeerId};

/// The four-byte associated-data prefix a `P_DATA_V2` record authenticates:
/// the header byte and the peer id.
pub const DATA_V2_AAD_PREFIX_LENGTH: usize = 1 + 3;

/// One direction of the negotiated data channel.
#[derive(Debug)]
pub struct DataChannel {
    codec: DataCodec,
    key_id: u8,
    peer_id: Option<PeerId>,
    next_packet_id: u32,
}

impl DataChannel {
    /// Build a channel whose first record carries packet id one, as the
    /// reference's data id starts there.
    #[must_use]
    pub fn new(codec: DataCodec, key_id: u8, peer_id: Option<PeerId>) -> Self {
        Self {
            codec,
            key_id,
            peer_id,
            next_packet_id: 1,
        }
    }

    /// The key id this direction seals under.
    #[must_use]
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    /// Seal one inner packet, spending the next data packet id. `None` at
    /// `u32::MAX`, which the reference expires rather than wrapping into a
    /// reused nonce.
    pub fn encode(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if self.next_packet_id == u32::MAX {
            return None;
        }
        let packet_id = self.next_packet_id;
        self.next_packet_id += 1;
        let mut raw = self.aad_prefix();
        let sealed = self.codec.encode(packet_id, &raw, payload);
        raw.extend_from_slice(&sealed);
        Some(raw)
    }

    fn aad_prefix(&self) -> Vec<u8> {
        let opcode = if self.peer_id.is_some() {
            Opcode::DATA_V2
        } else {
            Opcode::DATA_V1
        };
        let mut prefix = Vec::with_capacity(DATA_V2_AAD_PREFIX_LENGTH);
        prefix.push((opcode.0 << 3) | (self.key_id & 0x07));
        if let Some(peer_id) = self.peer_id {
            prefix.extend_from_slice(&peer_id.0);
        }
        prefix
    }

    /// Open one record after checking its opcode, key id and peer id.
    pub fn decode(&mut self, raw: &[u8]) -> Option<Packet> {
        let first = *raw.first()?;
        let opcode = Opcode::from_byte(first);
        let key_id = first & 0x07;
        if !matches!(opcode, Opcode::DATA_V1 | Opcode::DATA_V2) || key_id != self.key_id {
            return None;
        }
        let prefix_length = if opcode == Opcode::DATA_V2 {
            DATA_V2_AAD_PREFIX_LENGTH
        } else {
            1
        };
        if raw.len() < prefix_length {
            return None;
        }
        let (aad, sealed) = raw.split_at(prefix_length);
        match (opcode, self.peer_id) {
            (Opcode::DATA_V2, Some(peer_id)) => {
                if aad[1..] != peer_id.0 {
                    return None;
                }
            }
            (Opcode::DATA_V1, None) => {}
            _ => return None,
        }
        let (packet_id, payload) = self.codec.decode(aad, sealed)?;
        Some(Packet {
            opcode,
            key_id,
            peer_id: self.peer_id.unwrap_or_default(),
            id: packet_id,
            payload,
            ..Packet::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::{DataCipher, SessionId, derive_key_material};

    const CLIENT: SessionId = SessionId([1; 8]);
    const SERVER: SessionId = SessionId([2; 8]);

    fn channels() -> (DataChannel, DataChannel) {
        let material = derive_key_material(
            &[3; 48], &[4; 32], &[5; 32], &[6; 32], &[7; 32], &CLIENT, &SERVER,
        );
        let cipher = DataCipher::from_name("AES-256-GCM").expect("a cipher");
        let client = DataCodec::new(&material, false, cipher, 64).expect("client codec");
        let server = DataCodec::new(&material, true, cipher, 64).expect("server codec");
        let peer_id = PeerId([9, 8, 7]);
        (
            DataChannel::new(client, 0, Some(peer_id)),
            DataChannel::new(server, 0, Some(peer_id)),
        )
    }

    #[test]
    fn a_v2_record_round_trips_under_both_slots() {
        let (mut client, mut server) = channels();
        let raw = client.encode(b"inner packet").expect("an id");
        assert_eq!(raw[0], (Opcode::DATA_V2.0 << 3));
        assert_eq!(&raw[1..4], &[9, 8, 7]);
        let packet = server.decode(&raw).expect("the server opens it");
        assert_eq!(packet.payload, b"inner packet");
        assert_eq!(packet.id, 1);
        assert_eq!(packet.peer_id, PeerId([9, 8, 7]));
    }

    #[test]
    fn a_v1_record_carries_no_peer_id() {
        let (mut client, mut server) = channels();
        client.peer_id = None;
        server.peer_id = None;
        let raw = client.encode(b"v1").expect("an id");
        assert_eq!(raw[0], (Opcode::DATA_V1.0 << 3));
        let packet = server.decode(&raw).expect("the server opens it");
        assert_eq!(packet.payload, b"v1");
    }

    #[test]
    fn a_replayed_record_is_refused_after_the_tag_verifies() {
        let (mut client, mut server) = channels();
        let raw = client.encode(b"once").expect("an id");
        assert!(server.decode(&raw).is_some());
        assert!(server.decode(&raw).is_none());
    }

    #[test]
    fn the_last_packet_id_expires_instead_of_wrapping_into_a_reused_nonce() {
        let (mut client, _server) = channels();
        client.next_packet_id = u32::MAX;
        assert!(client.encode(b"last").is_none());
        assert_eq!(client.next_packet_id, u32::MAX);
    }

    #[test]
    fn a_record_whose_version_disagrees_with_the_peer_id_is_refused() {
        let (mut client, mut server) = channels();
        let raw = client.encode(b"x").expect("an id");
        let mut v1 = raw;
        v1[0] = Opcode::DATA_V1.0 << 3;
        v1.remove(1);
        assert!(server.decode(&v1).is_none());
        server.peer_id = None;
        let (mut client, _server) = channels();
        let raw = client.encode(b"x").expect("an id");
        let mut v2 = raw;
        v2.insert(1, 0);
        assert!(server.decode(&v2).is_none());
    }

    #[test]
    fn a_foreign_peer_id_and_key_id_are_refused() {
        let (mut client, mut server) = channels();
        let raw = client.encode(b"x").expect("an id");
        let mut foreign = raw.clone();
        foreign[3] ^= 1;
        assert!(server.decode(&foreign).is_none());
        let mut wrong_key = raw;
        wrong_key[0] = (Opcode::DATA_V2.0 << 3) | 1;
        assert!(server.decode(&wrong_key).is_none());
    }
}
