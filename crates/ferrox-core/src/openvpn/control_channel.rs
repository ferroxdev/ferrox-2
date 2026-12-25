//! The reliable, optionally wrapped control channel under the TLS stream.

use std::collections::VecDeque;

use super::{
    AuthDigest, ControlAuth, ControlCrypt, IncomingReliableState, Opcode, OutgoingReliableState,
    Packet, RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, SessionError, SessionId, SessionManager,
    StaticKey,
};

/// How the control channel is protected on the wire.
pub enum ControlProtection {
    None,
    /// `tls-auth`: an HMAC and long-form packet id between the header and the body.
    Auth(Box<ControlAuth>),
    /// `tls-crypt`: the body encrypted under a tag derived from its own HMAC.
    Crypt(Box<ControlCrypt>),
}

impl std::fmt::Debug for ControlProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Auth(_) => f.write_str("tls-auth"),
            Self::Crypt(_) => f.write_str("tls-crypt"),
        }
    }
}

impl ControlProtection {
    /// Build the protection a `keyDirection` and a key name select.
    #[must_use]
    pub fn from_static(
        key: &StaticKey,
        direction: i8,
        digest: Option<AuthDigest>,
        crypt: bool,
    ) -> Self {
        if crypt {
            Self::Crypt(Box::new(ControlCrypt::new(key, direction)))
        } else if let Some(digest) = digest {
            Self::Auth(Box::new(ControlAuth::new(key, direction, digest)))
        } else {
            Self::None
        }
    }
}

/// Why the channel could not build a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlChannelError {
    /// The reliable send buffer is full; the caller retransmits or waits.
    SendBufferFull,
    /// The session has no remote id for a packet that must carry one.
    Session(SessionError),
    /// The packet could not be framed.
    Packet(super::PacketError),
}

/// The control channel: one TLS byte stream carried in reliable packets.
pub struct ControlChannel {
    session: SessionManager,
    outgoing: OutgoingReliableState,
    incoming: IncomingReliableState,
    protection: ControlProtection,
    readable: VecDeque<Vec<u8>>,
}

impl std::fmt::Debug for ControlChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlChannel")
            .field("key_id", &self.session.current_key_id())
            .field("protection", &self.protection)
            .field("in_flight", &self.outgoing.in_flight_count())
            .field("readable", &self.readable.len())
            .finish_non_exhaustive()
    }
}

impl ControlChannel {
    /// Build a channel with the caller-drawn local session id.
    #[must_use]
    pub fn new(local_session_id: SessionId, protection: ControlProtection) -> Self {
        Self {
            session: SessionManager::new(local_session_id),
            outgoing: OutgoingReliableState::new(),
            incoming: IncomingReliableState::new(),
            protection,
            readable: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn session(&self) -> &SessionManager {
        &self.session
    }

    #[must_use]
    pub fn session_mut(&mut self) -> &mut SessionManager {
        &mut self.session
    }

    /// Whether an acknowledgment is waiting for a packet.
    #[must_use]
    pub fn has_pending_acknowledgment(&self) -> bool {
        self.outgoing.pending_acknowledgment_count() > 0
    }

    /// The acknowledgments a frame may carry.
    #[must_use]
    pub fn pending_acknowledgment_count(&self) -> usize {
        self.outgoing.pending_acknowledgment_count()
    }

    /// Whether every reliable control packet has been acknowledged.
    #[must_use]
    pub fn has_unacknowledged_control(&self) -> bool {
        self.outgoing.in_flight_count() != 0
    }

    /// Whether a payload is ready for the TLS reader.
    #[must_use]
    pub fn has_readable(&self) -> bool {
        !self.readable.is_empty()
    }

    /// The next in-order payload, if one arrived.
    pub fn next_payload(&mut self) -> Option<Vec<u8>> {
        self.readable.pop_front()
    }

    fn encode(&mut self, raw: Vec<u8>, now_seconds: u32) -> Vec<u8> {
        match &mut self.protection {
            ControlProtection::None => raw,
            ControlProtection::Auth(auth) => auth.encode(&raw, now_seconds),
            ControlProtection::Crypt(crypt) => crypt.encode(&raw, now_seconds),
        }
    }

    /// Unwrap and parse one datagram, leaving the session check to the caller.
    pub fn decode(&mut self, raw: &[u8], _now_seconds: u32) -> Option<Packet> {
        match &mut self.protection {
            ControlProtection::None => Packet::parse(raw).ok(),
            ControlProtection::Auth(auth) => {
                let raw = auth.decode(raw)?;
                Packet::parse(&raw).ok()
            }
            ControlProtection::Crypt(crypt) => {
                let raw = crypt.decode(raw)?;
                Packet::parse(&raw).ok()
            }
        }
    }

    /// Serialize and wrap one already-built packet.
    pub fn encode_packet(
        &mut self,
        packet: &Packet,
        now_seconds: u32,
    ) -> Result<Vec<u8>, ControlChannelError> {
        let raw = packet.serialize().map_err(ControlChannelError::Packet)?;
        Ok(self.encode(raw, now_seconds))
    }

    /// Queue a control payload and return the datagram that carries it, or
    /// nothing while the six-slot send buffer is full.
    pub fn send_control(
        &mut self,
        opcode: Opcode,
        payload: &[u8],
        now_seconds: u32,
    ) -> Result<Option<Vec<u8>>, ControlChannelError> {
        if self.outgoing.in_flight_count() >= super::RELIABLE_SEND_BUFFER_SIZE {
            return Ok(None);
        }
        let acknowledgment_ids = self
            .outgoing
            .take_acknowledgment_ids(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET);
        let mut packet = match self.session.new_control_packet(opcode, payload) {
            Ok(packet) => packet,
            Err(error) => {
                self.outgoing.return_acknowledgment_ids(&acknowledgment_ids);
                return Err(ControlChannelError::Session(error));
            }
        };
        packet.acknowledgment_ids = acknowledgment_ids;
        if !packet.acknowledgment_ids.is_empty()
            && let Some(remote) = self.session.remote_session_id()
        {
            packet.remote_session_id = remote;
        }
        let encoded = match self.encode_packet(&packet, now_seconds) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.outgoing
                    .return_acknowledgment_ids(&packet.acknowledgment_ids);
                return Err(error);
            }
        };
        assert!(self.outgoing.insert_packet(packet));
        Ok(Some(encoded))
    }

    /// Queue the client hard reset, which is sent before any remote id exists.
    pub fn send_hard_reset_client(
        &mut self,
        now_seconds: u32,
    ) -> Result<Vec<u8>, ControlChannelError> {
        if self.outgoing.in_flight_count() >= super::RELIABLE_SEND_BUFFER_SIZE {
            return Err(ControlChannelError::SendBufferFull);
        }
        let packet = self.session.new_hard_reset_client_v2_packet();
        let encoded = self.encode_packet(&packet, now_seconds)?;
        assert!(self.outgoing.insert_packet(packet));
        Ok(encoded)
    }

    /// Queue the server hard reset, acknowledging the client reset that arrived.
    pub fn send_hard_reset_server(
        &mut self,
        now_seconds: u32,
    ) -> Result<Vec<u8>, ControlChannelError> {
        if self.outgoing.in_flight_count() >= super::RELIABLE_SEND_BUFFER_SIZE {
            return Err(ControlChannelError::SendBufferFull);
        }
        let acknowledgment_ids = self
            .outgoing
            .take_acknowledgment_ids(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET);
        let packet = match self
            .session
            .new_hard_reset_server_v2_packet(&acknowledgment_ids)
        {
            Ok(packet) => packet,
            Err(error) => {
                self.outgoing.return_acknowledgment_ids(&acknowledgment_ids);
                return Err(ControlChannelError::Session(error));
            }
        };
        let encoded = match self.encode_packet(&packet, now_seconds) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.outgoing
                    .return_acknowledgment_ids(&packet.acknowledgment_ids);
                return Err(error);
            }
        };
        assert!(self.outgoing.insert_packet(packet));
        Ok(encoded)
    }

    /// Send the dedicated acknowledgment packet when the set is non-empty.
    pub fn send_ack(&mut self, now_seconds: u32) -> Result<Option<Vec<u8>>, ControlChannelError> {
        if !self.has_pending_acknowledgment() {
            return Ok(None);
        }
        if self.session.remote_session_id().is_none() {
            return Err(ControlChannelError::Session(
                SessionError::MissingRemoteSessionId,
            ));
        }
        let acknowledgment_ids = self
            .outgoing
            .take_acknowledgment_ids(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET);
        let packet = self
            .session
            .new_acknowledgment_packet_owned(acknowledgment_ids);
        self.encode_packet(&packet, now_seconds).map(Some)
    }

    /// Take one decrypted control packet into the reliable layer. Returns
    /// `false` when its session ids do not belong to this channel.
    pub fn receive_control(&mut self, packet: Packet) -> bool {
        if matches!(
            packet.opcode,
            Opcode::CONTROL_HARD_RESET_CLIENT_V2 | Opcode::CONTROL_HARD_RESET_SERVER_V2
        ) {
            if packet.local_session_id == SessionId::default()
                || packet.local_session_id == self.session.local_session_id()
            {
                return false;
            }
            if self.session.remote_session_id() != Some(packet.local_session_id) {
                self.session.set_remote_session_id(packet.local_session_id);
            }
        }
        if !self.session.validate_incoming_local_session_id(&packet)
            || !self.session.validate_incoming_remote_session_id(&packet)
        {
            return false;
        }
        self.outgoing.on_incoming_packet(&packet);
        if packet.opcode.is_control() {
            self.incoming.try_insert_incoming_packet(packet);
        }
        let readable = &mut self.readable;
        self.incoming.drain_ordered_sequence(|packet| {
            if !packet.payload.is_empty() {
                readable.push_back(packet.payload);
            }
        });
        true
    }

    /// Every retransmission the clocks released.
    pub fn packets_ready_to_send(
        &mut self,
        now: std::time::Duration,
        now_seconds: u32,
    ) -> Vec<Vec<u8>> {
        let mut ready = self.outgoing.schedule_ready_to_send(now);
        let mut encoded = Vec::with_capacity(ready.count_ones() as usize);
        while ready != 0 {
            let index = ready.trailing_zeros() as usize;
            ready &= ready - 1;
            let Ok(raw) = self.outgoing.ready_packet(index).serialize() else {
                continue;
            };
            let wire = match &mut self.protection {
                ControlProtection::None => raw,
                ControlProtection::Auth(auth) => auth.encode(&raw, now_seconds),
                ControlProtection::Crypt(crypt) => crypt.encode(&raw, now_seconds),
            };
            encoded.push(wire);
        }
        encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: SessionId = SessionId([1, 2, 3, 4, 5, 6, 7, 8]);
    const REMOTE: SessionId = SessionId([8, 7, 6, 5, 4, 3, 2, 1]);

    fn key() -> StaticKey {
        StaticKey::from_material(&[7u8; 256])
    }

    #[test]
    fn a_plain_control_payload_round_trips_in_order() {
        let mut client = ControlChannel::new(LOCAL, ControlProtection::None);
        let server_id = SessionId([9; 8]);
        let reset = client.send_hard_reset_client(0).unwrap();
        let packet = Packet::parse(&reset).unwrap();
        assert_eq!(packet.opcode, Opcode::CONTROL_HARD_RESET_CLIENT_V2);
        assert_eq!(packet.id, 0);
        let mut server = ControlChannel::new(server_id, ControlProtection::None);
        assert!(server.receive_control(packet));
        assert_eq!(server.session().remote_session_id(), Some(LOCAL));
        assert!(server.has_pending_acknowledgment());
        let reset = server
            .session()
            .new_hard_reset_server_v2_packet(&[0])
            .unwrap();
        let reset = server.encode_packet(&reset, 0).unwrap();
        assert!(client.receive_control(Packet::parse(&reset).unwrap()));
        assert_eq!(client.session().remote_session_id(), Some(server_id));
        let first = client
            .send_control(Opcode::CONTROL_V1, b"one", 0)
            .unwrap()
            .unwrap();
        let second = client
            .send_control(Opcode::CONTROL_V1, b"two", 0)
            .unwrap()
            .unwrap();
        let second = Packet::parse(&second).unwrap();
        let first = Packet::parse(&first).unwrap();
        assert!(server.receive_control(second));
        assert!(!server.has_readable());
        assert!(server.receive_control(first));
        assert_eq!(server.next_payload().as_deref(), Some(b"one".as_slice()));
        assert_eq!(server.next_payload().as_deref(), Some(b"two".as_slice()));
    }

    #[test]
    fn a_tls_auth_channel_wraps_and_refuses_a_tampered_packet() {
        let key = key();
        let mut client = ControlChannel::new(
            LOCAL,
            ControlProtection::from_static(&key, 1, Some(AuthDigest::Sha256), false),
        );
        let mut server = ControlChannel::new(
            REMOTE,
            ControlProtection::from_static(&key, 0, Some(AuthDigest::Sha256), false),
        );
        let reset = client.send_hard_reset_client(0).unwrap();
        assert_ne!(reset.len(), 1 + 8 + 4);
        let packet = server.decode(&reset, 0).unwrap();
        assert_eq!(packet.local_session_id, LOCAL);
        let mut tampered = reset;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(server.decode(&tampered, 0).is_none());
    }

    #[test]
    fn a_tls_crypt_channel_round_trips_a_control_payload() {
        let key = key();
        let mut client =
            ControlChannel::new(LOCAL, ControlProtection::from_static(&key, 1, None, true));
        let mut server =
            ControlChannel::new(REMOTE, ControlProtection::from_static(&key, 0, None, true));
        let reset = client.send_hard_reset_client(0).unwrap();
        let packet = server.decode(&reset, 0).unwrap();
        assert_eq!(packet.opcode, Opcode::CONTROL_HARD_RESET_CLIENT_V2);
        assert!(server.receive_control(packet));
    }

    #[test]
    fn a_control_packet_for_another_session_is_refused() {
        let mut channel = ControlChannel::new(LOCAL, ControlProtection::None);
        channel.session_mut().set_remote_session_id(REMOTE);
        let mut packet = Packet::new(Opcode::CONTROL_V1, 0, b"x".to_vec());
        packet.local_session_id = SessionId([5; 8]);
        packet.remote_session_id = LOCAL;
        packet.id = 1;
        assert!(!channel.receive_control(packet));
    }

    #[test]
    fn a_reflected_hard_reset_cannot_adopt_this_client_as_its_peer() {
        let mut channel = ControlChannel::new(LOCAL, ControlProtection::None);
        let mut packet = Packet::new(Opcode::CONTROL_HARD_RESET_SERVER_V2, 0, Vec::new());
        packet.local_session_id = LOCAL;
        packet.id = 0;
        assert!(!channel.receive_control(packet));
        assert_eq!(channel.session().remote_session_id(), None);
    }

    #[test]
    fn a_full_send_buffer_refuses_a_hard_reset() {
        let mut channel = ControlChannel::new(LOCAL, ControlProtection::None);
        channel.session_mut().set_remote_session_id(REMOTE);
        for _ in 0..super::super::RELIABLE_SEND_BUFFER_SIZE {
            assert!(
                channel
                    .send_control(Opcode::CONTROL_V1, b"x", 0)
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(
            channel.send_hard_reset_client(0),
            Err(ControlChannelError::SendBufferFull)
        );
    }

    #[test]
    fn a_full_send_buffer_takes_no_packet_id() {
        let mut channel = ControlChannel::new(LOCAL, ControlProtection::None);
        channel.session_mut().set_remote_session_id(REMOTE);
        for _ in 0..super::super::RELIABLE_SEND_BUFFER_SIZE {
            assert!(
                channel
                    .send_control(Opcode::CONTROL_V1, b"x", 0)
                    .unwrap()
                    .is_some()
            );
        }
        let before = channel.session().next_local_control_packet_id();
        assert_eq!(channel.send_control(Opcode::CONTROL_V1, b"x", 0), Ok(None));
        assert_eq!(channel.session().next_local_control_packet_id(), before);
    }
}
