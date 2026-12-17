//! The session ids, key id and packet-id counters one control channel owns.

use super::{Opcode, Packet, SessionId};

/// The highest key id a control channel uses before wrapping to one.
pub const KEY_ID_MAX_VALUE: u8 = 7;

/// Why a control packet cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    MissingRemoteSessionId,
    PacketIdExpired,
    InvalidOpcode,
}

/// Where a key state is in its negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NegotiationState {
    #[default]
    Initial,
    PreStart,
    Start,
    ControlReady,
}

/// The local and remote session ids, key id and packet-id counters.
#[derive(Clone, Debug)]
pub struct SessionManager {
    key_id: u8,
    local_session_id: SessionId,
    remote_session_id: SessionId,
    has_remote_session_id: bool,
    local_control_packet_id: u32,
    local_data_packet_id: u32,
    negotiation_state: NegotiationState,
}

impl SessionManager {
    #[must_use]
    pub fn new(local_session_id: SessionId) -> Self {
        Self {
            key_id: 0,
            local_session_id,
            remote_session_id: SessionId::default(),
            has_remote_session_id: false,
            local_control_packet_id: 1,
            local_data_packet_id: 1,
            negotiation_state: NegotiationState::Initial,
        }
    }

    #[must_use]
    pub fn local_session_id(&self) -> SessionId {
        self.local_session_id
    }

    #[must_use]
    pub fn remote_session_id(&self) -> Option<SessionId> {
        self.has_remote_session_id.then_some(self.remote_session_id)
    }

    /// Validate the remote session id a packet acknowledges with.
    #[must_use]
    pub fn validate_incoming_remote_session_id(&self, packet: &Packet) -> bool {
        if packet.acknowledgment_ids.is_empty() {
            return true;
        }
        if packet.remote_session_id == SessionId::default() {
            return false;
        }
        packet.remote_session_id == self.local_session_id
    }

    /// Validate the local session id a packet addresses.
    #[must_use]
    pub fn validate_incoming_local_session_id(&self, packet: &Packet) -> bool {
        self.has_remote_session_id && packet.local_session_id == self.remote_session_id
    }

    pub fn set_remote_session_id(&mut self, remote_session_id: SessionId) {
        self.remote_session_id = remote_session_id;
        self.has_remote_session_id = true;
    }

    #[must_use]
    pub fn current_key_id(&self) -> u8 {
        self.key_id
    }

    #[must_use]
    pub fn negotiation_state(&self) -> NegotiationState {
        self.negotiation_state
    }

    pub fn set_negotiation_state(&mut self, negotiation_state: NegotiationState) {
        self.negotiation_state = negotiation_state;
    }

    /// Build the session the next key state negotiates on.
    #[must_use]
    pub fn new_renegotiation_session_manager(&self, key_id: u8) -> Self {
        Self {
            key_id,
            local_session_id: self.local_session_id,
            remote_session_id: self.remote_session_id,
            has_remote_session_id: self.has_remote_session_id,
            local_control_packet_id: 1,
            local_data_packet_id: 1,
            negotiation_state: NegotiationState::Start,
        }
    }

    /// Build the soft-reset packet a new key state sends as its packet id zero.
    pub fn new_soft_reset_packet(&self) -> Result<Packet, SessionError> {
        if !self.has_remote_session_id {
            return Err(SessionError::MissingRemoteSessionId);
        }
        Ok(Packet {
            opcode: Opcode::CONTROL_SOFT_RESET_V1,
            key_id: self.key_id,
            local_session_id: self.local_session_id,
            remote_session_id: self.remote_session_id,
            id: 0,
            ..Packet::default()
        })
    }

    /// Build the client's hard-reset packet. Its packet id is zero and it
    /// carries neither acknowledgments nor a remote session id yet.
    #[must_use]
    pub fn new_hard_reset_client_v2_packet(&self) -> Packet {
        Packet {
            opcode: Opcode::CONTROL_HARD_RESET_CLIENT_V2,
            key_id: self.key_id,
            local_session_id: self.local_session_id,
            id: 0,
            ..Packet::default()
        }
    }

    /// Build the server's hard-reset packet, which carries acknowledgments.
    pub fn new_hard_reset_server_v2_packet(
        &self,
        acknowledgment_ids: &[u32],
    ) -> Result<Packet, SessionError> {
        let mut packet = Packet {
            opcode: Opcode::CONTROL_HARD_RESET_SERVER_V2,
            key_id: self.key_id,
            local_session_id: self.local_session_id,
            acknowledgment_ids: acknowledgment_ids.to_vec(),
            id: 0,
            ..Packet::default()
        };
        if !packet.acknowledgment_ids.is_empty() {
            if !self.has_remote_session_id {
                return Err(SessionError::MissingRemoteSessionId);
            }
            packet.remote_session_id = self.remote_session_id;
        }
        Ok(packet)
    }

    /// Build the dedicated acknowledgment packet.
    pub fn new_acknowledgment_packet(
        &self,
        acknowledgment_ids: &[u32],
    ) -> Result<Packet, SessionError> {
        if !self.has_remote_session_id {
            return Err(SessionError::MissingRemoteSessionId);
        }
        Ok(Packet {
            opcode: Opcode::ACK_V1,
            key_id: self.key_id,
            local_session_id: self.local_session_id,
            acknowledgment_ids: acknowledgment_ids.to_vec(),
            remote_session_id: self.remote_session_id,
            ..Packet::default()
        })
    }

    pub(crate) fn new_acknowledgment_packet_owned(&self, acknowledgment_ids: Vec<u32>) -> Packet {
        debug_assert!(self.has_remote_session_id);
        Packet {
            opcode: Opcode::ACK_V1,
            key_id: self.key_id,
            local_session_id: self.local_session_id,
            acknowledgment_ids,
            remote_session_id: self.remote_session_id,
            ..Packet::default()
        }
    }

    #[must_use]
    pub fn next_local_control_packet_id(&self) -> u32 {
        self.local_control_packet_id
    }

    /// Build the next control packet and spend its packet id.
    pub fn new_control_packet(
        &mut self,
        opcode: Opcode,
        payload: &[u8],
    ) -> Result<Packet, SessionError> {
        if !opcode.is_control() {
            return Err(SessionError::InvalidOpcode);
        }
        if self.local_control_packet_id == u32::MAX {
            return Err(SessionError::PacketIdExpired);
        }
        let id = self.local_control_packet_id;
        self.local_control_packet_id += 1;
        let mut packet = Packet::new(opcode, self.key_id, payload.to_vec());
        packet.local_session_id = self.local_session_id;
        packet.id = id;
        if self.has_remote_session_id {
            packet.remote_session_id = self.remote_session_id;
        }
        Ok(packet)
    }

    /// Spend `count` consecutive data packet ids.
    pub fn new_data_packet_ids(
        &mut self,
        opcode: Opcode,
        count: usize,
    ) -> Result<Vec<u32>, SessionError> {
        if !opcode.is_data() {
            return Err(SessionError::InvalidOpcode);
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let available = u64::from(u32::MAX) - u64::from(self.local_data_packet_id);
        if count as u64 > available {
            return Err(SessionError::PacketIdExpired);
        }
        let first = self.local_data_packet_id;
        self.local_data_packet_id += count as u32;
        Ok((0..count as u32).map(|offset| first + offset).collect())
    }
}

/// The key id after this one, wrapping from seven to one.
#[must_use]
pub const fn next_key_id(key_id: u8) -> u8 {
    if key_id >= KEY_ID_MAX_VALUE {
        1
    } else {
        key_id + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: SessionId = SessionId([1, 2, 3, 4, 5, 6, 7, 8]);
    const REMOTE: SessionId = SessionId([8, 7, 6, 5, 4, 3, 2, 1]);

    fn acknowledged(remote_session_id: SessionId) -> Packet {
        Packet {
            acknowledgment_ids: vec![3],
            remote_session_id,
            ..Packet::default()
        }
    }

    #[test]
    fn a_new_session_starts_at_control_and_data_packet_one() {
        let session = SessionManager::new(LOCAL);
        assert_eq!(session.local_session_id(), LOCAL);
        assert_eq!(session.remote_session_id(), None);
        assert_eq!(session.current_key_id(), 0);
        assert_eq!(session.negotiation_state(), NegotiationState::Initial);
        assert_eq!(session.next_local_control_packet_id(), 1);
    }

    #[test]
    fn a_control_packet_spends_its_id_and_carries_the_known_remote_id() {
        let mut session = SessionManager::new(LOCAL);
        let first = session
            .new_control_packet(Opcode::CONTROL_V1, b"hello")
            .unwrap();
        assert_eq!(first.id, 1);
        assert_eq!(first.local_session_id, LOCAL);
        assert_eq!(first.remote_session_id, SessionId::default());
        assert_eq!(first.payload, b"hello");
        session.set_remote_session_id(REMOTE);
        let second = session
            .new_control_packet(Opcode::CONTROL_V1, b"world")
            .unwrap();
        assert_eq!(second.id, 2);
        assert_eq!(second.remote_session_id, REMOTE);
    }

    #[test]
    fn a_non_control_opcode_does_not_build_a_control_packet() {
        let mut session = SessionManager::new(LOCAL);
        assert_eq!(
            session.new_control_packet(Opcode::DATA_V2, b"x"),
            Err(SessionError::InvalidOpcode)
        );
        assert_eq!(session.next_local_control_packet_id(), 1);
    }

    #[test]
    fn a_control_id_at_the_maximum_expires_without_spending_it() {
        let mut session = SessionManager::new(LOCAL);
        session.local_control_packet_id = u32::MAX - 1;
        assert_eq!(
            session
                .new_control_packet(Opcode::CONTROL_V1, b"last")
                .unwrap()
                .id,
            u32::MAX - 1
        );
        assert_eq!(
            session.new_control_packet(Opcode::CONTROL_V1, b"none"),
            Err(SessionError::PacketIdExpired)
        );
        assert_eq!(session.next_local_control_packet_id(), u32::MAX);
    }

    #[test]
    fn the_remote_session_id_is_only_checked_when_acknowledgments_exist() {
        let mut session = SessionManager::new(LOCAL);
        assert!(session.validate_incoming_remote_session_id(&Packet::default()));
        assert!(!session.validate_incoming_remote_session_id(&acknowledged(SessionId::default())));
        assert!(!session.validate_incoming_remote_session_id(&acknowledged(REMOTE)));
        assert!(session.validate_incoming_remote_session_id(&acknowledged(LOCAL)));
        session.set_remote_session_id(REMOTE);
        let mut packet = Packet {
            local_session_id: REMOTE,
            ..Packet::default()
        };
        assert!(session.validate_incoming_local_session_id(&packet));
        packet.local_session_id = LOCAL;
        assert!(!session.validate_incoming_local_session_id(&packet));
    }

    #[test]
    fn the_soft_reset_is_packet_zero_and_needs_the_remote_id() {
        let mut session = SessionManager::new(LOCAL);
        assert_eq!(
            session.new_soft_reset_packet(),
            Err(SessionError::MissingRemoteSessionId)
        );
        session.set_remote_session_id(REMOTE);
        let packet = session.new_soft_reset_packet().unwrap();
        assert_eq!(packet.opcode, Opcode::CONTROL_SOFT_RESET_V1);
        assert_eq!(packet.id, 0);
        assert_eq!(packet.local_session_id, LOCAL);
        assert_eq!(packet.remote_session_id, REMOTE);
    }

    #[test]
    fn the_server_hard_reset_needs_the_remote_id_only_for_acknowledgments() {
        let mut session = SessionManager::new(LOCAL);
        let bare = session.new_hard_reset_server_v2_packet(&[]).unwrap();
        assert_eq!(bare.opcode, Opcode::CONTROL_HARD_RESET_SERVER_V2);
        assert_eq!(bare.id, 0);
        assert_eq!(bare.remote_session_id, SessionId::default());
        assert_eq!(
            session.new_hard_reset_server_v2_packet(&[2]),
            Err(SessionError::MissingRemoteSessionId)
        );
        session.set_remote_session_id(REMOTE);
        let acknowledged = session.new_hard_reset_server_v2_packet(&[2]).unwrap();
        assert_eq!(acknowledged.acknowledgment_ids, [2]);
        assert_eq!(acknowledged.remote_session_id, REMOTE);
    }

    #[test]
    fn the_acknowledgment_packet_carries_both_session_ids() {
        let mut session = SessionManager::new(LOCAL);
        assert_eq!(
            session.new_acknowledgment_packet(&[1]),
            Err(SessionError::MissingRemoteSessionId)
        );
        session.set_remote_session_id(REMOTE);
        let packet = session.new_acknowledgment_packet(&[1, 2]).unwrap();
        assert_eq!(packet.opcode, Opcode::ACK_V1);
        assert_eq!(packet.acknowledgment_ids, [1, 2]);
        assert_eq!(packet.local_session_id, LOCAL);
        assert_eq!(packet.remote_session_id, REMOTE);
    }

    #[test]
    fn data_packet_ids_run_consecutively_and_expire_at_the_maximum() {
        let mut session = SessionManager::new(LOCAL);
        assert_eq!(
            session.new_data_packet_ids(Opcode::DATA_V2, 3).unwrap(),
            [1, 2, 3]
        );
        assert_eq!(
            session.new_data_packet_ids(Opcode::DATA_V2, 1).unwrap(),
            [4]
        );
        assert_eq!(
            session.new_data_packet_ids(Opcode::DATA_V2, 0).unwrap(),
            Vec::<u32>::new()
        );
        assert_eq!(
            session.new_data_packet_ids(Opcode::CONTROL_V1, 1),
            Err(SessionError::InvalidOpcode)
        );
        session.local_data_packet_id = u32::MAX;
        assert_eq!(
            session.new_data_packet_ids(Opcode::DATA_V2, 1),
            Err(SessionError::PacketIdExpired)
        );
        assert_eq!(
            session.new_data_packet_ids(Opcode::DATA_V2, 0).unwrap(),
            Vec::<u32>::new()
        );
    }

    #[test]
    fn a_renegotiated_session_keeps_the_ids_and_restarts_the_counters() {
        let mut session = SessionManager::new(LOCAL);
        session.set_remote_session_id(REMOTE);
        let _ = session.new_control_packet(Opcode::CONTROL_V1, b"old");
        let renewed = session.new_renegotiation_session_manager(3);
        assert_eq!(renewed.current_key_id(), 3);
        assert_eq!(renewed.local_session_id(), LOCAL);
        assert_eq!(renewed.remote_session_id(), Some(REMOTE));
        assert_eq!(renewed.next_local_control_packet_id(), 1);
        assert_eq!(renewed.negotiation_state(), NegotiationState::Start);
    }

    #[test]
    fn key_ids_rotate_one_through_seven_and_wrap_to_one() {
        assert_eq!(next_key_id(0), 1);
        assert_eq!(next_key_id(6), 7);
        assert_eq!(next_key_id(7), 1);
        assert_eq!(next_key_id(9), 1);
    }

    #[test]
    fn the_negotiation_state_can_be_set() {
        let mut session = SessionManager::new(LOCAL);
        session.set_negotiation_state(NegotiationState::ControlReady);
        assert_eq!(session.negotiation_state(), NegotiationState::ControlReady);
    }
}
