//! The reliable layer under an `OpenVPN` control channel.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use super::{Opcode, Packet};

/// The reference's reliable send buffer.
pub const RELIABLE_SEND_BUFFER_SIZE: usize = 6;
/// The reference's reliable receive buffer.
pub const RELIABLE_RECEIVE_BUFFER_SIZE: usize = 12;
/// The most acknowledgments one control packet carries.
pub const RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET: usize = 4;
/// The pending-acknowledgment set size.
pub const RELIABLE_ACKNOWLEDGMENT_SET_CAPACITY: usize = 8;
/// The first retransmission interval.
pub const RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(2);
/// The retransmission interval ceiling.
pub const RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(60);
/// How many higher acknowledgments force a retransmission.
pub const RELIABLE_FAST_RETRANSMISSION_ACK_THRESHOLD: u32 = 3;

#[derive(Clone, Debug)]
struct InFlightPacket {
    packet: Packet,
    retransmission_deadline: Option<Duration>,
    higher_packet_acknowledges: u32,
    retransmission_count: u32,
}

impl InFlightPacket {
    fn schedule_for_retransmission(&mut self, now: Duration) {
        self.retransmission_count = self.retransmission_count.saturating_add(1);
        let shift = self.retransmission_count.saturating_sub(1).min(5);
        let interval = (RELIABLE_INITIAL_RETRANSMISSION_TIMEOUT * (1u32 << shift))
            .min(RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT);
        self.retransmission_deadline = Some(now.saturating_add(interval));
    }
}

/// What the sender remembers about packets the peer has not acknowledged yet.
#[derive(Clone, Debug, Default)]
pub struct OutgoingReliableState {
    in_flight_packets: Vec<InFlightPacket>,
    pending_acknowledgment_ids: BTreeSet<u32>,
}

impl OutgoingReliableState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take a send-buffer slot and the oldest acknowledgments it can carry.
    ///
    /// A full buffer returns `None`; a callback error returns the
    /// acknowledgment ids it took.
    pub fn insert_outgoing_packet<E>(
        &mut self,
        maximum_acknowledgments: usize,
        new_packet: impl FnOnce(&[u32]) -> Result<Packet, E>,
    ) -> Result<Option<&Packet>, E> {
        if self.in_flight_packets.len() >= RELIABLE_SEND_BUFFER_SIZE {
            return Ok(None);
        }
        let acknowledgment_ids = self.take_acknowledgment_ids(maximum_acknowledgments);
        let packet = match new_packet(&acknowledgment_ids) {
            Ok(packet) => packet,
            Err(error) => {
                self.return_acknowledgment_ids(&acknowledgment_ids);
                return Err(error);
            }
        };
        let packet_id = packet.id;
        assert!(self.insert_packet(packet));
        Ok(self
            .in_flight_packets
            .iter()
            .find(|entry| entry.packet.id == packet_id)
            .map(|entry| &entry.packet))
    }

    /// Apply the acknowledgments one packet carries and queue its id.
    pub fn on_incoming_packet(&mut self, packet: &Packet) {
        if packet.opcode != Opcode::ACK_V1
            && self.pending_acknowledgment_ids.len() < RELIABLE_ACKNOWLEDGMENT_SET_CAPACITY
        {
            self.pending_acknowledgment_ids.insert(packet.id);
        }
        let acknowledgments = &packet.acknowledgment_ids;
        self.in_flight_packets.retain_mut(|in_flight| {
            if acknowledgments.contains(&in_flight.packet.id) {
                return false;
            }
            let mut higher = 0u32;
            for &acknowledged_id in acknowledgments {
                if acknowledged_id > in_flight.packet.id {
                    higher = higher.saturating_add(1);
                }
            }
            in_flight.higher_packet_acknowledges =
                in_flight.higher_packet_acknowledges.saturating_add(higher);
            true
        });
    }

    #[must_use]
    pub fn pending_acknowledgment_count(&self) -> usize {
        self.pending_acknowledgment_ids.len()
    }

    /// Remove and return the lowest pending acknowledgment ids.
    pub fn take_acknowledgment_ids(&mut self, maximum_count: usize) -> Vec<u32> {
        let mut acknowledgment_ids =
            Vec::with_capacity(maximum_count.min(self.pending_acknowledgment_ids.len()));
        while acknowledgment_ids.len() < maximum_count {
            let Some(acknowledged_id) = self.pending_acknowledgment_ids.pop_first() else {
                break;
            };
            acknowledgment_ids.push(acknowledged_id);
        }
        acknowledgment_ids
    }

    /// Put acknowledgment ids back after the packet that carried them failed.
    pub fn return_acknowledgment_ids(&mut self, acknowledgment_ids: &[u32]) {
        for &acknowledged_id in acknowledgment_ids {
            let pending = self.pending_acknowledgment_ids.contains(&acknowledged_id);
            if !pending
                && self.pending_acknowledgment_ids.len() >= RELIABLE_ACKNOWLEDGMENT_SET_CAPACITY
            {
                return;
            }
            self.pending_acknowledgment_ids.insert(acknowledged_id);
        }
    }

    #[must_use]
    pub fn has_in_flight_packets(&self) -> bool {
        !self.in_flight_packets.is_empty()
    }

    /// The send-buffer slots in use.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_packets.len()
    }

    /// Store a packet already built and carrying its acknowledgments. A full
    /// buffer refuses it, leaving the caller to return the acknowledgments.
    pub fn insert_packet(&mut self, packet: Packet) -> bool {
        if self.in_flight_packets.len() >= RELIABLE_SEND_BUFFER_SIZE {
            return false;
        }
        let packet_id = packet.id;
        let position = self
            .in_flight_packets
            .partition_point(|entry| entry.packet.id <= packet_id);
        self.in_flight_packets.insert(
            position,
            InFlightPacket {
                packet,
                retransmission_deadline: None,
                higher_packet_acknowledges: 0,
                retransmission_count: 0,
            },
        );
        debug_assert!(
            self.in_flight_packets
                .iter()
                .any(|entry| entry.packet.id == packet_id)
        );
        true
    }

    /// Schedule and return every packet whose timer expired or that a fast
    /// retransmission threshold armed.
    pub(crate) fn schedule_ready_to_send(&mut self, now: Duration) -> u64 {
        let mut ready = 0u64;
        for (index, in_flight) in self.in_flight_packets.iter_mut().enumerate() {
            let expired = in_flight
                .retransmission_deadline
                .is_none_or(|deadline| deadline <= now);
            let fast =
                in_flight.higher_packet_acknowledges >= RELIABLE_FAST_RETRANSMISSION_ACK_THRESHOLD;
            if expired || fast {
                in_flight.schedule_for_retransmission(now);
                ready |= 1u64 << index;
            }
        }
        ready
    }

    pub(crate) fn ready_packet(&self, index: usize) -> &Packet {
        &self.in_flight_packets[index].packet
    }

    /// Schedule and return every packet whose timer expired or that a fast
    /// retransmission threshold armed.
    pub fn packets_ready_to_send(&mut self, now: Duration) -> Vec<&Packet> {
        let mut ready = self.schedule_ready_to_send(now);
        let mut packets = Vec::with_capacity(ready.count_ones() as usize);
        while ready != 0 {
            let index = ready.trailing_zeros() as usize;
            ready &= ready - 1;
            packets.push(&self.in_flight_packets[index].packet);
        }
        packets
    }
}

/// What the receiver remembers about packets that have not been read in order.
#[derive(Clone, Debug, Default)]
pub struct IncomingReliableState {
    pending_packets: VecDeque<Packet>,
    last_consumed_id: u32,
}

impl IncomingReliableState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffer a packet that is new, inside the receive window and not a copy.
    pub fn try_insert_incoming_packet(&mut self, packet: Packet) -> bool {
        if packet.id <= self.last_consumed_id {
            return false;
        }
        if self
            .pending_packets
            .iter()
            .any(|pending| pending.id == packet.id)
        {
            return false;
        }
        let next_expected_id = self.last_consumed_id.wrapping_add(1);
        if packet.id.wrapping_sub(next_expected_id) >= RELIABLE_RECEIVE_BUFFER_SIZE as u32 {
            return false;
        }
        if self.pending_packets.len() >= RELIABLE_RECEIVE_BUFFER_SIZE {
            return false;
        }
        let position = self
            .pending_packets
            .iter()
            .position(|pending| pending.id > packet.id)
            .unwrap_or(self.pending_packets.len());
        self.pending_packets.insert(position, packet);
        true
    }

    fn ordered_run(&self) -> usize {
        let mut expected = self.last_consumed_id;
        let mut run = 0usize;
        for packet in &self.pending_packets {
            let next = expected.wrapping_add(1);
            if packet.id != next {
                break;
            }
            expected = next;
            run += 1;
        }
        run
    }

    /// Return the longest run of packets that starts at the next expected id.
    pub fn next_ordered_sequence(&mut self) -> Vec<Packet> {
        let mut expected = self.last_consumed_id;
        let Some(front) = self.pending_packets.front() else {
            return Vec::new();
        };
        if front.id != expected.wrapping_add(1) {
            return Vec::new();
        }
        let mut ready = Vec::with_capacity(self.pending_packets.len());
        while let Some(packet) = self.pending_packets.front() {
            let next = expected.wrapping_add(1);
            if packet.id != next {
                break;
            }
            expected = next;
            ready.push(self.pending_packets.pop_front().unwrap());
        }
        self.last_consumed_id = expected;
        ready
    }

    pub(crate) fn drain_ordered_sequence(&mut self, mut sink: impl FnMut(Packet)) {
        let run = self.ordered_run();
        if run == 0 {
            return;
        }
        self.last_consumed_id = self.last_consumed_id.wrapping_add(run as u32);
        for _ in 0..run {
            sink(self.pending_packets.pop_front().unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(id: u32) -> Packet {
        Packet {
            opcode: Opcode::CONTROL_V1,
            id,
            payload: id.to_be_bytes().to_vec(),
            ..Packet::default()
        }
    }

    fn acknowledgment(ids: &[u32]) -> Packet {
        Packet {
            opcode: Opcode::ACK_V1,
            acknowledgment_ids: ids.to_vec(),
            ..Packet::default()
        }
    }

    #[test]
    fn the_send_buffer_holds_six_packets_and_spends_nothing_when_full() {
        let mut outgoing = OutgoingReliableState::new();
        let mut created = 0;
        for id in 1..=RELIABLE_SEND_BUFFER_SIZE as u32 {
            let packet = outgoing
                .insert_outgoing_packet(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |_| {
                    Ok::<_, ()>(packet(id))
                })
                .unwrap()
                .expect("a free slot");
            assert_eq!(packet.id, id);
            created += 1;
        }
        assert_eq!(created, RELIABLE_SEND_BUFFER_SIZE);
        assert!(
            outgoing
                .insert_outgoing_packet(
                    RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET,
                    |_| -> Result<Packet, ()> { panic!("a full buffer must not build a packet") },
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_acknowledgment_removes_an_in_flight_packet() {
        let mut outgoing = OutgoingReliableState::new();
        outgoing
            .insert_outgoing_packet(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |_| {
                Ok::<_, ()>(packet(1))
            })
            .unwrap();
        assert!(outgoing.has_in_flight_packets());
        outgoing.on_incoming_packet(&acknowledgment(&[1]));
        assert!(!outgoing.has_in_flight_packets());
    }

    #[test]
    fn a_pending_acknowledgment_set_keeps_the_lowest_eight_and_takes_the_lowest_four() {
        let mut outgoing = OutgoingReliableState::new();
        for id in 1..=10 {
            outgoing.on_incoming_packet(&packet(id));
        }
        assert_eq!(
            outgoing.pending_acknowledgment_count(),
            RELIABLE_ACKNOWLEDGMENT_SET_CAPACITY
        );
        assert_eq!(outgoing.take_acknowledgment_ids(4), [1, 2, 3, 4]);
        assert_eq!(outgoing.pending_acknowledgment_count(), 4);
        outgoing.return_acknowledgment_ids(&[1, 2]);
        assert_eq!(outgoing.take_acknowledgment_ids(8), [1, 2, 5, 6, 7, 8]);
    }

    #[test]
    fn a_pure_acknowledgment_is_never_queued_for_acknowledgment() {
        let mut outgoing = OutgoingReliableState::new();
        outgoing.on_incoming_packet(&acknowledgment(&[7]));
        assert_eq!(outgoing.pending_acknowledgment_count(), 0);
    }

    #[test]
    fn a_failed_insert_returns_the_acknowledgments_it_took() {
        let mut outgoing = OutgoingReliableState::new();
        outgoing.on_incoming_packet(&packet(4));
        let result = outgoing.insert_outgoing_packet(
            RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET,
            |acknowledgment_ids| {
                assert_eq!(acknowledgment_ids, [4]);
                Err::<Packet, _>("no packet")
            },
        );
        assert_eq!(result.err(), Some("no packet"));
        assert_eq!(outgoing.pending_acknowledgment_count(), 1);
        assert_eq!(outgoing.take_acknowledgment_ids(1), [4]);
    }

    #[test]
    fn retransmission_doubles_from_two_seconds_and_stops_at_sixty() {
        let mut outgoing = OutgoingReliableState::new();
        outgoing
            .insert_outgoing_packet(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |_| {
                Ok::<_, ()>(packet(1))
            })
            .unwrap();
        let mut now = Duration::ZERO;
        let mut interval = Duration::from_secs(2);
        for _ in 0..8 {
            assert_eq!(
                outgoing
                    .packets_ready_to_send(now)
                    .iter()
                    .map(|packet| packet.id)
                    .collect::<Vec<_>>(),
                [1]
            );
            assert_eq!(
                outgoing
                    .packets_ready_to_send(now + interval.saturating_sub(Duration::from_millis(1)))
                    .len(),
                0
            );
            now += interval;
            interval = (interval * 2).min(RELIABLE_MAXIMUM_RETRANSMISSION_TIMEOUT);
        }
    }

    #[test]
    fn three_higher_acknowledgments_force_a_retransmission() {
        let mut outgoing = OutgoingReliableState::new();
        outgoing
            .insert_outgoing_packet(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |_| {
                Ok::<_, ()>(packet(1))
            })
            .unwrap();
        outgoing
            .insert_outgoing_packet(RELIABLE_MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET, |_| {
                Ok::<_, ()>(packet(2))
            })
            .unwrap();
        let _ = outgoing.packets_ready_to_send(Duration::ZERO);
        outgoing.on_incoming_packet(&acknowledgment(&[3]));
        outgoing.on_incoming_packet(&acknowledgment(&[4]));
        assert!(
            outgoing
                .packets_ready_to_send(Duration::from_millis(1))
                .iter()
                .all(|packet| packet.id != 1)
        );
        outgoing.on_incoming_packet(&acknowledgment(&[5]));
        assert_eq!(
            outgoing
                .packets_ready_to_send(Duration::from_millis(1))
                .iter()
                .map(|packet| packet.id)
                .collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[test]
    fn the_receive_window_takes_the_next_twelve_ids_and_rejects_the_thirteenth() {
        let mut incoming = IncomingReliableState::new();
        assert!(incoming.try_insert_incoming_packet(packet(12)));
        assert!(!incoming.try_insert_incoming_packet(packet(13)));
        assert!(incoming.try_insert_incoming_packet(packet(1)));
        assert!(!incoming.try_insert_incoming_packet(packet(1)));
    }

    #[test]
    fn the_receive_buffer_holds_twelve_and_orders_the_next_run() {
        let mut incoming = IncomingReliableState::new();
        for id in (1..=RELIABLE_RECEIVE_BUFFER_SIZE as u32).rev() {
            assert!(incoming.try_insert_incoming_packet(packet(id)));
        }
        assert_eq!(
            incoming
                .next_ordered_sequence()
                .iter()
                .map(|packet| packet.id)
                .collect::<Vec<_>>(),
            (1..=RELIABLE_RECEIVE_BUFFER_SIZE as u32).collect::<Vec<_>>()
        );
        assert_eq!(incoming.next_ordered_sequence().len(), 0);
    }

    #[test]
    fn a_packet_beyond_the_next_run_waits_for_the_gap_to_fill() {
        let mut incoming = IncomingReliableState::new();
        assert!(incoming.try_insert_incoming_packet(packet(3)));
        assert!(incoming.try_insert_incoming_packet(packet(1)));
        assert_eq!(
            incoming
                .next_ordered_sequence()
                .iter()
                .map(|packet| packet.id)
                .collect::<Vec<_>>(),
            [1]
        );
        assert!(incoming.try_insert_incoming_packet(packet(2)));
        assert_eq!(
            incoming
                .next_ordered_sequence()
                .iter()
                .map(|packet| packet.id)
                .collect::<Vec<_>>(),
            [2, 3]
        );
    }
}
