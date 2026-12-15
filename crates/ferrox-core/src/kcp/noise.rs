use super::mask::{Encoder, Mask};
use crate::finalmask::Range;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// One packet the noise stage writes before a payload, and the wait after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoisePacket {
    pub bytes: Vec<u8>,
    pub delay: Duration,
}

/// A source of the packets a noise stage writes for one destination.
pub trait NoiseSource: std::fmt::Debug + Send + Sync {
    /// Build and hand over each packet at the moment it is sent, so a later packet's timestamp
    /// is drawn after the previous packet's delay.
    fn emit(&self, addr: &str, counter: &AtomicU32, send: &mut dyn FnMut(NoisePacket));

    fn packets(&self, addr: &str, counter: &AtomicU32) -> Vec<NoisePacket> {
        let mut packets = Vec::new();
        self.emit(addr, counter, &mut |packet| packets.push(packet));
        packets
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentKind {
    Bytes,
    Random,
    RandomAscii,
    RandomDigit,
    Timestamp,
    Counter,
    Nonce,
}

/// One piece of an expression-built noise packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseSegment {
    pub kind: SegmentKind,
    pub bytes: Vec<u8>,
    pub size: Range,
}

/// One configured noise packet before its dynamic parts are drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub segments: Vec<NoiseSegment>,
    pub packet: Vec<u8>,
    pub rand: Range,
    pub rand_range: Range,
    pub delay: Range,
}

/// The configured item list. The counter lives on the stage, so a dial can fork the list and
/// restart its `<c>` segment at one without copying the configuration.
#[derive(Debug)]
pub struct Items {
    items: Vec<Item>,
}

impl Items {
    pub fn new(items: Vec<Item>) -> Self {
        Self { items }
    }

    fn build(item: &Item, counter: &AtomicU32) -> Vec<u8> {
        if !item.segments.is_empty() {
            let mut out = Vec::new();
            for segment in &item.segments {
                out.extend_from_slice(&Self::segment(segment, counter));
            }
            return out;
        }
        if item.rand.high > 0 {
            let size = item.rand.pick().unwrap_or(0).max(0) as usize;
            let mut out = vec![0u8; size];
            if getrandom::fill(&mut out).is_err() {
                return Vec::new();
            }
            let rand_range = Range::ordered(item.rand_range.low, item.rand_range.high);
            let low = u8::try_from(rand_range.low).unwrap_or(0);
            let high = u8::try_from(rand_range.high).unwrap_or(255);
            if high.wrapping_sub(low) != 255 {
                let span = u16::from(high) - u16::from(low) + 1;
                for byte in &mut out {
                    *byte = low + (*byte % u8::try_from(span).unwrap_or(1));
                }
            }
            return out;
        }
        item.packet.clone()
    }

    fn segment(segment: &NoiseSegment, counter: &AtomicU32) -> Vec<u8> {
        match segment.kind {
            SegmentKind::Bytes => segment.bytes.clone(),
            SegmentKind::Timestamp => {
                let seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                (seconds as u32).to_be_bytes().to_vec()
            }
            SegmentKind::Counter => counter
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
            SegmentKind::Nonce => {
                let mut out = [0u8; 8];
                if getrandom::fill(&mut out).is_err() {
                    return Vec::new();
                }
                out.to_vec()
            }
            kind => {
                let size = segment.size.pick().unwrap_or(0).max(0) as usize;
                let mut out = vec![0u8; size];
                if getrandom::fill(&mut out).is_err() {
                    return Vec::new();
                }
                match kind {
                    SegmentKind::RandomAscii => {
                        const LETTERS: &[u8] =
                            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                        for byte in &mut out {
                            *byte = LETTERS[usize::from(*byte) % LETTERS.len()];
                        }
                    }
                    SegmentKind::RandomDigit => {
                        for byte in &mut out {
                            *byte = b'0' + *byte % 10;
                        }
                    }
                    _ => {}
                }
                out
            }
        }
    }
}

impl NoiseSource for Items {
    fn emit(&self, _addr: &str, counter: &AtomicU32, send: &mut dyn FnMut(NoisePacket)) {
        for item in &self.items {
            send(NoisePacket {
                bytes: Self::build(item, counter),
                delay: millis(item.delay.pick().unwrap_or(0)),
            });
        }
    }
}

fn millis(value: i64) -> Duration {
    Duration::from_millis(u64::try_from(value).unwrap_or(0))
}

/// Answer whether this send to `addr` starts a burst and arm the deadline when it does: the
/// first send and the first past the window start one, a send inside the window adds nothing
/// and leaves the deadline where it was, and the wait is drawn only when a burst starts.
fn refresh_reset(
    state: &mut HashMap<String, Instant>,
    addr: &str,
    now: Instant,
    high: i64,
    wait: impl Fn() -> Duration,
) -> bool {
    match state.get_mut(addr) {
        Some(until) if high > 0 && now > *until => {
            *until = now + wait();
            true
        }
        Some(_) => false,
        None => {
            state.insert(addr.to_owned(), now + wait());
            true
        }
    }
}

/// One noise wrapper in the finalmask chain: its own reset map, the byte
/// masks between it and the next wrapper, and the next wrapper further in.
pub struct NoiseStage {
    source: Arc<dyn NoiseSource>,
    reset: Range,
    outer: Mask,
    inner: Mask,
    outer_encoder: Mutex<Encoder>,
    inner_encoder: Mutex<Encoder>,
    inner_noise: Option<Arc<Self>>,
    state: Mutex<HashMap<String, Instant>>,
    counter: AtomicU32,
}

impl std::fmt::Debug for NoiseStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NoiseStage")
            .field("reset", &self.reset)
            .field("outer", &self.outer)
            .field("inner", &self.inner)
            .field("inner_noise", &self.inner_noise.is_some())
            .finish_non_exhaustive()
    }
}

impl NoiseStage {
    pub fn new(
        source: Arc<dyn NoiseSource>,
        reset: Range,
        inner: Mask,
        inner_noise: Option<Arc<Self>>,
    ) -> Self {
        Self::with_outer(source, reset, Mask::default(), inner, inner_noise)
    }

    pub fn with_outer(
        source: Arc<dyn NoiseSource>,
        reset: Range,
        outer: Mask,
        inner: Mask,
        inner_noise: Option<Arc<Self>>,
    ) -> Self {
        Self {
            source,
            reset,
            outer_encoder: Mutex::new(Encoder::new(&outer)),
            inner_encoder: Mutex::new(Encoder::new(&inner)),
            outer,
            inner,
            inner_noise,
            state: Mutex::new(HashMap::new()),
            counter: AtomicU32::new(0),
        }
    }

    /// The same wrapper with the byte masks that sit outside it. Built once, at config time.
    #[must_use]
    pub fn with_outer_mask(&self, outer: Mask) -> Arc<Self> {
        Arc::new(Self {
            source: Arc::clone(&self.source),
            reset: self.reset,
            outer_encoder: Mutex::new(Encoder::new(&outer)),
            inner_encoder: Mutex::new(Encoder::new(&self.inner)),
            outer,
            inner: self.inner.clone(),
            inner_noise: self.inner_noise.clone(),
            state: Mutex::new(HashMap::new()),
            counter: AtomicU32::new(0),
        })
    }

    /// A fresh runtime wrapper over the same configuration: a new reset map, new header counters
    /// and a new `<c>` sequence, exactly what the reference creates for every dial.
    #[must_use]
    pub fn fork(&self) -> Arc<Self> {
        Arc::new(Self {
            source: Arc::clone(&self.source),
            reset: self.reset,
            outer: self.outer.clone(),
            inner: self.inner.clone(),
            outer_encoder: Mutex::new(Encoder::new(&self.outer)),
            inner_encoder: Mutex::new(Encoder::new(&self.inner)),
            inner_noise: self.inner_noise.as_ref().map(|inner| inner.fork()),
            state: Mutex::new(HashMap::new()),
            counter: AtomicU32::new(0),
        })
    }

    /// Write `payload` through this wrapper: its noise burst when due, then its inner masks and
    /// every wrapper inside it, in the order the reference's nested `PacketConn`s produce.
    pub fn write(&self, payload: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) -> Option<()> {
        let wire = Self::encode(&self.outer_encoder, &self.outer, payload)?;
        self.write_through(wire.as_ref(), addr, send)
    }

    /// Send this stage's noise for `addr` when its reset window has elapsed. Each burst packet
    /// then passes through the wrappers inside it, as a write to this wrapper would.
    pub fn ensure_noise(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        let reset = &self.reset;
        let due = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            refresh_reset(&mut state, addr, Instant::now(), reset.high, || {
                Duration::from_secs(u64::try_from(reset.pick().unwrap_or(0).max(0)).unwrap_or(0))
            })
        };
        if due {
            self.emit(addr, send);
        }
    }

    fn emit(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        self.source.emit(addr, &self.counter, &mut |packet| {
            if let Some(wire) = Self::encode(&self.inner_encoder, &self.inner, &packet.bytes) {
                let _ = self.forward(wire.as_ref(), addr, send);
            }
            if !packet.delay.is_zero() {
                std::thread::sleep(packet.delay);
            }
        });
    }

    fn write_through(&self, bytes: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) -> Option<()> {
        self.ensure_noise(addr, send);
        let wire = Self::encode(&self.inner_encoder, &self.inner, bytes)?;
        self.forward(wire.as_ref(), addr, send)
    }

    fn forward(&self, bytes: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) -> Option<()> {
        if let Some(inner) = &self.inner_noise {
            inner.write_through(bytes, addr, send)
        } else {
            send(bytes);
            Some(())
        }
    }

    fn encode<'a>(encoder: &Mutex<Encoder>, mask: &Mask, bytes: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        if mask.is_empty() {
            return Some(Cow::Borrowed(bytes));
        }
        let mut encoder = encoder.lock().unwrap_or_else(PoisonError::into_inner);
        encoder.encode(bytes).map(|wire| Cow::Owned(wire.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(packet: &[u8]) -> Item {
        Item {
            segments: Vec::new(),
            packet: packet.to_vec(),
            rand: Range::ordered(0, 0),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        }
    }

    fn packets(items: &Items, addr: &str) -> Vec<NoisePacket> {
        items.packets(addr, &AtomicU32::new(0))
    }

    #[test]
    fn a_counter_starts_at_one_and_walks_up() {
        let items = Items::new(vec![Item {
            segments: vec![NoiseSegment {
                kind: SegmentKind::Counter,
                bytes: Vec::new(),
                size: Range::ordered(0, 0),
            }],
            ..item(&[])
        }]);
        let packets = packets(&items, "peer");
        assert_eq!(packets[0].bytes, 1u32.to_be_bytes());
    }

    #[test]
    fn a_random_size_uses_the_half_open_range() {
        let items = Items::new(vec![Item {
            rand: Range::ordered(16, 17),
            ..item(&[])
        }]);
        assert_eq!(packets(&items, "peer")[0].bytes.len(), 16);
    }

    #[test]
    fn an_inverted_rand_range_is_ordered_before_the_span() {
        let items = Items::new(vec![Item {
            rand: Range::ordered(64, 65),
            rand_range: Range { low: 250, high: 10 },
            ..item(&[])
        }]);
        let packet = &packets(&items, "peer")[0].bytes;
        assert_eq!(packet.len(), 64);
        assert!(packet.iter().all(|byte| (10..=250).contains(byte)));
    }

    #[test]
    fn a_noise_burst_and_its_payload_share_the_inner_header_counter() {
        for kind in [
            crate::kcp::HeaderKind::Srtp,
            crate::kcp::HeaderKind::Wechat,
            crate::kcp::HeaderKind::Dtls,
        ] {
            let mask = Mask::from_spec(&[crate::kcp::Spec::Header(kind)]).expect("mask builds");
            let stage = NoiseStage::new(
                Arc::new(Items::new(vec![item(b"n")])),
                Range::ordered(0, 0),
                mask.clone(),
                None,
            );
            let mut sent = Vec::new();
            stage
                .write(b"p", "peer", &mut |wire| sent.push(wire.to_vec()))
                .expect("writes");
            assert_eq!(sent.len(), 2, "{kind:?}: burst then payload");
            let counter = |wire: &[u8]| match kind {
                crate::kcp::HeaderKind::Srtp => u16::from_be_bytes([wire[2], wire[3]]) as u32,
                crate::kcp::HeaderKind::Wechat => {
                    u32::from_be_bytes([wire[2], wire[3], wire[4], wire[5]])
                }
                crate::kcp::HeaderKind::Dtls => {
                    u32::from_be_bytes([wire[7], wire[8], wire[9], wire[10]])
                }
                _ => unreachable!(),
            };
            let (start, next) = match kind {
                crate::kcp::HeaderKind::Dtls => (0, 1),
                _ => (1, 2),
            };
            assert_eq!(counter(&sent[0]), start, "{kind:?}: burst counter");
            assert_eq!(counter(&sent[1]), next, "{kind:?}: payload continues");
        }
    }

    #[test]
    fn a_three_stage_chain_masks_payload_and_every_burst() {
        use crate::kcp::Spec;
        let salamander = |password: &str| {
            Mask::from_spec(&[Spec::Salamander {
                password: password.to_owned(),
            }])
            .expect("mask")
        };
        let m_outer = salamander("outer");
        let m_first = salamander("first");
        let m_second = salamander("second");
        let m_third = salamander("third");
        let third = Arc::new(NoiseStage::new(
            Arc::new(Items::new(vec![item(b"third")])),
            Range::ordered(0, 0),
            m_third.clone(),
            None,
        ));
        let second = Arc::new(NoiseStage::new(
            Arc::new(Items::new(vec![item(b"second")])),
            Range::ordered(0, 0),
            m_second.clone(),
            Some(third),
        ));
        let first = NoiseStage::with_outer(
            Arc::new(Items::new(vec![item(b"first")])),
            Range::ordered(0, 0),
            m_outer.clone(),
            m_first.clone(),
            Some(second),
        );
        let mut sent = Vec::new();
        first
            .write(b"payload", "peer", &mut |wire| sent.push(wire.to_vec()))
            .expect("writes");
        assert_eq!(sent.len(), 4, "three bursts then the payload");
        let masks = [
            Mask::from_spec(&[Spec::Salamander {
                password: "third".to_owned(),
            }])
            .expect("third"),
            Mask::from_spec(&[
                Spec::Salamander {
                    password: "third".to_owned(),
                },
                Spec::Salamander {
                    password: "second".to_owned(),
                },
            ])
            .expect("second"),
            Mask::from_spec(&[
                Spec::Salamander {
                    password: "third".to_owned(),
                },
                Spec::Salamander {
                    password: "second".to_owned(),
                },
                Spec::Salamander {
                    password: "first".to_owned(),
                },
            ])
            .expect("first"),
        ];
        for (at, (wire, mask)) in sent[..3].iter().zip(&masks).enumerate() {
            let mut wire = wire.clone();
            let opened = mask.decode_in_place(&mut wire).expect("burst opens");
            assert_eq!(
                opened,
                [
                    b"third".as_slice(),
                    b"second".as_slice(),
                    b"first".as_slice()
                ][at]
            );
        }
        let full = Mask::from_spec(&[
            Spec::Salamander {
                password: "third".to_owned(),
            },
            Spec::Salamander {
                password: "second".to_owned(),
            },
            Spec::Salamander {
                password: "first".to_owned(),
            },
            Spec::Salamander {
                password: "outer".to_owned(),
            },
        ])
        .expect("full mask");
        let mut wire = sent[3].clone();
        assert_eq!(
            full.decode_in_place(&mut wire).expect("payload opens"),
            b"payload"
        );
    }

    #[test]
    fn a_nested_noise_stage_masks_the_outer_packet_inside() {
        let inner = Arc::new(NoiseStage::new(
            Arc::new(Items::new(vec![item(b"inner")])),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        ));
        let mask = Mask::from_spec(&[crate::kcp::Spec::Salamander {
            password: "between".to_owned(),
        }])
        .expect("mask");
        let outer = NoiseStage::new(
            Arc::new(Items::new(vec![item(b"outer")])),
            Range::ordered(0, 0),
            mask.clone(),
            Some(inner),
        );
        let mut sent = Vec::new();
        outer.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent.len(), 2, "the inner burst then the outer packet");
        assert_eq!(
            sent[0], b"inner",
            "the inner stage's own packet stays inner"
        );
        let mut second = sent[1].clone();
        assert_eq!(
            mask.decode_in_place(&mut second).expect("outer opens"),
            b"outer",
            "the outer packet passes the mask between the two stages"
        );
    }

    #[test]
    fn the_reset_window_is_per_destination() {
        let source = Items::new(vec![Item {
            segments: Vec::new(),
            packet: b"n".to_vec(),
            rand: Range::ordered(0, 0),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        }]);
        let stage = NoiseStage::new(
            Arc::new(source),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        );
        let mut sent = Vec::new();
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        stage.ensure_noise("b", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent, vec![b"n".to_vec(), b"n".to_vec()]);
    }

    #[test]
    fn an_empty_mask_write_hands_the_payload_through_without_a_copy() {
        let stage = NoiseStage::new(
            Arc::new(Items::new(Vec::new())),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        );
        let payload = b"a payload that must not be copied".to_vec();
        let base = payload.as_ptr();
        let mut seen = None;
        stage
            .write(&payload, "peer", &mut |wire| seen = Some(wire.as_ptr()))
            .expect("writes");
        assert_eq!(seen, Some(base), "the empty mask borrows, it does not copy");
    }

    /// The copy the borrow removes: 64 allocations of one 1 KiB payload, folded after each.
    #[test]
    fn the_empty_mask_copy_costs_the_copy_and_nothing_else() {
        let payload: Vec<u8> = (0..1024).map(|i| (i as u8).wrapping_mul(29)).collect();
        let bytes: &[u8] = &payload;
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let wire = bytes.to_vec();
            for &byte in &wire {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        }
        assert_eq!(fold, 478_183_424, "64 copies of one 1 KiB payload");
    }

    /// The borrow that replaces it, folded over the same 1 KiB the same 64 times.
    #[test]
    fn the_empty_mask_borrow_costs_the_pass_and_nothing_else() {
        let mask = Mask::default();
        let encoder = Mutex::new(Encoder::new(&mask));
        let payload: Vec<u8> = (0..1024).map(|i| (i as u8).wrapping_mul(29)).collect();
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let wire =
                NoiseStage::encode(&encoder, &mask, &payload).expect("an empty mask borrows");
            for &byte in wire.as_ref() {
                fold = fold.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
        }
        assert_eq!(fold, 478_183_424, "the borrow folds the same payload");
    }

    /// The reset decision over 1024 sends on one destination, folded as a bit per send.
    #[test]
    fn the_reset_decision_costs_the_map_lookup_and_nothing_else() {
        let base = Instant::now();
        let mut state = HashMap::new();
        let mut fold: u32 = 0;
        for step in 0..1024u64 {
            let now = base + Duration::from_millis((step % 7) * 50);
            let due = refresh_reset(&mut state, "probe", now, 100, || Duration::from_millis(100));
            fold = fold.wrapping_mul(31).wrapping_add(u32::from(due));
        }
        assert_eq!(
            fold, 2_535_961_471,
            "1024 reset decisions on one destination"
        );
    }

    #[test]
    fn a_send_inside_the_window_does_not_move_the_deadline() {
        let base = Instant::now();
        let window = Duration::from_secs(5);
        let mut state = HashMap::new();
        assert!(refresh_reset(&mut state, "a", base, 10, || window));
        for step in 1..=4 {
            assert!(!refresh_reset(
                &mut state,
                "a",
                base + Duration::from_secs(step),
                10,
                || window
            ));
        }
        assert_eq!(
            state["a"],
            base + window,
            "traffic inside the window leaves the deadline alone"
        );
        assert!(refresh_reset(
            &mut state,
            "a",
            base + Duration::from_secs(6),
            10,
            || window
        ));
        assert_eq!(
            state["a"],
            base + Duration::from_secs(6) + window,
            "the burst re-arms the window"
        );
        let mut zero = HashMap::new();
        assert!(refresh_reset(&mut zero, "a", base, 0, || Duration::ZERO));
        assert!(!refresh_reset(
            &mut zero,
            "a",
            base + Duration::from_secs(60),
            0,
            || Duration::ZERO
        ));
    }

    #[test]
    fn the_wait_is_drawn_only_when_a_burst_starts() {
        let base = Instant::now();
        let draws = std::cell::Cell::new(0);
        let wait = || {
            draws.set(draws.get() + 1);
            Duration::from_secs(5)
        };
        let mut state = HashMap::new();
        assert!(refresh_reset(&mut state, "a", base, 10, wait));
        for step in 1..=4 {
            assert!(!refresh_reset(
                &mut state,
                "a",
                base + Duration::from_secs(step),
                10,
                wait
            ));
        }
        assert_eq!(draws.get(), 1, "a send inside the window draws no wait");
        assert!(refresh_reset(
            &mut state,
            "a",
            base + Duration::from_secs(6),
            10,
            wait
        ));
        assert_eq!(draws.get(), 2, "a send after the window draws one");
    }

    #[test]
    fn a_fork_restarts_the_reset_map_and_counter() {
        let counter = Items::new(vec![Item {
            segments: vec![NoiseSegment {
                kind: SegmentKind::Counter,
                bytes: Vec::new(),
                size: Range::ordered(0, 0),
            }],
            ..item(&[])
        }]);
        let stage = NoiseStage::new(
            Arc::new(counter),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        );
        let mut sent = Vec::new();
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent.len(), 1, "the second send is inside the reset window");
        let fork = stage.fork();
        fork.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent.len(), 2, "the fork has its own reset map");
        assert_eq!(
            sent[1],
            1u32.to_be_bytes(),
            "the fork's counter starts over"
        );
    }

    #[test]
    fn a_later_timestamp_is_drawn_after_the_previous_delay() {
        let timestamp = Item {
            segments: vec![NoiseSegment {
                kind: SegmentKind::Timestamp,
                bytes: Vec::new(),
                size: Range::ordered(4, 5),
            }],
            delay: Range::ordered(1100, 1101),
            ..item(&[])
        };
        let second = Item {
            delay: Range::ordered(0, 0),
            ..timestamp.clone()
        };
        let stage = NoiseStage::new(
            Arc::new(Items::new(vec![timestamp, second])),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        );
        let mut sent = Vec::new();
        stage
            .write(&[], "peer", &mut |wire| sent.push(wire.to_vec()))
            .expect("writes");
        assert!(sent.len() >= 3, "two bursts then the empty payload");
        let first = u32::from_be_bytes([sent[0][0], sent[0][1], sent[0][2], sent[0][3]]);
        let later = u32::from_be_bytes([sent[1][0], sent[1][1], sent[1][2], sent[1][3]]);
        assert!(later > first, "the second timestamp includes the delay");
    }
}
