use super::mask::{Encoder, Mask};
use crate::finalmask::Range;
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
        let payload = Self::encode(&self.outer_encoder, &self.outer, payload)?;
        self.write_through(payload.as_slice(), addr, send)
    }

    /// Send this stage's noise for `addr` when its reset window has elapsed. Each burst packet
    /// then passes through the wrappers inside it, as a write to this wrapper would.
    pub fn ensure_noise(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        let due = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            let due = state
                .get(addr)
                .is_none_or(|until| self.reset.high > 0 && now > *until);
            let wait = u64::try_from(self.reset.pick().unwrap_or(0).max(0)).unwrap_or(0);
            state.insert(addr.to_owned(), Instant::now() + Duration::from_secs(wait));
            due
        };
        if due {
            self.emit(addr, send);
        }
    }

    fn emit(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        self.source.emit(addr, &self.counter, &mut |packet| {
            if let Some(wire) = Self::encode(&self.inner_encoder, &self.inner, &packet.bytes) {
                let _ = self.forward(&wire, addr, send);
            }
            if !packet.delay.is_zero() {
                std::thread::sleep(packet.delay);
            }
        });
    }

    fn write_through(&self, bytes: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) -> Option<()> {
        self.ensure_noise(addr, send);
        let wire = Self::encode(&self.inner_encoder, &self.inner, bytes)?;
        self.forward(&wire, addr, send)
    }

    fn forward(&self, bytes: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) -> Option<()> {
        if let Some(inner) = &self.inner_noise {
            inner.write_through(bytes, addr, send)
        } else {
            send(bytes);
            Some(())
        }
    }

    fn encode(encoder: &Mutex<Encoder>, mask: &Mask, bytes: &[u8]) -> Option<Vec<u8>> {
        if mask.is_empty() {
            return Some(bytes.to_vec());
        }
        let mut encoder = encoder.lock().unwrap_or_else(PoisonError::into_inner);
        encoder.encode(bytes).map(<[u8]>::to_vec)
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
