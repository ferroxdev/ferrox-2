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
    fn packets(&self, addr: &str) -> Vec<NoisePacket>;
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

/// The configured item list; the counter is shared by every packet it builds.
#[derive(Debug)]
pub struct Items {
    items: Vec<Item>,
    counter: AtomicU32,
}

impl Items {
    pub fn new(items: Vec<Item>) -> Self {
        Self {
            items,
            counter: AtomicU32::new(0),
        }
    }

    fn build(&self, item: &Item) -> Vec<u8> {
        if !item.segments.is_empty() {
            let mut out = Vec::new();
            for segment in &item.segments {
                out.extend_from_slice(&self.segment(segment));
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

    fn segment(&self, segment: &NoiseSegment) -> Vec<u8> {
        match segment.kind {
            SegmentKind::Bytes => segment.bytes.clone(),
            SegmentKind::Timestamp => {
                let seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                (seconds as u32).to_be_bytes().to_vec()
            }
            SegmentKind::Counter => self
                .counter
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
    fn packets(&self, _addr: &str) -> Vec<NoisePacket> {
        self.items
            .iter()
            .map(|item| NoisePacket {
                bytes: self.build(item),
                delay: millis(item.delay.pick().unwrap_or(0)),
            })
            .collect()
    }
}

fn millis(value: i64) -> Duration {
    Duration::from_millis(u64::try_from(value).unwrap_or(0))
}

/// One noise wrapper in the finalmask chain: its own reset map, the byte
/// masks inside it, and the next noise wrapper further in.
pub struct NoiseStage {
    source: Arc<dyn NoiseSource>,
    reset: Range,
    inner: Mask,
    inner_encoder: Mutex<Encoder>,
    inner_noise: Option<Arc<Self>>,
    state: Mutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for NoiseStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NoiseStage")
            .field("reset", &self.reset)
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
        Self {
            source,
            reset,
            inner_encoder: Mutex::new(Encoder::new(&inner)),
            inner,
            inner_noise,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Send this stage's noise for `addr` when its reset window has elapsed,
    /// then let every stage inside it do the same. The payload follows.
    pub fn ensure_noise(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let due = state
            .get(addr)
            .is_none_or(|until| self.reset.high > 0 && now > *until);
        if due {
            self.emit(addr, send);
        }
        let wait = u64::try_from(self.reset.pick().unwrap_or(0).max(0)).unwrap_or(0);
        state.insert(addr.to_owned(), Instant::now() + Duration::from_secs(wait));
        drop(state);
        if let Some(inner) = &self.inner_noise {
            inner.ensure_noise(addr, send);
        }
    }

    fn emit(&self, addr: &str, send: &mut dyn FnMut(&[u8])) {
        for packet in self.source.packets(addr) {
            if let Some(inner) = &self.inner_noise {
                if let Some(wire) = self.encode(&packet.bytes) {
                    inner.deliver(&wire, addr, send);
                }
            } else {
                self.send_inner(&packet.bytes, send);
            }
            if !packet.delay.is_zero() {
                std::thread::sleep(packet.delay);
            }
        }
    }

    fn deliver(&self, bytes: &[u8], addr: &str, send: &mut dyn FnMut(&[u8])) {
        self.ensure_noise(addr, send);
        self.send_inner(bytes, send);
    }

    fn send_inner(&self, bytes: &[u8], send: &mut dyn FnMut(&[u8])) {
        if let Some(wire) = self.encode(bytes) {
            send(&wire);
        }
    }

    fn encode(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut encoder = self
            .inner_encoder
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        encoder.encode(bytes).map(<[u8]>::to_vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_starts_at_one_and_walks_up() {
        let items = Items::new(vec![Item {
            segments: vec![NoiseSegment {
                kind: SegmentKind::Counter,
                bytes: Vec::new(),
                size: Range::ordered(0, 0),
            }],
            packet: Vec::new(),
            rand: Range::ordered(0, 0),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        }]);
        let packets = items.packets("peer");
        assert_eq!(packets[0].bytes, 1u32.to_be_bytes());
    }

    #[test]
    fn a_random_size_uses_the_half_open_range() {
        let items = Items::new(vec![Item {
            segments: Vec::new(),
            packet: Vec::new(),
            rand: Range::ordered(16, 17),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        }]);
        assert_eq!(items.packets("peer")[0].bytes.len(), 16);
    }

    #[test]
    fn an_inverted_rand_range_is_ordered_before_the_span() {
        let items = Items::new(vec![Item {
            segments: Vec::new(),
            packet: Vec::new(),
            rand: Range::ordered(64, 65),
            rand_range: Range { low: 250, high: 10 },
            delay: Range::ordered(0, 0),
        }]);
        let packet = &items.packets("peer")[0].bytes;
        assert_eq!(packet.len(), 64);
        assert!(packet.iter().all(|byte| (10..=250).contains(byte)));
    }

    #[test]
    fn a_nested_noise_stage_masks_the_outer_packet_inside() {
        let packet = |text: &[u8]| Item {
            segments: Vec::new(),
            packet: text.to_vec(),
            rand: Range::ordered(0, 0),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        };
        let inner = Arc::new(NoiseStage::new(
            Arc::new(Items::new(vec![packet(b"inner")])),
            Range::ordered(0, 0),
            Mask::default(),
            None,
        ));
        let mask = Mask::from_spec(&[crate::kcp::Spec::Salamander {
            password: "between".to_owned(),
        }])
        .expect("mask");
        let outer = NoiseStage::new(
            Arc::new(Items::new(vec![packet(b"outer")])),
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
}
