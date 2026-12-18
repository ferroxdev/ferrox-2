//! The transport-independent session: streams, flow control, acknowledgement,
//! retransmission and the frame/packet assembly shared by both roles.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use super::crypto::{Cipher, Keys};
use super::frames::{self, Frame, Ranges};
use super::{INITIAL_WINDOW, MIN_PLAIN, Res, packet, varint};

const REPLAY: u64 = 1 << 14;
const CLIENT_WINDOW: u64 = 256 << 10;
const SERVER_WINDOW: u64 = 64 << 10;
const EXPIRE_EVERY: Duration = Duration::from_millis(100);
const MAX_ACK: usize = 16;
const MAX_GAPS: usize = 1024;
const MAX_PIECES: usize = 4096;
const MAX_ABANDONED: usize = 256;
const CLIENT_STREAMS: usize = 64;
const SERVER_STREAMS: usize = 128;

struct SentRange {
    id: u64,
    lo: u64,
    hi: u64,
    fin: bool,
}

struct Sent {
    at: Instant,
    reply_to: u64,
    ranges: Vec<SentRange>,
    ack: Ranges,
    ctrls: Vec<Vec<u8>>,
    lost: Vec<u64>,
}

struct Stream {
    sbuf: Vec<u8>,
    sbase: u64,
    shead: usize,
    spending: Ranges,
    sacked: Ranges,
    smax: u64,
    sfin: bool,
    sfin_sent: bool,
    sfin_acked: bool,
    sabort: bool,
    rbuf: Vec<u8>,
    rread: u64,
    rooo: BTreeMap<u64, Vec<u8>>,
    rgot: Ranges,
    rfin: bool,
    rfin_off: u64,
    rhigh: u64,
    rmax: u64,
    window: u64,
    rclosed: bool,
    dest_parsed: bool,
    opened: Option<u64>,
    reset: Option<String>,
}

impl Stream {
    fn new(window: u64) -> Self {
        Stream {
            sbuf: Vec::new(),
            sbase: 0,
            shead: 0,
            spending: Ranges::new(),
            sacked: Ranges::new(),
            smax: INITIAL_WINDOW,
            sfin: false,
            sfin_sent: false,
            sfin_acked: false,
            sabort: false,
            rbuf: Vec::new(),
            rread: 0,
            rooo: BTreeMap::new(),
            rgot: Ranges::new(),
            rfin: false,
            rfin_off: 0,
            rhigh: 0,
            rmax: window,
            window,
            rclosed: false,
            dest_parsed: false,
            opened: None,
            reset: None,
        }
    }

    fn send_pos(&self) -> u64 {
        self.sbase + (self.sbuf.len() - self.shead) as u64
    }

    fn rcontig(&self) -> u64 {
        self.rread + self.rbuf.len() as u64
    }

    fn wants_send(&self) -> bool {
        !self.sabort
            && ((!self.spending.is_empty() && self.spending[0].0 < self.smax)
                || (self.sfin && !self.sfin_sent && !self.sfin_acked && self.spending.is_empty()))
    }

    fn pending_data(&self) -> bool {
        self.sbuf.len() > self.shead || (self.sfin && !self.sfin_acked)
    }

    fn eof(&self) -> bool {
        self.rfin && self.rread == self.rfin_off && self.rbuf.is_empty()
    }

    fn finished(&self) -> bool {
        self.sabort || (self.eof() && self.sfin_acked)
    }

    fn on_lost(&mut self, lo: u64, hi: u64, fin: bool) {
        if self.sabort {
            return;
        }
        let lo = lo.max(self.sbase);
        if lo < hi {
            frames::add(&mut self.spending, lo, hi);
            for &(alo, ahi) in &self.sacked {
                frames::remove(&mut self.spending, alo, ahi);
            }
        }
        if fin && !self.sfin_acked {
            self.sfin_sent = false;
        }
    }

    fn on_acked(&mut self, lo: u64, hi: u64, fin: bool) {
        if self.sabort {
            return;
        }
        frames::add(&mut self.sacked, lo, hi);
        frames::remove(&mut self.spending, lo, hi);
        let base = frames::covered_from(&self.sacked, self.sbase);
        if base > self.sbase {
            self.shead += (base - self.sbase) as usize;
            self.sbase = base;
            if self.shead == self.sbuf.len() {
                self.sbuf.clear();
                self.shead = 0;
            } else if self.shead >= 4096 && self.shead * 2 >= self.sbuf.len() {
                self.sbuf.drain(..self.shead);
                self.shead = 0;
            }
            frames::trim_below(&mut self.sacked, base);
        }
        if fin {
            self.sfin_acked = true;
        }
    }

    fn on_data(&mut self, off: u64, data: &[u8], fin: bool) -> Res<()> {
        let end = off + data.len() as u64;
        if end > self.rmax {
            return Err("soar: peer exceeded stream flow control".to_owned());
        }
        if self.rfin && end > self.rfin_off {
            return Err("soar: stream data beyond its final size".to_owned());
        }
        if fin {
            if (self.rfin && self.rfin_off != end) || end < self.rhigh {
                return Err("soar: inconsistent stream FIN".to_owned());
            }
            self.rfin = true;
            self.rfin_off = end;
        }
        self.rhigh = self.rhigh.max(end);
        if self.rclosed {
            return Ok(());
        }
        let contig = self.rcontig();
        if end <= contig {
            return Ok(());
        }
        if off > contig {
            let mut novel = vec![(off, end)];
            for &(lo, hi) in &self.rgot {
                frames::remove(&mut novel, lo, hi);
            }
            for &(lo, hi) in &novel {
                self.rooo
                    .insert(lo, data[(lo - off) as usize..(hi - off) as usize].to_vec());
                frames::add(&mut self.rgot, lo, hi);
            }
            if self.rgot.len() > MAX_GAPS || self.rooo.len() > MAX_PIECES {
                return Err("soar: stream reassembly too fragmented".to_owned());
            }
            return Ok(());
        }
        self.rbuf
            .extend_from_slice(&data[(contig - off) as usize..]);
        let mut contig = self.rcontig();
        while let Some(&(lo, hi)) = self.rgot.first() {
            if lo > contig {
                break;
            }
            let mut o = lo;
            while o < hi {
                let Some(piece) = self.rooo.remove(&o) else {
                    break;
                };
                let e = o + piece.len() as u64;
                if e > contig {
                    self.rbuf.extend_from_slice(&piece[(contig - o) as usize..]);
                    contig = e;
                }
                o = e;
            }
            self.rgot.remove(0);
        }
        if !self.rgot.is_empty() {
            let contig = self.rcontig();
            frames::trim_below(&mut self.rgot, contig);
        }
        Ok(())
    }
}

pub(super) struct Session {
    client: bool,
    pub(super) sid: u16,
    send: Cipher,
    recv: Cipher,
    next_pn: u64,
    peer_largest: Option<u64>,
    peer_seen: Ranges,
    to_ack: Ranges,
    lost_q: Vec<u64>,
    reply_of: HashMap<u64, u64>,
    abandoned: Ranges,
    ctrl_q: Vec<Vec<u8>>,
    sent: BTreeMap<u64, Sent>,
    last_expire: Option<Instant>,
    streams: BTreeMap<u64, Stream>,
    next_stream: u64,
    peer_next: u64,
    peer_gaps: Ranges,
    rotate: usize,
    pub(super) close_code: Option<u64>,
}

impl Session {
    fn base(client: bool, sid: u16, send: Cipher, recv: Cipher) -> Self {
        Session {
            client,
            sid,
            send,
            recv,
            next_pn: 0,
            peer_largest: None,
            peer_seen: Ranges::new(),
            to_ack: Ranges::new(),
            lost_q: Vec::new(),
            reply_of: HashMap::new(),
            abandoned: Ranges::new(),
            ctrl_q: Vec::new(),
            sent: BTreeMap::new(),
            last_expire: None,
            streams: BTreeMap::new(),
            next_stream: 0,
            peer_next: 0,
            peer_gaps: Ranges::new(),
            rotate: 0,
            close_code: None,
        }
    }

    pub(super) fn client(sid: u16, keys: Keys) -> Self {
        Session::base(true, sid, keys.up, keys.down)
    }

    pub(super) fn server(sid: u16, keys: Keys) -> Self {
        Session::base(false, sid, keys.down, keys.up)
    }

    fn ctrl(&mut self, typ: u8, id: u64, _code: u64, val: u64) {
        if typ == frames::CLOSE {
            let mut frame = vec![frames::CLOSE];
            varint::put(&mut frame, val);
            self.ctrl_q.push(frame);
            return;
        }
        let mut frame = vec![typ];
        varint::put(&mut frame, id);
        varint::put(&mut frame, val);
        self.ctrl_q.push(frame);
    }

    fn window(&self) -> u64 {
        if self.client {
            CLIENT_WINDOW
        } else {
            SERVER_WINDOW
        }
    }

    fn cap(&self) -> usize {
        if self.client {
            CLIENT_STREAMS
        } else {
            SERVER_STREAMS
        }
    }

    fn insert_stream(&mut self, id: u64) {
        let window = self.window();
        self.streams.insert(id, Stream::new(window));
        self.ctrl(frames::MAX_STREAM, id, 0, window);
    }

    fn ensure_stream(&mut self, id: u64) {
        if self.client || self.streams.contains_key(&id) || self.closed() {
            return;
        }
        if id >= self.peer_next + SERVER_STREAMS as u64 {
            return;
        }
        if id < self.peer_next {
            if !frames::contains(&self.peer_gaps, id) {
                return;
            }
            frames::remove(&mut self.peer_gaps, id, id + 1);
        } else {
            frames::add(&mut self.peer_gaps, self.peer_next, id);
            self.peer_next = id + 1;
            let floor = self.peer_next.saturating_sub(2 * SERVER_STREAMS as u64);
            if floor > 0 {
                frames::trim_below(&mut self.peer_gaps, floor);
            }
        }
        if self.streams.len() >= SERVER_STREAMS {
            self.ctrl(frames::RESET, id, 0, 0);
            return;
        }
        self.insert_stream(id);
    }

    pub(super) fn open(&mut self, dest: &str) -> Res<u64> {
        if !self.client {
            return Err("soar: a stream opens from the client".to_owned());
        }
        if dest.len() > u8::MAX as usize {
            return Err("soar: destination too long".to_owned());
        }
        if self.streams.len() >= self.cap() {
            return Err("soar: too many streams".to_owned());
        }
        let id = self.next_stream;
        self.next_stream += 1;
        self.insert_stream(id);
        let mut prefix = vec![dest.len() as u8];
        prefix.extend_from_slice(dest.as_bytes());
        self.write(id, &prefix);
        Ok(id)
    }

    pub(super) fn write(&mut self, id: u64, data: &[u8]) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let start = stream.send_pos();
        stream.sbuf.extend_from_slice(data);
        frames::add(&mut stream.spending, start, start + data.len() as u64);
    }

    pub(super) fn finish(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.sfin = true;
        }
    }

    pub(super) fn reset_stream(&mut self, id: u64, code: u64) {
        self.ctrl(frames::RESET, id, code, code);
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.sabort = true;
        }
    }

    pub(super) fn opened_frame(&mut self, id: u64) {
        self.ctrl(frames::OPENED, id, 0, 0);
    }

    pub(super) fn opened(&self, id: u64) -> Option<u64> {
        self.streams.get(&id).and_then(|stream| stream.opened)
    }

    pub(super) fn reset_of(&self, id: u64) -> Option<String> {
        self.streams
            .get(&id)
            .and_then(|stream| stream.reset.clone())
    }

    pub(super) fn aborted(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|stream| stream.sabort)
    }

    pub(super) fn closed(&self) -> bool {
        self.close_code.is_some()
    }

    pub(super) fn ids(&self) -> Vec<u64> {
        self.streams.keys().copied().collect()
    }

    pub(super) fn any_unfinished(&self) -> bool {
        self.streams.values().any(|stream| !stream.finished())
    }

    pub(super) fn finished_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.streams
            .iter()
            .filter(|(_, stream)| stream.finished())
            .map(|(&id, _)| id)
    }

    /// Both directions are done, or the peer reset: the slot can carry a later stream again.
    pub(super) fn finished(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(Stream::finished)
    }

    pub(super) fn remove(&mut self, id: u64) {
        self.streams.remove(&id);
    }

    pub(super) fn ack_upstream(&mut self, pn: u64) {
        if let Some(packet) = self.sent.remove(&pn) {
            self.acked(packet);
        }
    }

    fn acked(&mut self, packet: Sent) {
        for range in packet.ranges {
            if let Some(stream) = self.streams.get_mut(&range.id) {
                stream.on_acked(range.lo, range.hi, range.fin);
            }
        }
        for (lo, hi) in packet.ack {
            frames::remove(&mut self.to_ack, lo, hi);
        }
    }

    pub(super) fn take_read(&mut self, id: u64) -> Vec<u8> {
        let Some(stream) = self.streams.get_mut(&id) else {
            return Vec::new();
        };
        let data = std::mem::take(&mut stream.rbuf);
        stream.rread += data.len() as u64;
        let window = stream.rread + stream.window;
        if window > stream.rmax + stream.window / 2 {
            stream.rmax = window;
            self.ctrl(frames::MAX_STREAM, id, 0, window);
        }
        data
    }

    pub(super) fn take_any_read(&mut self) -> Option<(u64, Vec<u8>)> {
        let id = self
            .streams
            .iter()
            .find(|(_, stream)| !stream.rbuf.is_empty())
            .map(|(&id, _)| id)?;
        Some((id, self.take_read(id)))
    }

    pub(super) fn read_len(&self, id: u64) -> usize {
        self.streams.get(&id).map_or(0, |stream| stream.rbuf.len())
    }

    pub(super) fn any_read_len(&self) -> usize {
        self.streams.values().map(|stream| stream.rbuf.len()).sum()
    }

    pub(super) fn eof(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(Stream::eof)
    }

    pub(super) fn has_dest(&self, id: u64) -> bool {
        self.streams
            .get(&id)
            .is_none_or(|stream| stream.dest_parsed)
    }

    pub(super) fn take_dest(&mut self, id: u64) -> Option<String> {
        let stream = self.streams.get_mut(&id)?;
        if stream.dest_parsed {
            return None;
        }
        let n = usize::from(*stream.rbuf.first()?);
        if stream.rbuf.len() < 1 + n {
            return None;
        }
        let dest = String::from_utf8(stream.rbuf[1..1 + n].to_vec()).unwrap_or_default();
        stream.rbuf.drain(..1 + n);
        stream.rread += 1 + n as u64;
        stream.dest_parsed = true;
        Some(dest)
    }

    pub(super) fn pending_data(&self) -> bool {
        self.streams.values().any(Stream::pending_data)
    }

    pub(super) fn pending_data_of(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(Stream::pending_data)
    }

    pub(super) fn pending_bytes(&self) -> usize {
        let mut n = 0u64;
        for stream in self.streams.values() {
            for &(lo, hi) in &stream.spending {
                if lo < stream.smax {
                    n += hi.min(stream.smax) - lo;
                }
            }
        }
        usize::try_from(n).unwrap_or(usize::MAX)
    }

    pub(super) fn buffered(&self, id: u64) -> usize {
        self.streams
            .get(&id)
            .map_or(0, |stream| stream.sbuf.len() - stream.shead)
    }

    pub(super) fn expire(&mut self, now: Instant, timeout: Duration) {
        if self
            .last_expire
            .is_some_and(|last| now.saturating_duration_since(last) < EXPIRE_EVERY)
        {
            return;
        }
        self.last_expire = Some(now);
        let mut stale = Vec::new();
        for (&pn, packet) in &self.sent {
            if now.saturating_duration_since(packet.at) <= timeout {
                break;
            }
            stale.push(pn);
        }
        for pn in stale {
            self.declare_lost(pn);
        }
    }

    pub(super) fn declare_lost(&mut self, pn: u64) {
        if self.client {
            self.lost_q.push(pn);
            if self.lost_q.len() > 256 {
                self.lost_q.drain(..self.lost_q.len() - 256);
            }
        }
        let Some(packet) = self.sent.remove(&pn) else {
            return;
        };
        if self.reply_of.get(&packet.reply_to) == Some(&pn) {
            self.reply_of.remove(&packet.reply_to);
        }
        for range in packet.ranges {
            if let Some(stream) = self.streams.get_mut(&range.id) {
                stream.on_lost(range.lo, range.hi, range.fin);
            }
        }
        for frame in packet.ctrls {
            self.ctrl_q.push(frame);
        }
        for &(lo, hi) in &packet.ack {
            if frames::contains(&self.peer_seen, lo) {
                frames::add(&mut self.to_ack, lo, hi);
            }
        }
        self.lost_q.extend(packet.lost);
        if self.client && self.lost_q.len() > 256 {
            self.lost_q.drain(..self.lost_q.len() - 256);
        }
    }

    fn append_stream(
        &mut self,
        b: &mut Vec<u8>,
        packet: &mut Sent,
        id: u64,
        budget: usize,
    ) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        if !stream.wants_send() {
            return false;
        }
        if stream.spending.is_empty() {
            let off = stream.send_pos();
            let header = frames::stream_header_len(id, off, 0);
            if header > budget - b.len() {
                return false;
            }
            frames::append_stream(b, id, off, &[], true, false);
            stream.sfin_sent = true;
            packet.ranges.push(SentRange {
                id,
                lo: off,
                hi: off,
                fin: true,
            });
            return true;
        }
        let (lo, range_hi) = stream.spending[0];
        let mut hi = range_hi.min(stream.smax);
        let header = frames::stream_header_len(id, lo, (hi - lo) as usize);
        if header >= budget - b.len() {
            return false;
        }
        let room = budget - b.len() - header;
        if room == 0 {
            return false;
        }
        hi = hi.min(lo + room as u64);
        let fin = stream.sfin && !stream.sfin_acked && hi == stream.send_pos();
        let start = stream.shead + (lo - stream.sbase) as usize;
        let end = stream.shead + (hi - stream.sbase) as usize;
        frames::append_stream(b, id, lo, &stream.sbuf[start..end], fin, false);
        frames::remove(&mut stream.spending, lo, hi);
        if fin {
            stream.sfin_sent = true;
        }
        packet.ranges.push(SentRange { id, lo, hi, fin });
        true
    }

    pub(super) fn build(
        &mut self,
        head: &[u8],
        budget: usize,
        now: Instant,
        up_pn: u64,
    ) -> (u64, Vec<u8>) {
        let pn = self.next_pn;
        self.next_pn += 1;
        let overhead = if self.client {
            4 + super::TAG
        } else {
            2 + super::TAG
        };
        let mut b = Vec::with_capacity(head.len() + budget.max(MIN_PLAIN) + overhead);
        b.extend_from_slice(head);
        let base = b.len();
        let limit = budget + base;
        let mut packet = Sent {
            at: now,
            reply_to: up_pn,
            ranges: Vec::new(),
            ack: Ranges::new(),
            ctrls: Vec::new(),
            lost: Vec::new(),
        };
        while let Some(frame) = self.ctrl_q.first() {
            if b.len() + frame.len() > limit {
                break;
            }
            b.extend_from_slice(frame);
            packet.ctrls.push(self.ctrl_q.remove(0));
        }
        if self.client && !self.lost_q.is_empty() && limit > b.len() + 4 {
            self.lost_q.sort_unstable();
            self.lost_q.dedup();
            self.lost_q.reverse();
            let mut take = self.lost_q.len().min(frames::MAX_LOST);
            let mut encoded = Vec::new();
            while take > 0 {
                encoded.clear();
                frames::append_lost(&mut encoded, &self.lost_q[..take]);
                if encoded.len() <= limit - b.len() {
                    break;
                }
                take -= 1;
            }
            if take > 0 {
                b.extend_from_slice(&encoded);
                packet.lost.extend_from_slice(&self.lost_q[..take]);
                self.lost_q.drain(..take);
            }
        }
        if self.client && !self.to_ack.is_empty() {
            let mut ranges = self.to_ack.clone();
            while !ranges.is_empty() && frames::ack_len(&ranges) > limit - b.len() {
                ranges.remove(0);
            }
            if !ranges.is_empty() {
                frames::append_ack(&mut b, &ranges);
                packet.ack = ranges;
            }
        }
        let count = self.streams.len();
        if count == 1 {
            let id = *self.streams.keys().next().expect("one stream");
            if b.len() < limit {
                self.append_stream(&mut b, &mut packet, id, limit);
            }
            self.rotate = self.rotate.wrapping_add(1);
        } else if count > 1 {
            let ids = self.ids();
            let start = self.rotate % ids.len();
            for step in 0..ids.len() {
                if b.len() >= limit {
                    break;
                }
                let id = ids[(start + step) % ids.len()];
                self.append_stream(&mut b, &mut packet, id, limit);
            }
            self.rotate = self.rotate.wrapping_add(1);
        }
        while b.len() < base + MIN_PLAIN {
            b.push(frames::PADDING);
        }
        if !packet.ranges.is_empty()
            || !packet.ctrls.is_empty()
            || !packet.lost.is_empty()
            || !packet.ack.is_empty()
        {
            self.sent.insert(pn, packet);
            if !self.client {
                self.reply_of.insert(up_pn, pn);
            }
        }
        if self.client {
            packet::seal_up(&self.send, self.sid, pn, &mut b);
        } else {
            packet::seal_down(&self.send, pn, up_pn, &mut b);
        }
        (pn, b)
    }

    fn stream_frame(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) {
        self.ensure_stream(id);
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if let Err(error) = stream.on_data(offset, data, fin) {
            stream.reset = Some(error);
            stream.sabort = true;
        }
    }

    pub(super) fn receive(
        &mut self,
        wire: &mut [u8],
        up_pn: u64,
        head: usize,
    ) -> Option<(u64, bool, bool, u8, u8)> {
        let opened = if self.client {
            packet::open_down(&self.recv, wire, up_pn, self.peer_largest)
        } else {
            packet::open_up(&self.recv, wire, self.peer_largest)
        };
        let (pn, plain) = opened?;
        if plain.len() < head {
            return None;
        }
        let head_bytes = (plain[0], if head >= 2 { plain[1] } else { 0 });
        if frames::contains(&self.peer_seen, pn)
            || self
                .peer_largest
                .is_some_and(|largest| pn + REPLAY < largest)
        {
            let data = match frames::parse(&plain[head..]) {
                Ok(parsed) => parsed
                    .iter()
                    .any(|frame| !matches!(frame, Frame::Ack(_) | Frame::Lost(_) | Frame::Ping)),
                Err(_) => true,
            };
            return Some((pn, false, data, head_bytes.0, head_bytes.1));
        }
        frames::add(&mut self.peer_seen, pn, pn + 1);
        if self.peer_largest.is_none_or(|largest| pn > largest) {
            self.peer_largest = Some(pn);
        }
        if let Some(largest) = self.peer_largest
            && largest > REPLAY
        {
            frames::trim_below(&mut self.peer_seen, largest - REPLAY);
        }
        let parsed = frames::parse(&plain[head..]).ok()?;
        let mut eliciting = false;
        let mut data = false;
        for frame in parsed {
            eliciting |= !matches!(frame, Frame::Ack(_) | Frame::Lost(_));
            data |= !matches!(frame, Frame::Ack(_) | Frame::Lost(_) | Frame::Ping);
            match frame {
                Frame::Ping => {}
                Frame::Ack(ranges) => {
                    for (lo, hi) in ranges {
                        let mut cursor = lo;
                        while cursor < hi {
                            let Some((&pn, _)) = self.sent.range(cursor..hi).next() else {
                                break;
                            };
                            cursor = pn.saturating_add(1);
                            if let Some(packet) = self.sent.remove(&pn) {
                                if self.reply_of.get(&packet.reply_to) == Some(&pn) {
                                    self.reply_of.remove(&packet.reply_to);
                                }
                                self.acked(packet);
                            }
                        }
                    }
                }
                Frame::Lost(pns) => {
                    for up in pns {
                        if let Some(&down) = self.reply_of.get(&up) {
                            self.reply_of.remove(&up);
                            self.declare_lost(down);
                        } else {
                            frames::add(&mut self.abandoned, up, up + 1);
                            if self.abandoned.len() > MAX_ABANDONED {
                                self.abandoned.drain(..self.abandoned.len() - MAX_ABANDONED);
                            }
                        }
                    }
                }
                Frame::MaxStream { id, limit } => {
                    self.ensure_stream(id);
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.smax = stream.smax.max(limit);
                    }
                }
                Frame::Opened { id, code } => {
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.opened = Some(code);
                    }
                }
                Frame::Reset { id, code } => {
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.reset = Some(if code == 1 {
                            "soar: destination dial failed".to_owned()
                        } else {
                            "soar: stream reset by peer".to_owned()
                        });
                        stream.sabort = true;
                    }
                }
                Frame::Close { code } => {
                    self.close_code = Some(code);
                }
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => self.stream_frame(id, offset, data, fin),
            }
        }
        if self.client && eliciting {
            frames::add(&mut self.to_ack, pn, pn + 1);
            if self.to_ack.len() > MAX_ACK {
                self.to_ack.drain(..self.to_ack.len() - MAX_ACK);
            }
        }
        Some((pn, true, data, head_bytes.0, head_bytes.1))
    }

    pub(super) fn abandoned(&self, pn: u64) -> bool {
        frames::contains(&self.abandoned, pn)
    }

    pub(super) fn empty(&mut self, up_pn: u64) -> (u64, Vec<u8>) {
        debug_assert!(!self.client);
        let pn = self.next_pn;
        self.next_pn += 1;
        let mut plain = Vec::with_capacity(2 + MIN_PLAIN + 2 + super::TAG);
        plain.resize(2 + MIN_PLAIN, 0);
        packet::seal_down(&self.send, pn, up_pn, &mut plain);
        (pn, plain)
    }

    pub(super) fn has_data(&self) -> bool {
        !self.ctrl_q.is_empty() || !self.lost_q.is_empty() || self.wants_send()
    }

    fn wants_send(&self) -> bool {
        self.streams.values().any(Stream::wants_send)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::soar::crypto::{Cipher, Keys};

    fn keys() -> Keys {
        Keys {
            up: Cipher::from_parts([1; 32], [2; 12], [3; 32]),
            down: Cipher::from_parts([4; 32], [5; 12], [6; 32]),
        }
    }

    #[test]
    fn the_client_window_matches_the_reference() {
        assert_eq!(Session::client(1, keys()).window(), 256 << 10);
    }

    #[test]
    fn a_late_open_fills_its_gap_but_a_closed_id_stays_closed() {
        let mut session = Session::server(1, keys());
        session.ensure_stream(3);
        assert!(session.streams.contains_key(&3));
        session.ensure_stream(1);
        assert!(session.streams.contains_key(&1));
        session.remove(1);
        session.ensure_stream(1);
        assert!(!session.streams.contains_key(&1));
    }

    #[test]
    fn a_lost_report_drains_the_packets_it_encodes() {
        let mut session = Session::client(1, keys());
        session.lost_q = vec![127, 128, 300];
        session.build(&[], 5, Instant::now(), 0);
        assert_eq!(session.lost_q, vec![128, 127]);
    }

    #[test]
    fn an_acked_packet_removes_its_ack_ranges() {
        let mut session = Session::client(1, keys());
        session.to_ack = vec![(3, 4), (7, 8)];
        session.acked(Sent {
            at: Instant::now(),
            reply_to: 0,
            ranges: Vec::new(),
            ack: vec![(3, 4)],
            ctrls: Vec::new(),
            lost: Vec::new(),
        });
        assert_eq!(session.to_ack, vec![(7, 8)]);
    }

    #[test]
    fn acked_prefixes_stay_in_place_until_the_buffer_compacts() {
        let mut stream = Stream::new(1 << 20);
        stream.sbuf.reserve(8193 + 64);
        stream.sbuf.resize(8193, 7);
        let base = stream.sbuf.as_ptr();
        let capacity = stream.sbuf.capacity();
        stream.spending.push((0, 8193));
        stream.on_acked(0, 4096, false);
        assert_eq!(stream.sbase, 4096);
        assert_eq!(stream.shead, 4096);
        assert_eq!(stream.send_pos(), 8193);
        assert_eq!(stream.sbuf.len(), 8193);
        assert_eq!(stream.sbuf.as_ptr(), base);
        assert_eq!(stream.sbuf.capacity(), capacity);
        stream.sbuf.extend_from_slice(&[9u8; 4]);
        assert_eq!(stream.send_pos(), 8197);
        assert_eq!(stream.sbuf.as_ptr(), base);
        assert_eq!(stream.sbuf.capacity(), capacity);
        stream.on_acked(4096, 8193, false);
        assert_eq!(stream.sbase, 8193);
        assert_eq!(stream.shead, 0);
        assert_eq!(stream.sbuf, vec![9u8; 4]);
        assert_eq!(stream.send_pos(), 8197);
        assert_eq!(stream.sbuf.as_ptr(), base);
        assert_eq!(stream.sbuf.capacity(), capacity);
        stream.on_acked(8193, 8197, false);
        assert_eq!(stream.sbase, 8197);
        assert!(stream.sbuf.is_empty());
        assert_eq!(stream.shead, 0);
        assert_eq!(stream.send_pos(), 8197);
    }
}
