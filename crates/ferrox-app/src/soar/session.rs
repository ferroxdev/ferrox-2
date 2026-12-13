//! The transport-independent session: one stream, flow control, acknowledgement,
//! retransmission and the frame/packet assembly shared by both roles.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use super::crypto::{Cipher, Keys};
use super::frames::{self, Frame, Ranges};
use super::{INITIAL_WINDOW, MIN_PLAIN, Res, packet, varint};

const REPLAY: u64 = 1 << 14;
const CLIENT_WINDOW: u64 = 1 << 20;
const SERVER_WINDOW: u64 = 64 << 10;
const EXPIRE_EVERY: Duration = Duration::from_millis(100);
const MAX_ACK: usize = 16;
const MAX_GAPS: usize = 1024;
const MAX_PIECES: usize = 4096;
const MAX_ABANDONED: usize = 256;

struct Sent {
    at: Instant,
    reply_to: u64,
    lo: u64,
    hi: u64,
    stream: bool,
    fin: bool,
    ack: Ranges,
    ctrls: Vec<Vec<u8>>,
    lost: Vec<u64>,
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

    sbuf: Vec<u8>,
    sbase: u64,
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
    pub(super) opened: Option<u64>,
    pub(super) reset: Option<String>,
    pub(super) close_code: Option<u64>,
}

impl Session {
    fn base(client: bool, sid: u16, send: Cipher, recv: Cipher) -> Self {
        let window = if client { CLIENT_WINDOW } else { SERVER_WINDOW };
        let mut session = Session {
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
            sbuf: Vec::new(),
            sbase: 0,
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
            close_code: None,
        };
        session.ctrl(frames::MAX_STREAM, 0, 0, window);
        session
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

    pub(super) fn begin(&mut self, dest: &str) -> Res<()> {
        if dest.len() > u8::MAX as usize {
            return Err("soar: destination too long".to_owned());
        }
        let mut prefix = vec![dest.len() as u8];
        prefix.extend_from_slice(dest.as_bytes());
        let start = self.send_pos();
        self.sbuf.extend_from_slice(&prefix);
        frames::add(&mut self.spending, start, start + prefix.len() as u64);
        Ok(())
    }

    pub(super) fn pending_bytes(&self) -> usize {
        let mut n = 0u64;
        for &(lo, hi) in &self.spending {
            if lo < self.smax {
                n += hi.min(self.smax) - lo;
            }
        }
        usize::try_from(n).unwrap_or(usize::MAX)
    }

    pub(super) fn write(&mut self, data: &[u8]) {
        let start = self.send_pos();
        self.sbuf.extend_from_slice(data);
        frames::add(&mut self.spending, start, start + data.len() as u64);
    }

    pub(super) fn finish(&mut self) {
        self.sfin = true;
    }

    pub(super) fn reset_stream(&mut self, code: u64) {
        self.ctrl(frames::RESET, 0, code, code);
        self.sabort = true;
    }

    pub(super) fn opened_frame(&mut self, code: u64) {
        self.ctrl(frames::OPENED, 0, code, code);
    }

    fn send_pos(&self) -> u64 {
        self.sbase + self.sbuf.len() as u64
    }

    fn rcontig(&self) -> u64 {
        self.rread + self.rbuf.len() as u64
    }

    pub(super) fn ack_upstream(&mut self, pn: u64) {
        if let Some(packet) = self.sent.remove(&pn)
            && packet.stream
        {
            self.on_acked(packet.lo, packet.hi, packet.fin);
        }
    }

    pub(super) fn take_read(&mut self) -> Vec<u8> {
        let data = std::mem::take(&mut self.rbuf);
        self.rread += data.len() as u64;
        let window = self.rread + self.window;
        if window > self.rmax + self.window / 2 {
            self.rmax = window;
            self.ctrl(frames::MAX_STREAM, 0, 0, window);
        }
        data
    }

    pub(super) fn read_len(&self) -> usize {
        self.rbuf.len()
    }

    pub(super) fn eof(&self) -> bool {
        self.rfin && self.rread == self.rfin_off && self.rbuf.is_empty()
    }

    pub(super) fn has_dest(&self) -> bool {
        self.dest_parsed
    }

    pub(super) fn take_dest(&mut self) -> Option<String> {
        if self.dest_parsed {
            return None;
        }
        let n = usize::from(*self.rbuf.first()?);
        if self.rbuf.len() < 1 + n {
            return None;
        }
        let dest = String::from_utf8(self.rbuf[1..1 + n].to_vec()).ok()?;
        self.rbuf.drain(..1 + n);
        self.rread += 1 + n as u64;
        self.dest_parsed = true;
        Some(dest)
    }

    pub(super) fn pending_send(&self) -> bool {
        !self.spending.is_empty() || (self.sfin && !self.sfin_sent)
    }

    pub(super) fn pending_data(&self) -> bool {
        !self.sbuf.is_empty() || (self.sfin && !self.sfin_acked)
    }

    pub(super) fn buffered(&self) -> usize {
        self.sbuf.len()
    }

    pub(super) fn wants_send(&self) -> bool {
        !self.sabort
            && ((!self.spending.is_empty() && self.spending[0].0 < self.smax)
                || (self.sfin && !self.sfin_sent && !self.sfin_acked && self.spending.is_empty()))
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
        if packet.stream {
            self.on_lost(packet.lo, packet.hi, packet.fin);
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
            self.sbuf.drain(..(base - self.sbase) as usize);
            self.sbase = base;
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

    pub(super) fn build(
        &mut self,
        head: &[u8],
        budget: usize,
        now: Instant,
        up_pn: u64,
    ) -> (u64, Vec<u8>) {
        let pn = self.next_pn;
        self.next_pn += 1;
        let mut b = Vec::new();
        let mut packet = Sent {
            at: now,
            reply_to: up_pn,
            lo: 0,
            hi: 0,
            stream: false,
            fin: false,
            ack: Ranges::new(),
            ctrls: Vec::new(),
            lost: Vec::new(),
        };
        while let Some(frame) = self.ctrl_q.first() {
            if b.len() + frame.len() > budget {
                break;
            }
            b.extend_from_slice(frame);
            packet.ctrls.push(self.ctrl_q.remove(0));
        }
        if self.client && !self.lost_q.is_empty() && budget > b.len() + 4 {
            let mut pns = self.lost_q.clone();
            pns.sort_unstable();
            pns.dedup();
            pns.reverse();
            let mut take = pns.len().min(frames::MAX_LOST);
            let mut encoded = Vec::new();
            while take > 0 {
                encoded.clear();
                frames::append_lost(&mut encoded, &pns[..take]);
                if encoded.len() <= budget - b.len() {
                    break;
                }
                take -= 1;
            }
            if take > 0 {
                b.extend_from_slice(&encoded);
                packet.lost.extend_from_slice(&pns[..take]);
                self.lost_q.drain(..take);
            }
        }
        if self.client && !self.to_ack.is_empty() {
            let mut ranges = self.to_ack.clone();
            while !ranges.is_empty() && frames::ack_len(&ranges) > budget - b.len() {
                ranges.remove(0);
            }
            if !ranges.is_empty() {
                frames::append_ack(&mut b, &ranges);
                self.to_ack.clear();
                packet.ack = ranges;
            }
        }
        if !self.sabort && self.wants_send() {
            if self.spending.is_empty() {
                let off = self.send_pos();
                let header = frames::stream_header_len(0, off, 0);
                if header <= budget - b.len() {
                    frames::append_stream(&mut b, 0, off, &[], true, false);
                    self.sfin_sent = true;
                    packet.stream = true;
                    packet.lo = off;
                    packet.hi = off;
                    packet.fin = true;
                }
            } else {
                let (lo, range_hi) = self.spending[0];
                let mut hi = range_hi.min(self.smax);
                let header = frames::stream_header_len(0, lo, (hi - lo) as usize);
                if header < budget - b.len() {
                    hi = hi.min(lo + (budget - b.len() - header) as u64);
                    let fin = self.sfin && !self.sfin_acked && hi == self.send_pos();
                    let start = (lo - self.sbase) as usize;
                    let end = (hi - self.sbase) as usize;
                    let chunk = self.sbuf[start..end].to_vec();
                    frames::append_stream(&mut b, 0, lo, &chunk, fin, false);
                    frames::remove(&mut self.spending, lo, hi);
                    if fin {
                        self.sfin_sent = true;
                    }
                    packet.stream = true;
                    packet.lo = lo;
                    packet.hi = hi;
                    packet.fin = fin;
                }
            }
        }
        while b.len() < MIN_PLAIN {
            b.push(frames::PADDING);
        }
        if packet.stream
            || !packet.ctrls.is_empty()
            || !packet.lost.is_empty()
            || !packet.ack.is_empty()
        {
            self.sent.insert(pn, packet);
            if !self.client {
                self.reply_of.insert(up_pn, pn);
            }
        }
        let mut plain = Vec::with_capacity(head.len() + b.len());
        plain.extend_from_slice(head);
        plain.extend_from_slice(&b);
        let wire = if self.client {
            packet::seal_up(&self.send, self.sid, pn, &plain)
        } else {
            packet::seal_down(&self.send, pn, up_pn, &plain)
        };
        (pn, wire)
    }

    pub(super) fn receive(
        &mut self,
        wire: &[u8],
        up_pn: u64,
        head: usize,
    ) -> Option<(u64, bool, u8)> {
        let opened = if self.client {
            packet::open_down(&self.recv, wire, up_pn, self.peer_largest)
        } else {
            packet::open_up(&self.recv, wire, self.peer_largest)
        };
        let (pn, plain) = opened?;
        if plain.len() < head {
            return None;
        }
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
            return Some((pn, data, plain[0]));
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
                        let pns: Vec<u64> = self.sent.range(lo..hi).map(|(&pn, _)| pn).collect();
                        for pn in pns {
                            if let Some(packet) = self.sent.remove(&pn) {
                                if self.reply_of.get(&packet.reply_to) == Some(&pn) {
                                    self.reply_of.remove(&packet.reply_to);
                                }
                                if packet.stream {
                                    self.on_acked(packet.lo, packet.hi, packet.fin);
                                }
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
                Frame::MaxStream { id: 0, limit } => {
                    self.smax = self.smax.max(limit);
                }
                Frame::Opened { id: 0, code } => {
                    self.opened = Some(code);
                }
                Frame::Reset { id: 0, .. } => {
                    self.reset = Some("soar: stream reset by peer".to_owned());
                    self.sabort = true;
                }
                Frame::Close { code } => {
                    self.close_code = Some(code);
                }
                Frame::Stream {
                    id: 0,
                    offset,
                    data,
                    fin,
                } => {
                    if let Err(error) = self.on_data(offset, &data, fin) {
                        self.reset = Some(error);
                        self.sabort = true;
                    }
                }
                _ => {}
            }
        }
        if self.client && eliciting {
            frames::add(&mut self.to_ack, pn, pn + 1);
            if self.to_ack.len() > MAX_ACK {
                self.to_ack.drain(..self.to_ack.len() - MAX_ACK);
            }
        }
        Some((pn, data, plain[0]))
    }

    pub(super) fn aborted(&self) -> bool {
        self.sabort
    }

    pub(super) fn abandoned(&self, pn: u64) -> bool {
        frames::contains(&self.abandoned, pn)
    }

    pub(super) fn empty(&mut self, up_pn: u64) -> (u64, Vec<u8>) {
        debug_assert!(!self.client);
        let pn = self.next_pn;
        self.next_pn += 1;
        let plain = vec![0u8; 2 + MIN_PLAIN];
        (pn, packet::seal_down(&self.send, pn, up_pn, &plain))
    }

    pub(super) fn eliciting_out(&self) -> bool {
        !self.ctrl_q.is_empty() || !self.lost_q.is_empty() || self.wants_send()
    }

    pub(super) fn has_data(&self) -> bool {
        !self.ctrl_q.is_empty() || !self.lost_q.is_empty() || self.wants_send()
    }
}
