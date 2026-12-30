//! KCP-go v5.6.8 ARQ stream and listener.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const RTO_NDL: u32 = 30;
const RTO_MIN: u32 = 100;
const RTO_DEF: u32 = 200;
const RTO_MAX: u32 = 60000;
const CMD_PUSH: u8 = 81;
const CMD_ACK: u8 = 82;
const CMD_WASK: u8 = 83;
const CMD_WINS: u8 = 84;
const ASK_SEND: u32 = 1;
const ASK_TELL: u32 = 2;
const WND_SND: u32 = 32;
const WND_RCV: u32 = 32;
const MTU_DEF: u32 = 1400;
const ASK_FAST: u32 = 3;
const INTERVAL: u32 = 100;
pub(crate) const OVERHEAD: usize = 24;
const DEADLINK: u32 = 20;
const THRESH_INIT: u32 = 2;
const THRESH_MIN: u32 = 2;
const PROBE_INIT: u32 = 7000;
const PROBE_LIMIT: u32 = 120000;
pub(crate) const SN_OFFSET: usize = 12;
const ACCEPT_BACKLOG: usize = 128;
const DATA_POOL: usize = 8;
const SESSION_IDLE: Duration = Duration::from_secs(240);

#[derive(Clone, Debug, Default)]
struct Segment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    rto: u32,
    xmit: u32,
    resendts: u32,
    fastack: u32,
    acked: u32,
    data: Vec<u8>,
}

impl Segment {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut head = [0u8; OVERHEAD];
        head[..4].copy_from_slice(&self.conv.to_le_bytes());
        head[4] = self.cmd;
        head[5] = self.frg;
        head[6..8].copy_from_slice(&self.wnd.to_le_bytes());
        head[8..12].copy_from_slice(&self.ts.to_le_bytes());
        head[12..16].copy_from_slice(&self.sn.to_le_bytes());
        head[16..20].copy_from_slice(&self.una.to_le_bytes());
        head[20..].copy_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&head);
    }
}

#[derive(Clone, Copy, Default)]
struct AckItem {
    sn: u32,
    ts: u32,
}

fn timediff(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}

pub(crate) struct Kcp {
    conv: u32,
    mtu: u32,
    mss: u32,
    state: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    ssthresh: u32,
    rx_rttvar: i32,
    rx_srtt: i32,
    rx_rto: u32,
    rx_minrto: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rmt_wnd: u32,
    cwnd: u32,
    probe: u32,
    interval: u32,
    ts_flush: u32,
    nodelay: u32,
    updated: u32,
    ts_probe: u32,
    probe_wait: u32,
    dead_link: u32,
    incr: u32,
    fastresend: i32,
    nocwnd: i32,
    stream: i32,
    defer_new_data: bool,
    snd_queue: VecDeque<Segment>,
    rcv_queue: VecDeque<Segment>,
    snd_buf: VecDeque<Segment>,
    rcv_buf: Vec<Segment>,
    acklist: Vec<AckItem>,
    data_pool: Vec<Vec<u8>>,
}

impl Kcp {
    pub(crate) fn new(conv: u32) -> Self {
        Self {
            conv,
            mtu: MTU_DEF,
            mss: MTU_DEF - OVERHEAD as u32,
            state: 0,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ssthresh: THRESH_INIT,
            rx_rttvar: 0,
            rx_srtt: 0,
            rx_rto: RTO_DEF,
            rx_minrto: RTO_MIN,
            snd_wnd: WND_SND,
            rcv_wnd: WND_RCV,
            rmt_wnd: WND_RCV,
            cwnd: 0,
            probe: 0,
            interval: INTERVAL,
            ts_flush: INTERVAL,
            nodelay: 0,
            updated: 0,
            ts_probe: 0,
            probe_wait: 0,
            dead_link: DEADLINK,
            incr: 0,
            fastresend: 0,
            nocwnd: 0,
            stream: 0,
            defer_new_data: false,
            snd_queue: VecDeque::new(),
            rcv_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: Vec::new(),
            acklist: Vec::new(),
            data_pool: Vec::new(),
        }
    }

    pub(crate) fn set_mtu(&mut self, mtu: usize) -> i32 {
        if mtu < 50 || mtu < OVERHEAD {
            return -1;
        }
        self.mtu = mtu as u32;
        self.mss = self.mtu - OVERHEAD as u32;
        0
    }

    pub(crate) fn no_delay(&mut self, nodelay: i32, interval: i32, resend: i32, nc: i32) -> i32 {
        if nodelay >= 0 {
            self.nodelay = nodelay as u32;
            self.rx_minrto = if nodelay == 0 { RTO_MIN } else { RTO_NDL };
        }
        if interval >= 0 {
            let interval = interval.clamp(10, 5000);
            self.interval = interval as u32;
        }
        if resend >= 0 {
            self.fastresend = resend;
        }
        if nc >= 0 {
            self.nocwnd = nc;
        }
        0
    }

    pub(crate) fn wnd_size(&mut self, sndwnd: i32, rcvwnd: i32) -> i32 {
        if sndwnd > 0 {
            self.snd_wnd = sndwnd as u32;
        }
        if rcvwnd > 0 {
            self.rcv_wnd = rcvwnd as u32;
        }
        0
    }

    fn wait_snd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }

    fn defer_new_data(&mut self) {
        self.defer_new_data = true;
    }

    fn take_queued(&mut self, max: usize) -> Option<(Vec<u8>, u8)> {
        let (len, frg) = {
            let first = self.snd_queue.front()?;
            (first.data.len(), first.frg)
        };
        if len > max {
            let mut chunk = self.data_pool.pop().unwrap_or_default();
            chunk.clear();
            chunk.extend_from_slice(&self.snd_queue[0].data[..max]);
            self.snd_queue[0].data.drain(..max);
            return Some((chunk, frg));
        }
        let mut segment = self.snd_queue.pop_front()?;
        if self.stream != 0 {
            while segment.data.len() < max {
                let Some(next_len) = self.snd_queue.front().map(|seg| seg.data.len()) else {
                    break;
                };
                let take = max - segment.data.len();
                if next_len <= take {
                    let Some(mut next) = self.snd_queue.pop_front() else {
                        break;
                    };
                    segment.data.extend_from_slice(&next.data);
                    next.data.clear();
                    if self.data_pool.len() < DATA_POOL {
                        self.data_pool.push(next.data);
                    }
                } else {
                    let Some(next) = self.snd_queue.front_mut() else {
                        break;
                    };
                    segment.data.extend_from_slice(&next.data[..take]);
                    next.data.drain(..take);
                    break;
                }
            }
        }
        Some((segment.data, frg))
    }

    fn flush_data_budget(&mut self, mut budget: usize, now: u32, output: &mut dyn FnMut(Vec<u8>)) {
        if !self.defer_new_data || self.snd_queue.is_empty() {
            return;
        }
        let mut cwnd = self.snd_wnd.min(self.rmt_wnd);
        if self.nocwnd == 0 {
            cwnd = self.cwnd.min(cwnd);
        }
        let limit = self.snd_una.wrapping_add(cwnd);
        let mut available = 0usize;
        while available < self.snd_queue.len()
            && timediff(self.snd_nxt.wrapping_add(available as u32), limit) < 0
        {
            available += 1;
        }
        let mss = self.mss as usize;
        let wnd = self.wnd_unused();
        let una = self.rcv_nxt;
        while available > 0 {
            let Some(desired) = budget.checked_sub(2 + OVERHEAD).filter(|&n| n > 0) else {
                break;
            };
            let size = desired.min(mss);
            let Some((data, frg)) = self.take_queued(size) else {
                break;
            };
            if data.is_empty() {
                break;
            }
            let segment = Segment {
                conv: self.conv,
                cmd: CMD_PUSH,
                frg,
                wnd,
                ts: now,
                sn: self.snd_nxt,
                una,
                rto: self.rx_rto,
                xmit: 1,
                resendts: now.wrapping_add(self.rx_rto),
                data,
                ..Segment::default()
            };
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            let mut out = Vec::with_capacity(OVERHEAD + segment.data.len());
            segment.encode(&mut out);
            out.extend_from_slice(&segment.data);
            debug_assert!(out.len() <= self.mtu as usize);
            debug_assert!(2 + out.len() <= budget);
            budget = budget.saturating_sub(2 + out.len());
            available -= 1;
            self.snd_buf.push_back(segment);
            output(out);
        }
    }

    fn wnd_unused(&self) -> u16 {
        let used = self.rcv_queue.len();
        if used < self.rcv_wnd as usize {
            (self.rcv_wnd as usize - used) as u16
        } else {
            0
        }
    }

    pub(crate) fn peek_size(&self) -> i32 {
        let Some(first) = self.rcv_queue.front() else {
            return -1;
        };
        if first.frg == 0 {
            return first.data.len() as i32;
        }
        if self.rcv_queue.len() < usize::from(first.frg) + 1 {
            return -1;
        }
        let mut length = 0usize;
        for seg in &self.rcv_queue {
            length += seg.data.len();
            if seg.frg == 0 {
                break;
            }
        }
        length as i32
    }

    pub(crate) fn recv(&mut self, buffer: &mut [u8]) -> i32 {
        let peek = self.peek_size();
        if peek < 0 {
            return -1;
        }
        if peek as usize > buffer.len() {
            return -2;
        }
        let fast_recover = self.rcv_queue.len() >= self.rcv_wnd as usize;
        let mut offset = 0usize;
        while let Some(front) = self.rcv_queue.front() {
            let len = front.data.len();
            let frg = front.frg;
            buffer[offset..offset + len].copy_from_slice(&front.data);
            offset += len;
            let Some(mut seg) = self.rcv_queue.pop_front() else {
                break;
            };
            if !seg.data.is_empty() && self.data_pool.len() < DATA_POOL {
                seg.data.clear();
                self.data_pool.push(seg.data);
            }
            if frg == 0 {
                break;
            }
        }
        let mut moved = 0usize;
        for seg in &self.rcv_buf {
            if seg.sn == self.rcv_nxt && self.rcv_queue.len() + moved < self.rcv_wnd as usize {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                moved += 1;
            } else {
                break;
            }
        }
        if moved > 0 {
            for seg in self.rcv_buf.drain(..moved) {
                self.rcv_queue.push_back(seg);
            }
        }
        if self.rcv_queue.len() < self.rcv_wnd as usize && fast_recover {
            self.probe |= ASK_TELL;
        }
        offset as i32
    }

    pub(crate) fn send(&mut self, mut buffer: &[u8]) -> i32 {
        if buffer.is_empty() {
            return -1;
        }
        let mss = self.mss as usize;
        if self.stream != 0 {
            if let Some(seg) = self.snd_queue.back_mut()
                && seg.data.len() < mss
            {
                let extend = (mss - seg.data.len()).min(buffer.len());
                seg.data.extend_from_slice(&buffer[..extend]);
                buffer = &buffer[extend..];
            }
            if buffer.is_empty() {
                return 0;
            }
        }
        let count = if buffer.len() <= mss {
            1
        } else {
            buffer.len().div_ceil(mss)
        };
        if count > 255 {
            return -2;
        }
        for i in 0..count {
            let size = buffer.len().min(mss);
            let mut data = self.data_pool.pop().unwrap_or_default();
            data.clear();
            data.extend_from_slice(&buffer[..size]);
            let seg = Segment {
                data,
                frg: if self.stream == 0 {
                    (count - i - 1) as u8
                } else {
                    0
                },
                ..Segment::default()
            };
            self.snd_queue.push_back(seg);
            buffer = &buffer[size..];
        }
        0
    }

    fn update_ack(&mut self, rtt: i32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttvar = rtt >> 1;
        } else {
            let mut delta = rtt - self.rx_srtt;
            self.rx_srtt += delta >> 3;
            if delta < 0 {
                delta = -delta;
            }
            if rtt < self.rx_srtt - self.rx_rttvar {
                self.rx_rttvar += (delta - self.rx_rttvar) >> 5;
            } else {
                self.rx_rttvar += (delta - self.rx_rttvar) >> 2;
            }
        }
        let rto = self.rx_srtt as u32 + self.interval.max((self.rx_rttvar as u32) << 2);
        self.rx_rto = self.rx_minrto.max(rto).min(RTO_MAX);
    }

    fn shrink_buf(&mut self) {
        self.snd_una = self.snd_buf.front().map_or(self.snd_nxt, |seg| seg.sn);
    }

    fn parse_ack(&mut self, sn: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }
        for seg in &mut self.snd_buf {
            if sn == seg.sn {
                seg.acked = 1;
                break;
            }
            if timediff(sn, seg.sn) < 0 {
                break;
            }
        }
    }

    fn parse_fastack(&mut self, sn: u32, ts: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }
        for seg in &mut self.snd_buf {
            if timediff(sn, seg.sn) < 0 {
                break;
            }
            if sn != seg.sn && timediff(seg.ts, ts) <= 0 {
                seg.fastack += 1;
            }
        }
    }

    fn parse_una(&mut self, una: u32) -> usize {
        let mut count = 0usize;
        while let Some(sn) = self.snd_buf.front().map(|seg| seg.sn) {
            if timediff(una, sn) <= 0 {
                break;
            }
            let Some(mut seg) = self.snd_buf.pop_front() else {
                break;
            };
            if !seg.data.is_empty() && self.data_pool.len() < DATA_POOL {
                seg.data.clear();
                self.data_pool.push(seg.data);
            }
            count += 1;
        }
        count
    }

    fn parse_data(&mut self, newseg: Segment) -> Option<Vec<u8>> {
        let sn = newseg.sn;
        if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) >= 0
            || timediff(sn, self.rcv_nxt) < 0
        {
            return Some(newseg.data);
        }
        let mut insert_idx = 0usize;
        let mut repeat = false;
        for (i, seg) in self.rcv_buf.iter().enumerate().rev() {
            if seg.sn == sn {
                repeat = true;
                break;
            }
            if timediff(sn, seg.sn) > 0 {
                insert_idx = i + 1;
                break;
            }
        }
        if repeat {
            return Some(newseg.data);
        }
        self.rcv_buf.insert(insert_idx, newseg);
        let mut count = 0usize;
        for seg in &self.rcv_buf {
            if seg.sn == self.rcv_nxt && self.rcv_queue.len() + count < self.rcv_wnd as usize {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                count += 1;
            } else {
                break;
            }
        }
        if count > 0 {
            for seg in self.rcv_buf.drain(..count) {
                self.rcv_queue.push_back(seg);
            }
        }
        None
    }

    pub(crate) fn input(
        &mut self,
        data: &[u8],
        regular: bool,
        ack_no_delay: bool,
        now: u32,
        output: &mut dyn FnMut(Vec<u8>),
    ) -> i32 {
        let snd_una = self.snd_una;
        if data.len() < OVERHEAD {
            return -1;
        }
        let mut pos = 0usize;
        let mut latest = 0u32;
        let mut flag = 0i32;
        let mut window_slides = false;
        while data.len() - pos >= OVERHEAD {
            let head = &data[pos..pos + OVERHEAD];
            let conv = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
            let cmd = head[4];
            let frg = head[5];
            let wnd = u16::from_le_bytes([head[6], head[7]]);
            let ts = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
            let sn = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
            let una = u32::from_le_bytes([head[16], head[17], head[18], head[19]]);
            let length = u32::from_le_bytes([head[20], head[21], head[22], head[23]]);
            if conv != self.conv {
                return -1;
            }
            let length = length as usize;
            if data.len() - pos - OVERHEAD < length {
                return -2;
            }
            if !matches!(cmd, CMD_PUSH | CMD_ACK | CMD_WASK | CMD_WINS) {
                return -3;
            }
            if regular {
                self.rmt_wnd = u32::from(wnd);
            }
            if self.parse_una(una) > 0 {
                window_slides = true;
            }
            self.shrink_buf();
            if cmd == CMD_ACK {
                self.parse_ack(sn);
                self.parse_fastack(sn, ts);
                flag |= 1;
                latest = ts;
            } else if cmd == CMD_PUSH {
                if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) < 0 {
                    self.acklist.push(AckItem { sn, ts });
                    if timediff(sn, self.rcv_nxt) >= 0 {
                        let mut payload = self.data_pool.pop().unwrap_or_default();
                        payload.clear();
                        payload.extend_from_slice(&data[pos + OVERHEAD..pos + OVERHEAD + length]);
                        let newseg = Segment {
                            conv,
                            cmd,
                            frg,
                            wnd,
                            ts,
                            sn,
                            una,
                            data: payload,
                            ..Segment::default()
                        };
                        if let Some(mut payload) = self.parse_data(newseg)
                            && !payload.is_empty()
                            && self.data_pool.len() < DATA_POOL
                        {
                            payload.clear();
                            self.data_pool.push(payload);
                        }
                    }
                }
            } else if cmd == CMD_WASK {
                self.probe |= ASK_TELL;
            }
            pos += OVERHEAD + length;
        }
        if flag != 0 && regular && timediff(now, latest) >= 0 {
            self.update_ack(timediff(now, latest));
        }
        if self.nocwnd == 0 && timediff(self.snd_una, snd_una) > 0 && self.cwnd < self.rmt_wnd {
            let mss = self.mss;
            if self.cwnd < self.ssthresh {
                self.cwnd += 1;
                self.incr += mss;
            } else {
                if self.incr < mss {
                    self.incr = mss;
                }
                self.incr += mss * mss / self.incr + mss / 16;
                if (self.cwnd + 1) * mss <= self.incr {
                    self.cwnd = (self.incr + mss - 1)
                        .checked_div(mss)
                        .unwrap_or(self.incr + mss - 1);
                }
            }
            if self.cwnd > self.rmt_wnd {
                self.cwnd = self.rmt_wnd;
                self.incr = self.rmt_wnd * mss;
            }
        }
        if window_slides {
            self.flush(false, now, output);
        } else if ack_no_delay && !self.acklist.is_empty() {
            self.flush(true, now, output);
        }
        0
    }

    pub(crate) fn flush(
        &mut self,
        ack_only: bool,
        now: u32,
        output: &mut dyn FnMut(Vec<u8>),
    ) -> u32 {
        let mut out = Vec::new();
        macro_rules! make_space {
            ($space:expr) => {
                if out.len() + $space > self.mtu as usize && !out.is_empty() {
                    output(std::mem::take(&mut out));
                }
                if out.capacity() == 0 {
                    out.reserve_exact((self.mtu as usize).max($space));
                }
            };
        }
        macro_rules! flush_buffer {
            () => {
                if !out.is_empty() {
                    output(std::mem::take(&mut out));
                }
            };
        }
        let mut ack_seg = Segment {
            conv: self.conv,
            cmd: CMD_ACK,
            wnd: self.wnd_unused(),
            una: self.rcv_nxt,
            ..Segment::default()
        };
        let ack_len = self.acklist.len();
        for (i, ack) in self.acklist.drain(..).enumerate() {
            make_space!(OVERHEAD);
            if timediff(ack.sn, self.rcv_nxt) >= 0 || i + 1 == ack_len {
                ack_seg.sn = ack.sn;
                ack_seg.ts = ack.ts;
                ack_seg.encode(&mut out);
            }
        }
        if ack_only {
            flush_buffer!();
            return self.interval;
        }
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = PROBE_INIT;
                self.ts_probe = now.wrapping_add(self.probe_wait);
            } else if timediff(now, self.ts_probe) >= 0 {
                if self.probe_wait < PROBE_INIT {
                    self.probe_wait = PROBE_INIT;
                }
                self.probe_wait += self.probe_wait / 2;
                if self.probe_wait > PROBE_LIMIT {
                    self.probe_wait = PROBE_LIMIT;
                }
                self.ts_probe = now.wrapping_add(self.probe_wait);
                self.probe |= ASK_SEND;
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }
        if self.probe & ASK_SEND != 0 {
            ack_seg.cmd = CMD_WASK;
            make_space!(OVERHEAD);
            ack_seg.encode(&mut out);
        }
        if self.probe & ASK_TELL != 0 {
            ack_seg.cmd = CMD_WINS;
            make_space!(OVERHEAD);
            ack_seg.encode(&mut out);
        }
        self.probe = 0;
        let mut cwnd = self.snd_wnd.min(self.rmt_wnd);
        if self.nocwnd == 0 {
            cwnd = self.cwnd.min(cwnd);
        }
        let mut new_count = 0usize;
        if !self.defer_new_data {
            let mut next = self.snd_nxt;
            let limit = self.snd_una.wrapping_add(cwnd);
            while new_count < self.snd_queue.len() && timediff(next, limit) < 0 {
                next = next.wrapping_add(1);
                new_count += 1;
            }
            if new_count > 0 {
                for i in 0..new_count {
                    let Some(mut seg) = self.snd_queue.pop_front() else {
                        break;
                    };
                    seg.conv = self.conv;
                    seg.cmd = CMD_PUSH;
                    seg.sn = self.snd_nxt.wrapping_add(i as u32);
                    self.snd_buf.push_back(seg);
                }
                self.snd_nxt = next;
            }
        }
        let resent = if self.fastresend <= 0 {
            u32::MAX
        } else {
            self.fastresend as u32
        };
        let mut change = 0u64;
        let mut lost = 0u64;
        let mut minrto = self.interval as i32;
        let dead_link = self.dead_link;
        let nodelay = self.nodelay;
        let rx_rto = self.rx_rto;
        let wnd = ack_seg.wnd;
        let una = ack_seg.una;
        for segment in &mut self.snd_buf {
            if segment.acked == 1 {
                continue;
            }
            let mut needsend = false;
            if segment.xmit == 0 {
                needsend = true;
                segment.rto = rx_rto;
                segment.resendts = now.wrapping_add(segment.rto);
            } else if segment.fastack >= resent || (segment.fastack > 0 && new_count == 0) {
                needsend = true;
                segment.fastack = 0;
                segment.rto = rx_rto;
                segment.resendts = now.wrapping_add(segment.rto);
                change += 1;
            } else if timediff(now, segment.resendts) >= 0 {
                needsend = true;
                if nodelay == 0 {
                    segment.rto = segment.rto.wrapping_add(rx_rto);
                } else {
                    segment.rto = segment.rto.wrapping_add(rx_rto / 2);
                }
                segment.fastack = 0;
                segment.resendts = now.wrapping_add(segment.rto);
                lost += 1;
            }
            if needsend {
                segment.xmit += 1;
                segment.ts = now;
                segment.wnd = wnd;
                segment.una = una;
                make_space!(OVERHEAD + segment.data.len());
                segment.encode(&mut out);
                out.extend_from_slice(&segment.data);
                if segment.xmit >= dead_link {
                    self.state = 0xffff_ffff;
                }
            }
            let rto = timediff(segment.resendts, now);
            if rto > 0 && rto < minrto {
                minrto = rto;
            }
        }
        flush_buffer!();
        if self.nocwnd == 0 {
            if change > 0 {
                let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
                self.ssthresh = (inflight / 2).max(THRESH_MIN);
                self.cwnd = self.ssthresh.wrapping_add(resent);
                self.incr = self.cwnd * self.mss;
            }
            if lost > 0 {
                self.ssthresh = (cwnd / 2).max(THRESH_MIN);
                self.cwnd = 1;
                self.incr = self.mss;
            }
            if self.cwnd < 1 {
                self.cwnd = 1;
                self.incr = self.mss;
            }
        }
        minrto as u32
    }
}

pub(crate) type KcpSink = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

struct KcpState {
    kcp: Kcp,
    buffer: Vec<u8>,
    offset: usize,
    closed: bool,
}

pub(crate) struct KcpConn {
    state: Mutex<KcpState>,
    cv: Condvar,
    closed: AtomicBool,
    start: Instant,
    sink: KcpSink,
    wake: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl KcpConn {
    pub(crate) fn new(conv: u32, mtu: usize, sink: KcpSink) -> Arc<Self> {
        let mut kcp = Kcp::new(conv);
        kcp.stream = 1;
        kcp.no_delay(0, 0, 0, 1);
        kcp.wnd_size(64, 64);
        kcp.set_mtu(mtu);
        let conn = Arc::new(Self {
            state: Mutex::new(KcpState {
                kcp,
                buffer: Vec::new(),
                offset: 0,
                closed: false,
            }),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
            start: Instant::now(),
            sink,
            wake: OnceLock::new(),
        });
        let scheduler = Arc::clone(&conn);
        std::thread::spawn(move || scheduler.schedule());
        conn
    }

    fn now_ms(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn emit(&self, data: Vec<u8>) {
        (self.sink)(data);
    }

    fn schedule(&self) {
        while !self.closed.load(Ordering::Acquire) {
            let wait = {
                let mut state = self.state.lock().unwrap();
                if state.closed {
                    break;
                }
                let now = self.now_ms();
                let mut output = |buf: Vec<u8>| self.emit(buf);
                let interval = state.kcp.flush(false, now, &mut output);
                if state.kcp.wait_snd() < state.kcp.snd_wnd.min(state.kcp.rmt_wnd) as usize {
                    self.cv.notify_all();
                }
                interval
            };
            std::thread::sleep(Duration::from_millis(u64::from(wait.max(1))));
        }
    }

    pub(crate) fn input(&self, data: &[u8]) {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return;
        }
        let now = self.now_ms();
        let mut output = |buf: Vec<u8>| self.emit(buf);
        state.kcp.input(data, true, false, now, &mut output);
        if state.kcp.acklist.len() >= 16 {
            state.kcp.flush(false, now, &mut output);
        }
        if state.kcp.peek_size() > 0
            || state.kcp.wait_snd() < state.kcp.snd_wnd.min(state.kcp.rmt_wnd) as usize
        {
            self.cv.notify_all();
        }
    }

    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if !state.closed {
            state.kcp.defer_new_data = false;
            let now = self.now_ms();
            let mut output = |buf: Vec<u8>| self.emit(buf);
            state.kcp.flush(false, now, &mut output);
            state.closed = true;
        }
        drop(state);
        self.cv.notify_all();
    }

    pub(crate) fn get_conv(&self) -> u32 {
        self.state.lock().unwrap().kcp.conv
    }

    pub(crate) fn set_wake(&self, wake: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.wake.set(wake);
    }

    pub(crate) fn defer_new_data(&self) {
        let mut state = self.state.lock().unwrap();
        state.kcp.defer_new_data();
    }

    pub(crate) fn flush_data_budget(&self, budget: usize, output: &mut dyn FnMut(Vec<u8>)) {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return;
        }
        let now = self.now_ms();
        state.kcp.flush_data_budget(budget, now, output);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl KcpConn {
    pub(crate) fn read_some(&self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock().unwrap();
        loop {
            if state.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "kcp closed"));
            }
            if state.offset < state.buffer.len() {
                let n = out.len().min(state.buffer.len() - state.offset);
                out[..n].copy_from_slice(&state.buffer[state.offset..state.offset + n]);
                state.offset += n;
                if state.offset == state.buffer.len() {
                    state.buffer.clear();
                    state.offset = 0;
                }
                return Ok(n);
            }
            let size = state.kcp.peek_size();
            if size > 0 {
                let size = size as usize;
                if out.len() >= size {
                    let n = state.kcp.recv(out);
                    return Ok(n.max(0) as usize);
                }
                let mut buffer = std::mem::take(&mut state.buffer);
                buffer.clear();
                buffer.resize(size, 0);
                let n = state.kcp.recv(&mut buffer);
                if n > 0 {
                    let n = n as usize;
                    let copy = out.len().min(n);
                    out[..copy].copy_from_slice(&buffer[..copy]);
                    state.buffer = buffer;
                    state.offset = copy;
                    return Ok(copy);
                }
                buffer.clear();
                state.buffer = buffer;
                state.offset = 0;
            }
            state = self.cv.wait(state).unwrap();
        }
    }

    pub(crate) fn write_all_data(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = self.write_some(data)?;
            data = &data[n..];
        }
        Ok(())
    }

    pub(crate) fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock().unwrap();
        loop {
            if state.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "kcp closed"));
            }
            let waitsnd = state.kcp.wait_snd();
            if waitsnd < state.kcp.snd_wnd as usize && waitsnd < state.kcp.rmt_wnd as usize {
                let mss = state.kcp.mss as usize;
                let mut chunk = data;
                while !chunk.is_empty() {
                    let size = chunk.len().min(mss);
                    state.kcp.send(&chunk[..size]);
                    chunk = &chunk[size..];
                }
                let deferred = state.kcp.defer_new_data;
                let now = self.now_ms();
                let mut output = |buf: Vec<u8>| self.emit(buf);
                state.kcp.flush(false, now, &mut output);
                self.cv.notify_all();
                drop(state);
                if deferred && let Some(wake) = self.wake.get() {
                    wake();
                }
                return Ok(data.len());
            }
            state = self.cv.wait(state).unwrap();
        }
    }
}

#[derive(Clone)]
struct ListenerSession {
    conn: Arc<KcpConn>,
    last_seen: Instant,
}

struct ListenerState {
    sessions: HashMap<[u8; 8], ListenerSession>,
    accepts: VecDeque<Arc<KcpConn>>,
}

pub(crate) struct KcpListener {
    state: Mutex<ListenerState>,
    cv: Condvar,
    mtu: usize,
    closed: AtomicBool,
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl KcpListener {
    pub(crate) fn new(mtu: usize) -> Self {
        Self {
            state: Mutex::new(ListenerState {
                sessions: HashMap::new(),
                accepts: VecDeque::new(),
            }),
            cv: Condvar::new(),
            mtu,
            closed: AtomicBool::new(false),
            wake: None,
        }
    }

    pub(crate) fn set_wake(&mut self, wake: impl Fn() + Send + Sync + 'static) {
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        self.wake = Some(wake);
    }

    pub(crate) fn flush_data(
        &self,
        remote: [u8; 8],
        budget: usize,
        output: &mut dyn FnMut(Vec<u8>),
    ) {
        let conn = {
            let state = self.state.lock().unwrap();
            state
                .sessions
                .get(&remote)
                .map(|session| Arc::clone(&session.conn))
        };
        if let Some(conn) = conn {
            conn.flush_data_budget(budget, output);
        }
    }

    pub(crate) fn input(
        &self,
        data: &[u8],
        remote: [u8; 8],
        sink: impl Fn(u32) -> KcpSink + Send + Sync,
    ) {
        if data.len() < OVERHEAD || self.closed.load(Ordering::Acquire) {
            return;
        }
        let cmd_flag = u16::from_le_bytes([data[4], data[5]]);
        if cmd_flag == 0x00f1 || cmd_flag == 0x00f2 {
            return;
        }
        let conv = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let sn = u32::from_le_bytes([
            data[SN_OFFSET],
            data[SN_OFFSET + 1],
            data[SN_OFFSET + 2],
            data[SN_OFFSET + 3],
        ]);
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let stale: Vec<_> = state
            .sessions
            .iter()
            .filter(|(_, session)| {
                session.conn.is_closed()
                    || now.saturating_duration_since(session.last_seen) >= SESSION_IDLE
            })
            .map(|(&key, _)| key)
            .collect();
        for key in stale {
            if let Some(session) = state.sessions.remove(&key) {
                session.conn.close();
            }
        }
        if let Some(session) = state.sessions.get(&remote).cloned() {
            if conv == session.conn.get_conv() {
                if let Some(session) = state.sessions.get_mut(&remote) {
                    session.last_seen = now;
                }
                session.conn.input(data);
                return;
            }
            if sn != 0 {
                return;
            }
            session.conn.close();
            state.sessions.remove(&remote);
        }
        if state.accepts.len() >= ACCEPT_BACKLOG {
            return;
        }
        let conn = KcpConn::new(conv, self.mtu, sink(conv));
        conn.defer_new_data();
        if let Some(wake) = &self.wake {
            conn.set_wake(Arc::clone(wake));
        }
        conn.input(data);
        state.sessions.insert(
            remote,
            ListenerSession {
                conn: Arc::clone(&conn),
                last_seen: now,
            },
        );
        state.accepts.push_back(conn);
        self.cv.notify_all();
    }

    pub(crate) fn accept(&self) -> io::Result<Arc<KcpConn>> {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(conn) = state.accepts.pop_front() {
                return Ok(conn);
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
            }
            state = self.cv.wait(state).unwrap();
        }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap();
        for session in state.sessions.values() {
            session.conn.close();
        }
        state.sessions.clear();
        drop(state);
        self.cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(conv: u32, sn: u32, data: &[u8]) -> Vec<u8> {
        let seg = Segment {
            conv,
            cmd: CMD_PUSH,
            sn,
            data: data.to_vec(),
            ..Segment::default()
        };
        let mut out = Vec::new();
        seg.encode(&mut out);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn data_pool_reuses_segment_buffers_in_both_directions() {
        let mut kcp = Kcp::new(7);
        kcp.no_delay(1, 10, 0, 1);
        let payload = vec![b'x'; 64];
        assert_eq!(kcp.send(&payload), 0);
        let send_ptr = kcp.snd_queue[0].data.as_ptr();
        let send_capacity = kcp.snd_queue[0].data.capacity();
        kcp.flush(false, 0, &mut |_| {});
        assert_eq!(kcp.parse_una(1), 1);
        assert_eq!(kcp.data_pool.len(), 1);
        assert_eq!(kcp.send(&payload), 0);
        assert!(std::ptr::eq(kcp.snd_queue[0].data.as_ptr(), send_ptr));
        assert_eq!(kcp.snd_queue[0].data.capacity(), send_capacity);

        let incoming = push(7, 0, &payload);
        kcp.input(&incoming, true, false, 0, &mut |_| {});
        let recv_ptr = kcp.rcv_queue[0].data.as_ptr();
        let recv_capacity = kcp.rcv_queue[0].data.capacity();
        let mut out = [0u8; 64];
        assert_eq!(kcp.recv(&mut out), 64);
        assert_eq!(out.as_slice(), payload.as_slice());
        let incoming = push(7, 1, &payload);
        kcp.input(&incoming, true, false, 0, &mut |_| {});
        assert!(std::ptr::eq(kcp.rcv_queue[0].data.as_ptr(), recv_ptr));
        assert_eq!(kcp.rcv_queue[0].data.capacity(), recv_capacity);
    }

    fn packet_data(packet: &[u8]) -> &[u8] {
        let length = u32::from_le_bytes([packet[20], packet[21], packet[22], packet[23]]) as usize;
        assert_eq!(packet.len(), OVERHEAD + length);
        &packet[OVERHEAD..]
    }

    #[test]
    fn deferred_data_packs_into_reply_budget_within_safe_mtu() {
        let mut kcp = Kcp::new(7);
        kcp.stream = 1;
        kcp.no_delay(0, 0, 0, 1);
        kcp.wnd_size(64, 64);
        assert_eq!(kcp.set_mtu(932), 0);
        kcp.defer_new_data();
        let data: Vec<u8> = (0..2000).map(|i| (i % 251) as u8).collect();
        assert_eq!(kcp.send(&data), 0);
        assert_eq!(
            kcp.snd_queue
                .iter()
                .map(|segment| segment.data.len())
                .collect::<Vec<_>>(),
            vec![908, 908, 184]
        );

        let mut normal = Vec::new();
        kcp.flush(false, 0, &mut |packet| normal.push(packet));
        assert!(normal.is_empty());
        assert_eq!(kcp.snd_nxt, 0);

        let mut packets = Vec::new();
        kcp.flush_data_budget(1144, 0, &mut |packet| packets.push(packet));
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].len(), 932);
        assert_eq!(packets[1].len(), 208);
        assert_eq!(
            packets.iter().map(|packet| packet.len() + 2).sum::<usize>(),
            1144
        );
        assert!(packets.iter().all(|packet| packet.len() <= 932));
        let mut delivered = Vec::new();
        for packet in &packets {
            delivered.extend_from_slice(packet_data(packet));
        }
        assert_eq!(delivered.as_slice(), &data[..1092]);
        assert_eq!(kcp.snd_nxt, 2);
        assert_eq!(
            kcp.snd_buf
                .iter()
                .map(|segment| segment.data.len())
                .collect::<Vec<_>>(),
            vec![908, 184]
        );
        assert_eq!(
            kcp.snd_queue
                .iter()
                .map(|segment| segment.data.len())
                .sum::<usize>(),
            908
        );

        let mut packets = Vec::new();
        kcp.flush_data_budget(1144, 1, &mut |packet| packets.push(packet));
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 932);
        delivered.extend_from_slice(packet_data(&packets[0]));
        assert_eq!(delivered, data);
        assert_eq!(kcp.snd_nxt, 3);
        assert!(kcp.snd_queue.is_empty());

        let mut resent = Vec::new();
        kcp.flush(false, 200, &mut |packet| resent.push(packet));
        assert!(!resent.is_empty());
        assert!(resent.iter().all(|packet| packet.len() <= 932));
    }

    #[test]
    fn deferred_window_limits_new_segments() {
        let mut kcp = Kcp::new(7);
        kcp.stream = 1;
        kcp.no_delay(0, 0, 0, 1);
        kcp.wnd_size(1, 1);
        kcp.rmt_wnd = 1;
        assert_eq!(kcp.set_mtu(932), 0);
        kcp.defer_new_data();
        let data = vec![b'x'; 1500];
        assert_eq!(kcp.send(&data), 0);

        let mut packets = Vec::new();
        kcp.flush_data_budget(1200, 0, &mut |packet| packets.push(packet));
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 932);
        assert_eq!(kcp.snd_nxt, 1);
        assert!(!kcp.snd_queue.is_empty());
    }

    #[test]
    fn deferred_write_wakes_and_waits_for_budgeted_flush() {
        let packets = Arc::new(Mutex::new(Vec::new()));
        let sink_packets = Arc::clone(&packets);
        let conn = KcpConn::new(
            7,
            932,
            Arc::new(move |data| sink_packets.lock().unwrap().push(data)),
        );
        conn.defer_new_data();
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_count = Arc::clone(&wakes);
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            wake_count.fetch_add(1, Ordering::AcqRel);
        });
        conn.set_wake(wake);
        let data: Vec<u8> = (0..2000).map(|i| (i % 251) as u8).collect();
        conn.write_some(&data).unwrap();
        assert!(packets.lock().unwrap().is_empty());
        assert_eq!(wakes.load(Ordering::Acquire), 1);

        conn.flush_data_budget(1200, &mut |packet| packets.lock().unwrap().push(packet));
        conn.flush_data_budget(1200, &mut |packet| packets.lock().unwrap().push(packet));
        let packets = packets.lock().unwrap();
        assert!(packets.iter().all(|packet| packet.len() <= 932));
        let delivered: Vec<u8> = packets
            .iter()
            .flat_map(|packet| packet_data(packet).iter().copied())
            .collect();
        assert_eq!(delivered, data);
        drop(packets);
        conn.close();
    }

    #[test]
    fn listener_flushes_deferred_data_for_its_session() {
        let mut listener = KcpListener::new(932);
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_count = Arc::clone(&wakes);
        listener.set_wake(move || {
            wake_count.fetch_add(1, Ordering::AcqRel);
        });
        let remote = [9u8; 8];
        let mut incoming = push(7, 0, b"request");
        incoming[6..8].copy_from_slice(&64u16.to_le_bytes());
        let sink_packets = Arc::new(Mutex::new(Vec::new()));
        let sink_sink = Arc::clone(&sink_packets);
        listener.input(&incoming, remote, move |_| {
            let sink_packets = Arc::clone(&sink_sink);
            Arc::new(move |data| sink_packets.lock().unwrap().push(data))
        });
        let conn = listener.accept().unwrap();
        let data = vec![b'z'; 500];
        conn.write_some(&data).unwrap();
        assert_eq!(wakes.load(Ordering::Acquire), 1);

        let mut packets = Vec::new();
        listener.flush_data(remote, 934, &mut |packet| packets.push(packet));
        assert_eq!(packets.len(), 1);
        assert!(packets[0].len() <= 932);
        assert_eq!(packet_data(&packets[0]), data.as_slice());
        let mut none = Vec::new();
        listener.flush_data([8u8; 8], 934, &mut |packet| none.push(packet));
        assert!(none.is_empty());
        listener.close();
    }

    #[test]
    fn read_some_reuses_the_leftover_buffer() {
        let conn = KcpConn::new(7, 1400, Arc::new(|_| {}));
        conn.input(&push(7, 0, b"first"));
        let mut byte = [0u8; 1];
        assert_eq!(conn.read_some(&mut byte).unwrap(), 1);
        assert_eq!(byte, [b'f']);
        let pointer = conn.state.lock().unwrap().buffer.as_ptr();
        let capacity = conn.state.lock().unwrap().buffer.capacity();
        let mut rest = [0u8; 4];
        conn.read_some(&mut rest).unwrap();
        assert_eq!(&rest, b"irst");
        conn.input(&push(7, 1, b"other"));
        conn.read_some(&mut byte).unwrap();
        assert_eq!(byte, [b'o']);
        assert!(std::ptr::eq(
            conn.state.lock().unwrap().buffer.as_ptr(),
            pointer
        ));
        assert_eq!(conn.state.lock().unwrap().buffer.capacity(), capacity);
        conn.close();
    }

    #[test]
    fn an_idle_flush_allocates_nothing() {
        let mut kcp = Kcp::new(7);
        let ((interval, sent), counts) = ferrox_core::alloc_count::measure(|| {
            let mut sent = 0usize;
            let interval = kcp.flush(false, 0, &mut |packet| {
                sent = sent.wrapping_add(packet.len());
            });
            (interval, sent)
        });
        assert_eq!(interval, INTERVAL);
        assert_eq!(sent, 0);
        assert_eq!(counts.allocs, 0, "an idle flush allocated: {counts:?}");
    }

    #[test]
    fn the_queues_keep_wire_order_across_receive_and_reply() {
        let mut sender = Kcp::new(9);
        let mut receiver = Kcp::new(9);
        sender.no_delay(0, 0, 0, 1);
        sender.wnd_size(64, 64);
        receiver.wnd_size(64, 64);
        for chunk in [
            b"one".as_slice(),
            b"two".as_slice(),
            b"three".as_slice(),
            b"four".as_slice(),
        ] {
            assert_eq!(sender.send(chunk), 0);
        }
        let mut packets = Vec::new();
        sender.flush(false, 0, &mut |packet| packets.push(packet));
        assert_eq!(packets.len(), 1);
        for packet in &packets {
            receiver.input(packet, false, false, 0, &mut |_| {});
        }
        let mut out = [0u8; 16];
        for expected in [
            b"one".as_slice(),
            b"two".as_slice(),
            b"three".as_slice(),
            b"four".as_slice(),
        ] {
            assert_eq!(receiver.recv(&mut out), expected.len() as i32);
            assert_eq!(&out[..expected.len()], expected);
        }
        assert_eq!(receiver.recv(&mut out), -1);
    }

    #[test]
    fn the_segment_header_is_the_wire_layout() {
        let seg = Segment {
            conv: 0x1122_3344,
            cmd: CMD_PUSH,
            frg: 2,
            wnd: 64,
            ts: 0x5566_7788,
            sn: 0x1234_5678,
            una: 0x9abc_def0,
            data: vec![0xab; 100],
            ..Segment::default()
        };
        let mut out = Vec::new();
        seg.encode(&mut out);
        let mut old = Vec::new();
        old.extend_from_slice(&seg.conv.to_le_bytes());
        old.push(seg.cmd);
        old.push(seg.frg);
        old.extend_from_slice(&seg.wnd.to_le_bytes());
        old.extend_from_slice(&seg.ts.to_le_bytes());
        old.extend_from_slice(&seg.sn.to_le_bytes());
        old.extend_from_slice(&seg.una.to_le_bytes());
        old.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
        assert_eq!(out, old);
    }

    const PROBE_ROUNDS: usize = 8;
    const HEADER_ROUNDS: usize = 1024;

    #[inline(never)]
    fn flush_queue_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut kcp = Kcp::new(7);
            kcp.no_delay(0, 0, 0, 1);
            kcp.wnd_size(16, 16);
            kcp.rmt_wnd = 16;
            kcp.set_mtu(1400);
            for i in 0..64u8 {
                kcp.send(&[i; 16]);
            }
            for step in 0..4u32 {
                kcp.flush(false, step, &mut |packet| {
                    total = total.wrapping_add(packet.len());
                });
                kcp.snd_una = kcp.snd_una.wrapping_add(16);
            }
        }
        total
    }

    #[test]
    fn the_kcp_flush_queue_probe_costs_the_queue_drain() {
        assert_eq!(
            flush_queue_probe(PROBE_ROUNDS),
            PROBE_ROUNDS * 64 * (OVERHEAD + 16)
        );
    }

    #[inline(never)]
    fn budget_flush_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut kcp = Kcp::new(7);
            kcp.no_delay(0, 0, 0, 1);
            kcp.wnd_size(64, 64);
            kcp.rmt_wnd = 64;
            kcp.set_mtu(1400);
            kcp.defer_new_data();
            for i in 0..64u8 {
                kcp.send(&[i; 16]);
            }
            for _ in 0..64 {
                kcp.flush_data_budget(2 + OVERHEAD + 16, 0, &mut |packet| {
                    total = total.wrapping_add(packet.len());
                });
            }
        }
        total
    }

    #[test]
    fn the_kcp_budget_flush_probe_costs_the_queue_drain() {
        assert_eq!(
            budget_flush_probe(PROBE_ROUNDS),
            PROBE_ROUNDS * 64 * (OVERHEAD + 16)
        );
    }

    #[inline(never)]
    fn recv_queue_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut kcp = Kcp::new(7);
            kcp.wnd_size(64, 64);
            kcp.rmt_wnd = 64;
            for sn in 0..32u32 {
                let packet = push(7, sn, &[sn as u8; 16]);
                kcp.input(&packet, false, false, 0, &mut |_| {});
            }
            let mut out = [0u8; 64];
            for _ in 0..32 {
                total = total.wrapping_add(kcp.recv(&mut out).max(0) as usize);
            }
        }
        total
    }

    #[test]
    fn the_kcp_recv_queue_probe_costs_the_queue_drain() {
        assert_eq!(recv_queue_probe(PROBE_ROUNDS), PROBE_ROUNDS * 32 * 16);
    }

    #[inline(never)]
    fn parse_una_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut kcp = Kcp::new(7);
            kcp.snd_buf.extend((0..32u32).map(|sn| Segment {
                sn,
                ..Segment::default()
            }));
            for una in 1..=32u32 {
                total = total.wrapping_add(kcp.parse_una(una));
            }
            std::hint::black_box(&kcp);
        }
        total
    }

    #[inline(never)]
    fn parse_una_old_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut snd_buf: Vec<Segment> = (0..32u32)
                .map(|sn| Segment {
                    sn,
                    ..Segment::default()
                })
                .collect();
            let mut data_pool: Vec<Vec<u8>> = Vec::new();
            for una in 1..=32u32 {
                let count = snd_buf
                    .iter()
                    .take_while(|seg| timediff(una, seg.sn) > 0)
                    .count();
                for mut seg in snd_buf.drain(..count) {
                    if !seg.data.is_empty() && data_pool.len() < DATA_POOL {
                        seg.data.clear();
                        data_pool.push(seg.data);
                    }
                }
                total = total.wrapping_add(count);
            }
            std::hint::black_box((&snd_buf, &data_pool));
        }
        total
    }

    #[test]
    fn the_kcp_parse_una_probe_costs_the_buffer_drain() {
        assert_eq!(parse_una_probe(PROBE_ROUNDS), PROBE_ROUNDS * 32);
        assert_eq!(
            parse_una_old_probe(PROBE_ROUNDS),
            parse_una_probe(PROBE_ROUNDS)
        );
    }

    #[inline(never)]
    fn idle_flush_probe(rounds: u32) -> u32 {
        let mut kcp = Kcp::new(7);
        let mut sent = 0usize;
        let mut total = 0u32;
        for step in 0..rounds {
            total = total.wrapping_add(kcp.flush(false, step, &mut |packet| {
                sent = sent.wrapping_add(packet.len());
            }));
        }
        total.wrapping_add(sent as u32)
    }

    #[test]
    fn the_kcp_idle_flush_probe_costs_no_work() {
        assert_eq!(
            idle_flush_probe(HEADER_ROUNDS as u32),
            HEADER_ROUNDS as u32 * INTERVAL
        );
    }

    #[inline(never)]
    fn encode_old_probe(seg: &Segment, rounds: usize) -> usize {
        let mut out = Vec::with_capacity(OVERHEAD);
        let mut fold = 0usize;
        for _ in 0..rounds {
            out.clear();
            out.extend_from_slice(&seg.conv.to_le_bytes());
            out.push(seg.cmd);
            out.push(seg.frg);
            out.extend_from_slice(&seg.wnd.to_le_bytes());
            out.extend_from_slice(&seg.ts.to_le_bytes());
            out.extend_from_slice(&seg.sn.to_le_bytes());
            out.extend_from_slice(&seg.una.to_le_bytes());
            out.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
            std::hint::black_box(&out);
            fold = fold.wrapping_add(std::hint::black_box(out.len()));
        }
        fold
    }

    #[inline(never)]
    fn encode_fast_probe(seg: &Segment, rounds: usize) -> usize {
        let mut out = Vec::with_capacity(OVERHEAD);
        let mut fold = 0usize;
        for _ in 0..rounds {
            out.clear();
            seg.encode(&mut out);
            std::hint::black_box(&out);
            fold = fold.wrapping_add(std::hint::black_box(out.len()));
        }
        fold
    }

    #[test]
    fn the_kcp_header_encode_probe_costs_the_header() {
        let seg = Segment {
            conv: 0x1122_3344,
            cmd: CMD_PUSH,
            frg: 2,
            wnd: 64,
            ts: 0x5566_7788,
            sn: 0x1234_5678,
            una: 0x9abc_def0,
            data: vec![0xab; 100],
            ..Segment::default()
        };
        let fast = encode_fast_probe(&seg, HEADER_ROUNDS);
        let old = encode_old_probe(&seg, HEADER_ROUNDS);
        assert_eq!(fast, HEADER_ROUNDS * OVERHEAD);
        assert_eq!(fast, old);
    }

    #[inline(never)]
    fn snd_queue_old_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut snd_queue: Vec<Segment> = (0..64u32)
                .map(|sn| Segment {
                    data: vec![sn as u8; 16],
                    ..Segment::default()
                })
                .collect();
            let mut snd_buf: Vec<Segment> = Vec::new();
            let mut snd_nxt = 0u32;
            for _step in 0..4u32 {
                let take = 16.min(snd_queue.len());
                if take > 0 {
                    for (i, mut seg) in snd_queue.drain(..take).enumerate() {
                        seg.conv = 7;
                        seg.cmd = CMD_PUSH;
                        seg.sn = snd_nxt.wrapping_add(i as u32);
                        snd_buf.push(seg);
                    }
                    snd_nxt = snd_nxt.wrapping_add(take as u32);
                }
            }
            total = total.wrapping_add(snd_buf.iter().map(|seg| seg.data.len()).sum::<usize>());
            std::hint::black_box((&snd_queue, &snd_buf));
        }
        total
    }

    #[inline(never)]
    fn snd_queue_fast_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut snd_queue: VecDeque<Segment> = (0..64u32)
                .map(|sn| Segment {
                    data: vec![sn as u8; 16],
                    ..Segment::default()
                })
                .collect();
            let mut snd_buf: VecDeque<Segment> = VecDeque::new();
            let mut snd_nxt = 0u32;
            for _step in 0..4u32 {
                let take = 16.min(snd_queue.len());
                for i in 0..take {
                    let Some(mut seg) = snd_queue.pop_front() else {
                        break;
                    };
                    seg.conv = 7;
                    seg.cmd = CMD_PUSH;
                    seg.sn = snd_nxt.wrapping_add(i as u32);
                    snd_buf.push_back(seg);
                }
                snd_nxt = snd_nxt.wrapping_add(take as u32);
            }
            total = total.wrapping_add(snd_buf.iter().map(|seg| seg.data.len()).sum::<usize>());
            std::hint::black_box((&snd_queue, &snd_buf));
        }
        total
    }

    #[inline(never)]
    fn recv_drain_old_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut rcv_queue: Vec<Segment> = (0..32u32)
                .map(|sn| Segment {
                    sn,
                    data: vec![sn as u8; 16],
                    ..Segment::default()
                })
                .collect();
            let mut data_pool: Vec<Vec<u8>> = Vec::new();
            let mut out = [0u8; 16];
            for _ in 0..32 {
                let first = rcv_queue.first().expect("queued");
                out[..first.data.len()].copy_from_slice(&first.data);
                std::hint::black_box(&out);
                let mut count = 0usize;
                for seg in &rcv_queue {
                    count += 1;
                    if seg.frg == 0 {
                        break;
                    }
                }
                for mut seg in rcv_queue.drain(..count) {
                    if !seg.data.is_empty() && data_pool.len() < DATA_POOL {
                        seg.data.clear();
                        data_pool.push(seg.data);
                    }
                }
                total = total.wrapping_add(out.len());
            }
            std::hint::black_box((&rcv_queue, &data_pool));
        }
        total
    }

    #[inline(never)]
    fn recv_drain_fast_probe(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut rcv_queue: VecDeque<Segment> = (0..32u32)
                .map(|sn| Segment {
                    sn,
                    data: vec![sn as u8; 16],
                    ..Segment::default()
                })
                .collect();
            let mut data_pool: Vec<Vec<u8>> = Vec::new();
            let mut out = [0u8; 16];
            for _ in 0..32 {
                while let Some(front) = rcv_queue.front() {
                    let len = front.data.len();
                    let frg = front.frg;
                    out[..len].copy_from_slice(&front.data);
                    std::hint::black_box(&out);
                    let Some(mut seg) = rcv_queue.pop_front() else {
                        break;
                    };
                    if !seg.data.is_empty() && data_pool.len() < DATA_POOL {
                        seg.data.clear();
                        data_pool.push(seg.data);
                    }
                    if frg == 0 {
                        break;
                    }
                }
                total = total.wrapping_add(out.len());
            }
            std::hint::black_box((&rcv_queue, &data_pool));
        }
        total
    }

    #[inline(never)]
    fn idle_buffer_old_probe(rounds: usize, mtu: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = Vec::<u8>::with_capacity(std::hint::black_box(mtu));
            std::hint::black_box(&out);
            total = total.wrapping_add(out.capacity());
        }
        total
    }

    #[inline(never)]
    fn idle_buffer_fast_probe(rounds: usize, mtu: usize) -> usize {
        std::hint::black_box(mtu);
        let mut total = 0usize;
        for _ in 0..rounds {
            let out = Vec::<u8>::new();
            std::hint::black_box(&out);
            total = total.wrapping_add(out.capacity());
        }
        total
    }

    #[test]
    fn the_kcp_queue_front_drain_probes_agree() {
        assert_eq!(snd_queue_old_probe(PROBE_ROUNDS), PROBE_ROUNDS * 64 * 16);
        assert_eq!(
            snd_queue_old_probe(PROBE_ROUNDS),
            snd_queue_fast_probe(PROBE_ROUNDS)
        );
        assert_eq!(recv_drain_old_probe(PROBE_ROUNDS), PROBE_ROUNDS * 32 * 16);
        assert_eq!(
            recv_drain_old_probe(PROBE_ROUNDS),
            recv_drain_fast_probe(PROBE_ROUNDS)
        );
        assert_eq!(
            idle_buffer_old_probe(HEADER_ROUNDS, 1400),
            HEADER_ROUNDS * 1400
        );
        assert_eq!(idle_buffer_fast_probe(HEADER_ROUNDS, 1400), 0);
    }
}
