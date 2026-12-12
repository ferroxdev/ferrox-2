//! The server's per-client downlink queue: one stashed packet and 128 queued,
//! both expiring after the reference's four-second send TTL.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::ClientId;

const SEND_TTL: Duration = Duration::from_secs(4);
const QUEUE: usize = 128;

struct SendInfo {
    stash: VecDeque<Vec<u8>>,
    queue: VecDeque<Vec<u8>>,
    deadline: Instant,
}

pub(super) struct SendManager {
    entries: Mutex<HashMap<ClientId, SendInfo>>,
}

impl SendManager {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn push(&self, client: ClientId, packet: &[u8]) {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, info| now <= info.deadline);
        let info = entries.entry(client).or_insert_with(|| SendInfo {
            stash: VecDeque::new(),
            queue: VecDeque::new(),
            deadline: now + SEND_TTL,
        });
        if info.queue.len() < QUEUE {
            info.queue.push_back(packet.to_vec());
        }
    }

    pub(super) fn stash(&self, client: ClientId, packet: Vec<u8>) {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(info) = entries.get_mut(&client) else {
            return;
        };
        info.deadline = now + SEND_TTL;
        if info.stash.is_empty() {
            info.stash.push_back(packet);
        }
    }

    pub(super) fn ready(&self, client: ClientId) -> bool {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, info| now <= info.deadline);
        entries
            .get(&client)
            .is_some_and(|info| !info.stash.is_empty() || !info.queue.is_empty())
    }

    pub(super) fn pop(&self, client: ClientId) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, info| now <= info.deadline);
        let info = entries.entry(client).or_insert_with(|| SendInfo {
            stash: VecDeque::new(),
            queue: VecDeque::new(),
            deadline: now + SEND_TTL,
        });
        info.deadline = now + SEND_TTL;
        info.stash.pop_front().or_else(|| info.queue.pop_front())
    }

    pub(super) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}
