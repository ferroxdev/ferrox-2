//! Bounded reassembly of the client's `CNAME`/`A`/`AAAA` fragment stream.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::ClientId;

const FRAG_TTL: Duration = Duration::from_secs(4);
const FRAG_SIZE: usize = 4096;
const FRAG_COUNT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragKey {
    client: ClientId,
    frag: u8,
}

struct FragEntry {
    data: Vec<Option<Vec<u8>>>,
    size: usize,
    len: usize,
    total: u8,
    deadline: Instant,
}

pub(super) struct FragManager {
    entries: Mutex<HashMap<FragKey, FragEntry>>,
    closed: Mutex<bool>,
}

impl FragManager {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            closed: Mutex::new(false),
        }
    }

    pub(super) fn feed(
        &self,
        out: &mut Vec<u8>,
        client: ClientId,
        frag: u8,
        index: u8,
        total: u8,
        data: &[u8],
    ) -> usize {
        if total < 2
            || *self
                .closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return 0;
        }
        let now = Instant::now();
        let key = FragKey { client, frag };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, entry| now <= entry.deadline);
        if !entries.contains_key(&key) {
            if entries.len() >= FRAG_COUNT
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.deadline)
                    .map(|(key, _)| *key)
            {
                entries.remove(&oldest);
            }
            entries.insert(
                key,
                FragEntry {
                    data: vec![None; usize::from(total)],
                    size: 0,
                    len: 0,
                    total,
                    deadline: now + FRAG_TTL,
                },
            );
        }
        let Some(entry) = entries.get_mut(&key) else {
            return 0;
        };
        if entry.total != total || usize::from(index) >= entry.data.len() {
            return 0;
        }
        if entry.data[usize::from(index)].is_some() || entry.size + data.len() > FRAG_SIZE {
            return 0;
        }
        entry.data[usize::from(index)] = Some(data.to_vec());
        entry.size += data.len();
        entry.len += 1;
        entry.deadline = now + FRAG_TTL;
        if entry.len < usize::from(entry.total) {
            return 0;
        }
        out.clear();
        for part in entry.data.iter().flatten() {
            out.extend_from_slice(part);
        }
        entries.remove(&key);
        out.len()
    }

    pub(super) fn close(&self) {
        *self
            .closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}
