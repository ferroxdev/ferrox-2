//! Per-peer outgoing queues and one-packet stash with idle expiry.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const QUEUE_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct ClientId(pub [u8; 8]);

impl ClientId {
    pub(crate) fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn key(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

struct Remote {
    outgoing: VecDeque<Vec<u8>>,
    stash: Option<Vec<u8>>,
    last_seen: Instant,
}

struct QueueState {
    remotes: HashMap<ClientId, Remote>,
    next_prune: Instant,
}

type Wake = dyn Fn(ClientId) + Send + Sync;

pub(crate) struct QueuePacketConn {
    state: Mutex<QueueState>,
    timeout: Option<Duration>,
    wake: Option<Box<Wake>>,
}

impl QueuePacketConn {
    pub(crate) fn new(timeout: Option<Duration>) -> Self {
        Self {
            state: Mutex::new(QueueState {
                remotes: HashMap::new(),
                next_prune: Instant::now(),
            }),
            timeout,
            wake: None,
        }
    }

    pub(crate) fn set_wake(&mut self, wake: impl Fn(ClientId) + Send + Sync + 'static) {
        self.wake = Some(Box::new(wake));
    }

    fn prune(&self, state: &mut QueueState, now: Instant) {
        let Some(timeout) = self.timeout else {
            return;
        };
        if now < state.next_prune {
            return;
        }
        state
            .remotes
            .retain(|_, remote| now.saturating_duration_since(remote.last_seen) < timeout);
        state.next_prune = now + timeout.min(Duration::from_secs(1));
    }

    fn entry<'a>(
        &self,
        state: &'a mut QueueState,
        client: ClientId,
        now: Instant,
    ) -> &'a mut Remote {
        self.prune(state, now);
        state.remotes.entry(client).or_insert_with(|| Remote {
            outgoing: VecDeque::new(),
            stash: None,
            last_seen: now,
        })
    }

    pub(crate) fn touch(&self, client: ClientId) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        self.entry(&mut state, client, now).last_seen = now;
    }

    pub(crate) fn push_outgoing(&self, client: ClientId, packet: Vec<u8>) {
        let now = Instant::now();
        let pushed = {
            let mut state = self.state.lock().unwrap();
            let remote = self.entry(&mut state, client, now);
            remote.last_seen = now;
            if remote.outgoing.len() < QUEUE_SIZE {
                remote.outgoing.push_back(packet);
                true
            } else {
                false
            }
        };
        if pushed && let Some(wake) = &self.wake {
            wake(client);
        }
    }

    pub(crate) fn pop_outgoing(&self, client: ClientId) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let remote = self.entry(&mut state, client, now);
        remote.last_seen = now;
        remote.outgoing.pop_front()
    }

    pub(crate) fn stash(&self, client: ClientId, packet: Vec<u8>) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let remote = self.entry(&mut state, client, now);
        remote.last_seen = now;
        if remote.stash.is_none() {
            remote.stash = Some(packet);
            None
        } else {
            Some(packet)
        }
    }

    pub(crate) fn unstash(&self, client: ClientId) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let remote = self.entry(&mut state, client, now);
        remote.last_seen = now;
        remote.stash.take()
    }
}
