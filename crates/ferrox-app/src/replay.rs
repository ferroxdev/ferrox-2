//! A bounded first-seen set for replay refusal: each scope keeps its own oldest-first history, so one sender's flood cannot evict another's, and the cap drops one entry instead of the whole window.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The history one scope keeps. Entries expire after `HISTORY_AGE`; a full scope refuses new keys instead of evicting live ones into replayability.
const HISTORY: usize = 65_536;
const HISTORY_AGE: Duration = Duration::from_secs(600);

#[derive(Default)]
struct History {
    seen: HashMap<Vec<u8>, Instant>,
    order: VecDeque<Vec<u8>>,
}

impl History {
    fn prune(&mut self, max_age: Duration) {
        let now = Instant::now();
        while let Some(front) = self.order.front() {
            if self
                .seen
                .get(front)
                .is_some_and(|seen| now.duration_since(*seen) < max_age)
            {
                break;
            }
            let Some(old) = self.order.pop_front() else {
                break;
            };
            self.seen.remove(&old);
        }
    }
}

/// A first-seen set split by scope: the scope names the key's owner (a master key, a relay key), so eviction in one scope never touches another.
pub(crate) struct Set {
    scopes: HashMap<Vec<u8>, History>,
    max_age: Duration,
}

impl Default for Set {
    fn default() -> Self {
        Self {
            scopes: HashMap::new(),
            max_age: HISTORY_AGE,
        }
    }
}

impl Set {
    /// Whether this scope already saw `key` inside its live window, without recording it.
    pub(crate) fn contains(&self, scope: &[u8], key: &[u8]) -> bool {
        self.scopes.get(scope).is_some_and(|history| {
            history
                .seen
                .get(key)
                .is_some_and(|seen| seen.elapsed() < self.max_age)
        })
    }

    /// Record `key` under `scope`, or report that this scope already saw it (or is full of live keys).
    pub(crate) fn fresh(&mut self, scope: &[u8], key: &[u8]) -> bool {
        let max_age = self.max_age;
        let history = self.scopes.entry(scope.to_vec()).or_default();
        history.prune(max_age);
        if history.seen.contains_key(key) {
            return false;
        }
        if history.order.len() >= HISTORY {
            return false;
        }
        history.seen.insert(key.to_vec(), Instant::now());
        history.order.push_back(key.to_vec());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{HISTORY, Set};

    #[test]
    fn a_repeated_key_is_not_fresh() {
        let mut set = Set::default();
        assert!(set.fresh(b"scope", b"key"));
        assert!(!set.fresh(b"scope", b"key"));
    }

    #[test]
    fn the_cap_refuses_new_keys_instead_of_evicting_live_ones() {
        let mut set = Set::default();
        for index in 0..HISTORY as u32 {
            assert!(set.fresh(b"scope", &index.to_be_bytes()));
        }
        assert!(
            !set.fresh(b"scope", &u32::MAX.to_be_bytes()),
            "a full scope refuses rather than forgetting the oldest key into replayability"
        );
        assert!(
            !set.fresh(b"scope", &0u32.to_be_bytes()),
            "the oldest key is still refused as a replay"
        );
    }

    #[test]
    fn expired_keys_leave_the_window() {
        let mut set = Set {
            scopes: std::collections::HashMap::new(),
            max_age: std::time::Duration::ZERO,
        };
        assert!(set.fresh(b"scope", b"key"));
        assert!(
            set.fresh(b"scope", b"key"),
            "with a zero live window the next sighting is already expired"
        );
    }

    #[test]
    fn one_scope_never_evicts_another() {
        let mut set = Set::default();
        for index in 0..HISTORY as u32 {
            set.fresh(b"first", &index.to_be_bytes());
        }
        assert!(set.fresh(b"second", b"key"));
        assert!(
            !set.fresh(b"first", &1u32.to_be_bytes()),
            "the second scope's insert left the first scope's history alone"
        );
    }
}
