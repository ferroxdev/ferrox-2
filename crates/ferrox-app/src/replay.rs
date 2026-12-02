//! A bounded first-seen set for replay refusal: each scope keeps its own oldest-first history, so one sender's flood cannot evict another's, and the cap drops one entry instead of the whole window.

use std::collections::{HashMap, HashSet, VecDeque};

/// The history one scope keeps. Oldest entries go first, so a replay inside the window is still refused after the set has filled.
const HISTORY: usize = 8192;

#[derive(Default)]
struct History {
    seen: HashSet<Vec<u8>>,
    order: VecDeque<Vec<u8>>,
}

/// A first-seen set split by scope: the scope names the key's owner (a master key, a relay key), so eviction in one scope never touches another.
#[derive(Default)]
pub(crate) struct Set {
    scopes: HashMap<Vec<u8>, History>,
}

impl Set {
    /// Whether this scope already saw `key`, without recording it.
    pub(crate) fn contains(&self, scope: &[u8], key: &[u8]) -> bool {
        self.scopes
            .get(scope)
            .is_some_and(|history| history.seen.contains(key))
    }

    /// Record `key` under `scope`, or report that this scope already saw it.
    pub(crate) fn fresh(&mut self, scope: &[u8], key: &[u8]) -> bool {
        let history = self.scopes.entry(scope.to_vec()).or_default();
        if history.seen.contains(key) {
            return false;
        }
        if history.order.len() >= HISTORY
            && let Some(old) = history.order.pop_front()
        {
            history.seen.remove(&old);
        }
        history.seen.insert(key.to_vec());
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
    fn the_cap_evicts_the_oldest_not_the_whole_window() {
        let mut set = Set::default();
        for index in 0..HISTORY as u32 {
            assert!(set.fresh(b"scope", &index.to_be_bytes()));
        }
        assert!(set.fresh(b"scope", &u32::MAX.to_be_bytes()));
        assert!(set.fresh(b"scope", &0u32.to_be_bytes()), "the oldest left");
        assert!(
            set.fresh(b"scope", &1u32.to_be_bytes()),
            "the next oldest left after one more insert"
        );
        assert!(
            !set.fresh(b"scope", &(HISTORY as u32 - 1).to_be_bytes()),
            "a recent key stayed"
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
