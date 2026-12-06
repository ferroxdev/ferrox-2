//! One bound for the management services: a slot is held for a connection's whole life, so the
//! accept loop can refuse rather than grow a thread per peer.

use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct Slots {
    active: AtomicUsize,
    max: usize,
}

pub(crate) struct Slot<'a>(&'a Slots);

impl Slots {
    pub(crate) const fn new(max: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max,
        }
    }

    pub(crate) fn acquire(&self) -> Option<Slot<'_>> {
        self.try_acquire().then_some(Slot(self))
    }

    /// A slot a spawned thread can own: the `Arc` keeps the counter alive past the join.
    pub(crate) fn acquire_owned(self: &std::sync::Arc<Self>) -> Option<OwnedSlot> {
        self.try_acquire().then(|| OwnedSlot {
            slots: std::sync::Arc::clone(self),
        })
    }

    fn try_acquire(&self) -> bool {
        let mut active = self.active.load(Ordering::Relaxed);
        loop {
            if active >= self.max {
                return false;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => active = current,
            }
        }
    }
}

pub(crate) struct OwnedSlot {
    slots: std::sync::Arc<Slots>,
}

impl Drop for OwnedSlot {
    fn drop(&mut self) {
        self.slots.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owned_slot_is_returned_when_its_thread_guard_drops() {
        let slots = std::sync::Arc::new(Slots::new(1));
        let held = slots.acquire_owned().expect("first");
        assert!(slots.acquire_owned().is_none(), "the bound is the cap");
        drop(held);
        assert!(
            slots.acquire_owned().is_some(),
            "a dropped guard returns its slot"
        );
    }

    #[test]
    fn a_slot_is_refused_past_its_bound_and_returned_on_drop() {
        let slots = Slots::new(2);
        let first = slots.acquire().expect("first");
        let second = slots.acquire().expect("second");
        assert!(slots.acquire().is_none(), "the bound is the cap");
        drop(first);
        let third = slots.acquire().expect("a returned slot");
        drop((second, third));
        assert!(slots.acquire().is_some(), "every slot came back");
    }
}
