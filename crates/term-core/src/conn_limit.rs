//! Small RAII connection cap shared by local Unix socket accept loops.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_CONNECTIONS: usize = 64;

#[derive(Clone)]
pub(crate) struct ConnectionLimit {
    active: Arc<AtomicUsize>,
}

pub(crate) struct ConnectionSlot {
    active: Arc<AtomicUsize>,
}

impl ConnectionLimit {
    pub(crate) fn new() -> Self {
        Self { active: Arc::new(AtomicUsize::new(0)) }
    }

    pub(crate) fn try_acquire(&self) -> Option<ConnectionSlot> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONNECTIONS {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionSlot {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_in_flight_connections_and_releases_on_drop() {
        let limit = ConnectionLimit::new();
        let slots: Vec<_> = (0..MAX_CONNECTIONS).map(|_| limit.try_acquire().unwrap()).collect();
        assert!(limit.try_acquire().is_none());
        drop(slots);
        assert!(limit.try_acquire().is_some());
    }
}
