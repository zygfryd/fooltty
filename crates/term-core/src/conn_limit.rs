//! Small RAII connection cap shared by local Unix socket accept loops.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_CONNECTIONS: usize = 64;

#[derive(Clone, Default)]
pub struct ConnectionLimit {
    active: Arc<AtomicUsize>,
}

pub struct ConnectionSlot {
    active: Arc<AtomicUsize>,
}

impl ConnectionLimit {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_acquire(&self) -> Option<ConnectionSlot> {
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
mod tests;
