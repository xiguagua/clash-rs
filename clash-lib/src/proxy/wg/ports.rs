use std::{collections::VecDeque, ops::Range};

use anyhow::Context;
use rand::seq::SliceRandom;

const MIN_PORT: u16 = 1025;
const MAX_PORT: u16 = 60000;
const PORT_RANGE: Range<u16> = MIN_PORT..MAX_PORT;

/// A pool of virtual ports.
pub struct PortPool(VecDeque<u16>);

impl PortPool {
    /// Initializes a new pool of virtual ports.
    pub fn new() -> Self {
        let mut ports: Vec<u16> = PORT_RANGE.collect();
        ports.shuffle(&mut rand::rng());
        Self(ports.into())
    }

    /// Requests a free port from the pool. An error is returned if none is
    /// available (exhausted max capacity).
    pub fn next(&mut self) -> anyhow::Result<u16> {
        self.0.pop_front().context("virtual port pool is exhausted")
    }

    /// Releases a port back into the pool.
    pub fn release(&mut self, port: u16) {
        // Sockets that were never bound report port 0; never let that (or
        // anything else outside the range we hand out) into the pool, or a
        // later `next()` returns a port that can't be bound.
        if PORT_RANGE.contains(&port) {
            self.0.push_back(port);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_ignores_ports_outside_range() {
        let mut pool = PortPool::new();
        let len = pool.0.len();
        pool.release(0);
        pool.release(MAX_PORT);
        assert_eq!(pool.0.len(), len);
    }
}
