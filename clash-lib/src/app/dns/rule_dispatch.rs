use std::{
    io,
    sync::{Arc, OnceLock, Weak},
};

use crate::{
    app::{outbound::manager::OutboundManager, router::Router},
    common::errors::new_io_error,
};

/// Late-bound handles consulted by `DnsRuntimeProvider` when
/// `dns.respect-rules` is enabled, allowing upstream DNS dials to be routed
/// through the rule engine.
///
/// Both start empty and `lib.rs` sets them exactly once during startup. Until
/// then callers fall back to the static `outbound` handler, which keeps DNS
/// lookups made before the rule engine exists working.
///
/// They are weak because both own the resolver that owns this: strong ones
/// would keep every replaced or rejected config alive.
pub struct RuleDispatch {
    pub router: OnceLock<Weak<Router>>,
    pub outbound_manager: OnceLock<Weak<OutboundManager>>,
}

impl RuleDispatch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            router: OnceLock::new(),
            outbound_manager: OnceLock::new(),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.router.get().is_some() && self.outbound_manager.get().is_some()
    }

    /// `None` before startup finished, an error once the config is gone, so a
    /// late lookup never bypasses the rules.
    pub fn get(&self) -> io::Result<Option<(Arc<Router>, Arc<OutboundManager>)>> {
        let (Some(router), Some(manager)) =
            (self.router.get(), self.outbound_manager.get())
        else {
            return Ok(None);
        };
        router
            .upgrade()
            .zip(manager.upgrade())
            .map(Some)
            .ok_or_else(|| new_io_error("the DNS resolver's config was replaced"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_config_is_an_error_not_a_fallback() -> io::Result<()> {
        let rd = RuleDispatch::new();
        assert!(rd.get()?.is_none());
        let _ = rd.router.set(Weak::new());
        assert!(rd.get()?.is_none());
        let _ = rd.outbound_manager.set(Weak::new());
        assert!(rd.get().is_err());
        Ok(())
    }
}
