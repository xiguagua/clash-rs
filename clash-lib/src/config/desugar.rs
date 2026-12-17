//! Expand shorthand in the parsed definition before runtime conversion.

use super::def;
use cors::LegacyCorsToControllerCors;
use dns::{DnsListenToMultiple, SingleValuesToLists};
use port::TopLevelPortsToListeners;
use provider::{ImplicitProviderPaths, ProviderKeysToNames};
use tun::{RoutingMarkToTunMark, SharedTunDefaults};
use tunnel::TopLevelTunnelsToListeners;

mod cors;
mod dns;
mod port;
mod provider;
mod tun;
mod tunnel;

/// One rewrite of a configuration definition. Applying it twice should have
/// the same effect as applying it once.
pub trait DesugarAction {
    fn desugar(config: &mut def::Config) -> crate::Result<()>;
}

impl def::Config {
    /// Run the desugaring rules in order, leaving a definition that can
    /// still be inspected before conversion to [`super::RuntimeConfig`].
    pub fn desugar(&mut self) -> crate::Result<()> {
        TopLevelTunnelsToListeners::desugar(self)?;
        TopLevelPortsToListeners::desugar(self)?;
        LegacyCorsToControllerCors::desugar(self)?;
        DnsListenToMultiple::desugar(self)?;
        SingleValuesToLists::desugar(self)?;
        ProviderKeysToNames::desugar(self)?;
        ImplicitProviderPaths::desugar(self)?;
        RoutingMarkToTunMark::desugar(self)?;
        SharedTunDefaults::desugar(self)
    }
}
