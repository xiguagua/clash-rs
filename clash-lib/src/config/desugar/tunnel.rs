use std::collections::HashSet;

use super::DesugarAction;
use crate::config::def;

pub(super) struct TopLevelTunnelsToListeners;

impl DesugarAction for TopLevelTunnelsToListeners {
    fn desugar(config: &mut def::Config) -> crate::Result<()> {
        let Some(tunnels) = &config.tunnels else {
            return Ok(());
        };

        // Validate all shorthand entries before changing either field.
        let mut listeners = Vec::with_capacity(tunnels.len());
        let mut sockets = HashSet::new();
        for tunnel in tunnels {
            listeners.push(tunnel.to_listener(config.routing_mark, &mut sockets)?);
        }

        if !listeners.is_empty() {
            config.listeners.get_or_insert_default().extend(listeners);
        }
        config.tunnels = None;
        Ok(())
    }
}
