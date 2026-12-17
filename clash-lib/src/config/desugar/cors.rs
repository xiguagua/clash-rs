use super::DesugarAction;
use crate::config::def::{Config, ExternalControllerCors};

pub(super) struct LegacyCorsToControllerCors;

impl DesugarAction for LegacyCorsToControllerCors {
    fn desugar(config: &mut Config) -> crate::Result<()> {
        if let Some(origins) = config.cors_allow_origins.take() {
            let cors = config.external_controller_cors.get_or_insert(
                ExternalControllerCors {
                    allow_origins: None,
                    allow_private_network: true,
                },
            );
            // An explicit empty list also overrides the legacy field.
            cors.allow_origins.get_or_insert(origins);
        }
        Ok(())
    }
}
