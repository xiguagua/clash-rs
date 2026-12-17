use std::collections::HashSet;
use tracing::warn;

use crate::config::listener::InboundOpts;

pub(super) fn convert(raw: Option<Vec<InboundOpts>>) -> HashSet<InboundOpts> {
    let mut listeners = HashSet::new();
    for inbound in raw.unwrap_or_default() {
        if listeners.contains(&inbound) {
            warn!(
                "Duplicate inbound listener found: {:?}",
                inbound.common_opts()
            );
            continue;
        }
        listeners.insert(inbound);
    }
    listeners
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[tracing_test::traced_test]
    fn duplicates_are_reported_without_secrets() -> anyhow::Result<()> {
        let listener = "{name: in, type: anytls, listen: 127.0.0.1, port: 1, \
                        password: hunter2}";
        let raw = serde_yaml::from_str(&format!("[{listener}, {listener}]"))?;
        assert_eq!(convert(Some(raw)).len(), 1);
        assert!(logs_contain("Duplicate inbound listener"));
        assert!(!logs_contain("hunter2"));
        Ok(())
    }
}
