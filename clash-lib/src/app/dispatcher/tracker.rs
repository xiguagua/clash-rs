use std::sync::Arc;

use tokio::sync::oneshot::{Receiver, channel};
use tracing::debug;

use crate::{app::router::RuleMatcher, session::Session};

use super::statistics_manager::{Manager, TrackerInfo};

/// Counts one connection's traffic and lists it in the manager until dropped.
pub struct Tracker {
    manager: Arc<Manager>,
    info: Arc<TrackerInfo>,
}

impl Tracker {
    /// The receiver resolves when the manager closes the connection.
    pub fn new(
        proxy_chain: Vec<String>,
        manager: Arc<Manager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> (Self, Receiver<()>) {
        let (close, closed) = channel();
        let info = Arc::new(TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule.map(|x| x.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|x| x.payload()).unwrap_or_default(),
            proxy_chain,
            ..Default::default()
        });
        manager.track(info.clone(), close);
        (Self { manager, info }, closed)
    }

    #[cfg(test)]
    pub fn info(&self) -> &Arc<TrackerInfo> {
        &self.info
    }

    /// Bytes the outbound accepted.
    pub fn upload(&self, n: usize) {
        self.info.account_upload(&self.manager, n);
    }

    /// Bytes received from the outbound.
    pub fn download(&self, n: usize) {
        self.info.account_download(&self.manager, n);
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        debug!("untrack connection: {}", self.info.uuid);
        self.manager.untrack(self.info.uuid);
    }
}
