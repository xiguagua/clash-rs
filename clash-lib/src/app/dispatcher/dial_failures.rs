use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::{app::router::RuleMatcher, session::Session};

/// One failed outbound connect, kept for rule suggestions.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DialFailure {
    pub time: DateTime<Utc>,
    pub network: String,
    pub host: String,
    pub port: u16,
    pub outbound: String,
    pub rule: String,
    pub rule_payload: String,
    pub error: String,
}

/// Recent failures of one dispatcher, so they are about its rules and proxies.
#[derive(Clone, Default)]
pub struct DialFailures(Arc<Mutex<VecDeque<DialFailure>>>);

impl DialFailures {
    const CAP: usize = 512;

    pub fn record(
        &self,
        sess: &Session,
        outbound: &str,
        rule: Option<&dyn RuleMatcher>,
        error: &dyn std::fmt::Display,
    ) {
        let entry = DialFailure {
            time: Utc::now(),
            network: sess.network.to_string(),
            host: sess.destination.host(),
            port: sess.destination.port(),
            outbound: outbound.to_owned(),
            rule: rule.map(|r| r.type_name().to_owned()).unwrap_or_default(),
            rule_payload: rule.map(|r| r.payload()).unwrap_or_default(),
            error: error.to_string(),
        };
        let mut ring = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if ring.len() >= Self::CAP {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    /// Oldest first.
    pub fn list(&self) -> Vec<DialFailure> {
        let ring = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        ring.iter().cloned().collect()
    }
}
