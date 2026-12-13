use tracing::warn;

use super::RuleMatcher;
use crate::{common::mmdb::MmdbLookup, session::Session};

#[derive(Clone)]
pub struct GeoIP {
    pub target: String,
    pub country_code: String,
    pub no_resolve: bool,
    pub mmdb: Option<MmdbLookup>,
}

impl std::fmt::Display for GeoIP {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoIP({} - {})", self.target, self.country_code)
    }
}

impl RuleMatcher for GeoIP {
    fn apply(&self, sess: &Session) -> bool {
        let ip = sess.resolved_ip.or(sess.destination.ip());

        if let Some(ip) = ip {
            if let Some(mmdb) = &self.mmdb {
                if let Some(ref country) = sess.country {
                    return country == &self.country_code;
                }
                // Check if the IP matches the country code
                mmdb.lookup_country(ip)
                    .is_ok_and(|country| country.country_code == self.country_code)
            } else {
                warn!(
                    "GeoIP lookup failed: MMDB not available. Maybe config.mmdb is \
                     not set?"
                );
                false
            }
        } else {
            false
        }
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.country_code.clone()
    }

    fn type_name(&self) -> &str {
        "GeoIP"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        common::mmdb::MockMmdbLookupTrait,
        session::{Session, SocksAddr},
    };

    #[test]
    fn geoip_does_not_match_prepopulated_country_without_ip() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let rule = GeoIP {
            target: "US-PROXY".to_string(),
            country_code: "US".to_string(),
            no_resolve: true,
            mmdb: Some(Arc::new(mock_mmdb)),
        };

        let sess = Session {
            destination: SocksAddr::Domain("example.com".to_string(), 443),
            resolved_ip: None,
            country: Some("US".to_string()),
            ..Default::default()
        };

        assert!(
            !rule.apply(&sess),
            "GeoIP with no IP (no-resolve) must not match pre-populated sess.country"
        );
    }

    #[test]
    fn geoip_does_not_match_when_mmdb_is_missing() {
        let rule = GeoIP {
            target: "US-PROXY".to_string(),
            country_code: "US".to_string(),
            no_resolve: false,
            mmdb: None,
        };

        let sess = Session {
            destination: SocksAddr::Ip("8.8.8.8:443".parse().unwrap()),
            country: Some("US".to_string()),
            ..Default::default()
        };

        assert!(
            !rule.apply(&sess),
            "GeoIP without MMDB must return false even if sess.country is set"
        );
    }
}
