use std::{
    net::{self, IpAddr},
    sync::{Arc, OnceLock},
};

use super::RuleSets;
use crate::{
    app::mmdb::MmdbLookup,
    common::{domain_name::normalize_domain, trie},
};

/// A shared, lazily-populated MMDB handle.  The `OnceLock` starts empty and is
/// filled in after the `OutboundManager` (and its full outbound registry) is
/// ready, so that any MMDB download can use proxy groups if needed.
pub type PendingMmdb = Arc<OnceLock<MmdbLookup>>;

/// Returns `true` when the main resolver's answer `ip` should be treated
/// as polluted. As in mihomo, only a public IP whose country is known and
/// differs from the configured code counts; private (LAN/intranet)
/// addresses and IPs the MMDB has no country for are trusted.
fn is_foreign_ip(ip: IpAddr, code: &str, mmdb: Option<&MmdbLookup>) -> bool {
    if is_private_ip(&ip) {
        return false;
    }
    // When the MMDB is not loaded yet nothing can be judged, so keep the
    // permissive default that lets public IPs through to the fallback resolver.
    let Some(mmdb) = mmdb else {
        return true;
    };
    mmdb.lookup_country(ip).is_ok_and(|x| !x.matches(code))
}

/// Private-use ranges: RFC 1918, CGNAT (RFC 6598), link-local and IPv6 ULA.
fn is_private_ip(ip: &net::IpAddr) -> bool {
    match ip {
        net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_link_local() || (a == 100 && (b & 0xc0) == 64)
        }
        net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_ip(&net::IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
            }
        },
    }
}

pub struct DomainFilter(trie::StringTrie<Option<String>>);

impl DomainFilter {
    pub fn new(domains: Vec<&str>) -> Self {
        let mut f = DomainFilter(trie::StringTrie::new());
        for d in domains {
            f.0.insert(&normalize_domain(d), Arc::new(None));
        }
        f
    }

    pub fn apply(&self, domain: &str) -> bool {
        self.0.search(&normalize_domain(domain)).is_some()
    }
}

/// Whose answer to use for a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Nameserver,
    Fallback,
    /// Depends on the IP the main nameservers return.
    NeedIp,
}

pub enum FallbackMatcher {
    Domains(DomainFilter),
    DomainRuleSet(String),
    IpCidr(ipnet::IpNet),
    GeoIp(String),
    /// The legacy `geoip-code`.
    ForeignIp(String),
    IpRuleSet(String),
    Any,
}

pub struct FallbackRule {
    pub matcher: FallbackMatcher,
    /// Use the fallback servers rather than the main ones.
    pub fallback: bool,
}

/// `dns.fallback-filter`. The first matching rule applies.
#[derive(Default)]
pub struct FallbackFilter(pub Vec<FallbackRule>);

impl FallbackFilter {
    pub fn uses_geoip(&self) -> bool {
        self.0
            .iter()
            .any(|x| matches!(x.matcher, FallbackMatcher::GeoIp(_)))
    }

    pub fn uses_rule_set(&self, name: &str) -> bool {
        self.0.iter().any(|rule| {
            matches!(
                &rule.matcher,
                FallbackMatcher::DomainRuleSet(x) | FallbackMatcher::IpRuleSet(x)
                    if x == name
            )
        })
    }

    /// `ip` is the main nameservers' answer, `None` before they are queried.
    /// Never returns `NeedIp` when `ip` is given.
    pub fn decide(
        &self,
        domain: &str,
        ip: Option<IpAddr>,
        mmdb: Option<&PendingMmdb>,
        rule_sets: &RuleSets,
    ) -> Decision {
        use FallbackMatcher::*;
        use std::slice::from_ref;

        let mmdb = mmdb.and_then(|x| x.get());
        for rule in &self.0 {
            let matched = match (&rule.matcher, ip) {
                (Domains(x), _) => x.apply(domain),
                (DomainRuleSet(x), _) => rule_sets.matches(from_ref(x), domain),
                (Any, _) if rule.fallback => true,
                // Later rules must wait for this one.
                (_, None) => return Decision::NeedIp,
                (Any, _) => true,
                (IpCidr(x), Some(ip)) => x.contains(&ip),
                (IpRuleSet(x), Some(ip)) => rule_sets.matches_ip(from_ref(x), ip),
                (ForeignIp(code), Some(ip)) => is_foreign_ip(ip, code, mmdb),
                (GeoIp(code), Some(ip)) => mmdb
                    .and_then(|x| x.lookup_country(ip).ok())
                    .is_some_and(|x| x.matches(code)),
            };
            if matched {
                return if rule.fallback {
                    Decision::Fallback
                } else {
                    Decision::Nameserver
                };
            }
        }
        match ip {
            Some(_) => Decision::Nameserver,
            None => Decision::NeedIp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::mmdb::{MmdbLookupCountry, MockMmdbLookupTrait};

    fn mmdb() -> PendingMmdb {
        let mut mmdb = MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country().returning(|ip| {
            let code = match ip.to_string().as_str() {
                "1.2.4.8" => "CN",
                "8.8.8.8" => "US",
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "country not found",
                    ));
                }
            };
            Ok(MmdbLookupCountry {
                codes: vec![code.to_owned()],
            })
        });
        let lock = Arc::new(OnceLock::new());
        let _ = lock.set(Arc::new(mmdb) as MmdbLookup);
        lock
    }

    #[test]
    fn geoip_filter_only_flags_known_foreign_public_ips() {
        let mmdb = mmdb();
        let polluted =
            |ip: &str| is_foreign_ip(ip.parse().unwrap(), "CN", mmdb.get());

        assert!(polluted("8.8.8.8"));
        assert!(!polluted("1.2.4.8"));
        // unknown country
        assert!(!polluted("198.51.100.1"));
        // LAN / intranet answers
        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!polluted(ip), "{ip}");
        }
    }

    #[test]
    fn geoip_filter_without_mmdb_still_trusts_private_ips() {
        assert!(is_foreign_ip("8.8.8.8".parse().unwrap(), "CN", None));
        assert!(!is_foreign_ip("192.168.1.1".parse().unwrap(), "CN", None));
    }

    #[test]
    fn domain_filter_is_case_insensitive() {
        let f = DomainFilter::new(vec!["+.Google.com"]);
        assert!(f.apply("WWW.GOOGLE.COM"));
        assert!(f.apply("google.com."));
        assert!(!f.apply("example.com"));
    }

    #[test]
    fn rules_apply_in_order_and_wait_for_the_ip() -> anyhow::Result<()> {
        use Decision::*;
        use FallbackMatcher::*;

        let rule = |matcher, fallback| FallbackRule { matcher, fallback };
        let domains = |x| Domains(DomainFilter::new(vec![x]));
        let filter = FallbackFilter(vec![
            rule(domains("lan.test"), false),
            rule(domains("+.google.com"), true),
            rule(IpCidr("1.2.4.0/24".parse()?), true),
            rule(domains("late.test"), false),
            rule(GeoIp("us".into()), false),
            rule(Any, true),
        ]);
        let loaded = mmdb();
        let pending = PendingMmdb::default();
        for (domain, ip, mmdb, expected) in [
            ("LAN.test.", None, &loaded, Nameserver),
            ("www.Google.com", None, &loaded, Fallback),
            ("google.com", None, &loaded, Fallback),
            // The earlier IP rule decides first.
            ("late.test", None, &loaded, NeedIp),
            ("late.test", Some("1.2.4.8"), &loaded, Fallback),
            ("late.test", Some("8.8.8.8"), &pending, Nameserver),
            ("a.test", Some("8.8.8.8"), &loaded, Nameserver),
            ("a.test", Some("8.8.8.8"), &pending, Fallback),
        ] {
            let ip = ip.map(str::parse).transpose()?;
            let decision =
                filter.decide(domain, ip, Some(mmdb), &RuleSets::default());
            assert_eq!(decision, expected, "{domain} {ip:?}");
        }

        // The fallback servers stay available if the main ones fail.
        let filter = FallbackFilter(vec![rule(Any, false)]);
        let decision = filter.decide("a.test", None, None, &RuleSets::default());
        assert_eq!(decision, NeedIp);
        Ok(())
    }
}
