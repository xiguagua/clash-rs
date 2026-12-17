use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use erased_serde::Serialize as ESerialize;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tracing::{debug, trace, warn};

use super::cidr_trie::CidrTrie;
use crate::{
    Error,
    app::{
        dns::ThreadSafeDNSResolver,
        geodata::GeoDataLookup,
        mmdb::MmdbLookup,
        remote_content_manager::providers::{
            Provider, ProviderType, ProviderVehicleType, ThreadSafeProviderVehicle,
            fetcher::Fetcher,
        },
        router::{RuleMatcher, map_rule_type},
    },
    common::{
        domain_name::{normalize_domain, punycode, unicode_domain},
        errors::map_io_error,
        succinct_set, trie,
    },
    config::{
        def::{RuleSetBehavior, RuleSetFormat},
        internal::rule::{RuleKind, RuleType, split_rule_tokens},
    },
    session::Session,
};

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    pub payload: Vec<String>,
}

pub enum RuleContent {
    // the left will converted into a right
    Domain(succinct_set::DomainSet),
    Ipcidr(Box<CidrTrie>),
    Classical(Box<FastClassicalRules>),
}

pub struct FastClassicalRules {
    raw_rules: Vec<String>,
    exact_domains: std::collections::HashSet<String>,
    /// Indexes into `raw_rules`.
    domain_suffix_trie: crate::common::domain_trie::DomainSuffixTrie<usize>,
    domain_keywords_ac: Option<aho_corasick::AhoCorasick>,
    ip_cidr: CidrTrie,
    asns: std::collections::HashSet<u32>,
    other_rules: Vec<Box<dyn RuleMatcher>>,
    find_process: bool,
}

impl Default for FastClassicalRules {
    fn default() -> Self {
        Self::empty()
    }
}

impl FastClassicalRules {
    pub fn empty() -> Self {
        Self {
            raw_rules: Vec::new(),
            exact_domains: std::collections::HashSet::new(),
            domain_suffix_trie: crate::common::domain_trie::DomainSuffixTrie::new(),
            domain_keywords_ac: None,
            ip_cidr: CidrTrie::new(),
            asns: std::collections::HashSet::new(),
            other_rules: Vec::new(),
            find_process: false,
        }
    }

    /// The rule that matches `sess`, written as in `raw_rules`.
    pub fn find_rule(&self, sess: &Session) -> Option<String> {
        if let Some(domain) = sess.destination.domain() {
            let domain_lower = domain.to_ascii_lowercase();
            if self.exact_domains.contains(&domain_lower) {
                return Some(format!("Domain,{domain_lower}"));
            }
            if let Some(&index) = self.domain_suffix_trie.search(domain) {
                return self.raw_rules.get(index).cloned();
            }
            if let Some(ref ac) = self.domain_keywords_ac {
                let keyword = |domain: &str| {
                    let keyword = &domain[ac.find(domain)?.range()];
                    Some(format!("DomainKeyword,{}", keyword.to_ascii_lowercase()))
                };
                if let Some(rule) = keyword(domain)
                    .or_else(|| keyword(unicode_domain(domain)?.as_ref()))
                {
                    return Some(rule);
                }
            }
        }

        if let Some(net) = sess
            .resolved_ip
            .or(sess.destination.ip())
            .and_then(|ip| self.ip_cidr.find(ip))
        {
            return Some(format!("IPCIDR,{net}"));
        }

        if let Some(asn) = sess.asn_number.filter(|asn| self.asns.contains(asn)) {
            return Some(format!("IPASN,{asn}"));
        }

        self.other_rules
            .iter()
            .find(|rule| rule.apply(sess))
            .map(|rule| raw_rule(rule.as_ref()))
    }

    pub fn list_rules(&self, limit: usize) -> Vec<String> {
        self.raw_rules.iter().take(limit).cloned().collect()
    }
}

fn raw_rule(rule: &dyn RuleMatcher) -> String {
    format!("{},{}", rule.type_name(), rule.payload())
}

pub(super) struct RuleSet {
    pub(super) content: RuleContent,
    pub(super) rule_count: u64,
}

#[async_trait]
pub trait RuleProvider: Provider {
    /// The rule that matches `sess`.
    fn find_rule(&self, sess: &Session) -> Option<String>;
    fn search(&self, sess: &Session) -> bool {
        self.find_rule(sess).is_some()
    }
    fn behavior(&self) -> RuleSetBehavior;
    fn should_find_process(&self) -> bool {
        false
    }
    fn format(&self) -> RuleSetFormat;
    /// Returns up to `limit` rules as strings. Only Classical providers return
    /// non-empty results; Domain/IPCIDR data structures don't support
    /// enumeration.
    async fn list_rules(&self, limit: usize) -> Vec<String> {
        let _ = limit;
        vec![]
    }
    /// Stop background refreshes, even if the provider is still referenced.
    fn stop(&self) {}
}

pub type ThreadSafeRuleProvider = Arc<dyn RuleProvider + Send + Sync>;

type RuleUpdater =
    Box<dyn Fn(RuleSet) -> BoxFuture<'static, ()> + Send + Sync + 'static>;
type RuleParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<RuleSet> + Send + Sync + 'static>;

pub struct RuleProviderImpl {
    name: String,
    fetcher: Option<Fetcher<RuleUpdater, RuleParser>>,
    /// Replaced as a whole. Only locked to copy or replace the `Arc`, so a
    /// refresh never holds up matching.
    inner: Arc<RwLock<Arc<RuleSet>>>,
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
    inline_rules: Option<Vec<String>>,

    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    resolver: Option<ThreadSafeDNSResolver>,
}

pub struct RuleProviderOptions {
    pub name: String,
    pub behavior: RuleSetBehavior,
    pub format: RuleSetFormat,
    /// How often to reload. A file is also watched for changes.
    pub interval: Option<Duration>,
    /// Where the rules come from, unless they are all inline.
    pub vehicle: Option<ThreadSafeProviderVehicle>,
    pub mmdb: Option<MmdbLookup>,
    pub geodata: Option<GeoDataLookup>,
    pub inline_rules: Option<Vec<String>>,
    /// Told whenever new rules are installed.
    pub resolver: Option<ThreadSafeDNSResolver>,
    /// Bumped whenever rules are installed so route caches invalidate.
    pub rule_epoch: Option<Arc<portable_atomic::AtomicU64>>,
}

#[cfg(test)]
impl RuleProviderOptions {
    pub(crate) fn for_test(name: &str, behavior: RuleSetBehavior) -> Self {
        Self {
            name: name.to_owned(),
            behavior,
            format: RuleSetFormat::default(),
            interval: None,
            vehicle: None,
            mmdb: None,
            geodata: None,
            inline_rules: None,
            resolver: None,
            rule_epoch: None,
        }
    }
}

fn install(inner: &RwLock<Arc<RuleSet>>, rules: RuleSet) {
    let rules = Arc::new(rules);
    // The old rules are freed after the lock is released.
    let _old = std::mem::replace(
        &mut *inner.write().unwrap_or_else(PoisonError::into_inner),
        rules,
    );
}

impl RuleProviderImpl {
    fn rules(&self) -> Arc<RuleSet> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn new(
        RuleProviderOptions {
            name,
            behavior,
            format,
            interval,
            vehicle,
            mmdb,
            geodata,
            inline_rules,
            resolver,
            rule_epoch,
        }: RuleProviderOptions,
    ) -> Self {
        let inner = Arc::new(RwLock::new(Arc::new(RuleSet {
            rule_count: 0,
            content: match behavior {
                RuleSetBehavior::Domain => {
                    RuleContent::Domain(succinct_set::DomainSet::default())
                }
                RuleSetBehavior::Ipcidr => {
                    RuleContent::Ipcidr(Box::new(CidrTrie::new()))
                }
                RuleSetBehavior::Classical => RuleContent::Classical(Box::default()),
            },
        })));

        let inner_clone = inner.clone();

        let n = name.clone();
        let updater_resolver = resolver.clone();
        let updater: RuleUpdater =
            Box::new(move |input: RuleSet| -> BoxFuture<'static, ()> {
                let n = n.clone(); // Clone name for the async block
                let inner = inner_clone.clone();
                let resolver = updater_resolver.clone();
                let rule_epoch = rule_epoch.clone();
                Box::pin(async move {
                    install(&inner, input);
                    if let Some(rule_epoch) = rule_epoch {
                        rule_epoch.fetch_add(1, portable_atomic::Ordering::Release);
                    }
                    if let Some(resolver) = resolver {
                        resolver.rule_set_loaded(&n).await;
                    }
                    trace!("updated rules for provider: {}", n);
                })
            });

        let n_parser = name.clone(); // Clone name specifically for the parser closure
        let current_behavior = behavior;
        let current_format = format;
        let inline_rules_clone = inline_rules.clone();
        let mmdb_clone = mmdb.clone();
        let geodata_clone = geodata.clone();
        let parser: RuleParser =
            Box::new(move |input: &[u8]| -> anyhow::Result<RuleSet> {
                match current_format {
                    RuleSetFormat::Yaml => {
                        let scheme: ProviderScheme = serde_yaml::from_slice(input)
                            .map_err(|x| {
                            Error::InvalidConfig(format!(
                                "rule provider parse error (yaml) {n_parser}: {x}"
                            ))
                        })?;

                        // Fn: we need to clone the values anyway to avoid
                        // moving `inline_rules` from
                        // the "Environment"
                        let mut payload =
                            inline_rules_clone.clone().unwrap_or_default();
                        payload.extend(scheme.payload);

                        // For Yaml, we still need to convert Vec<String> to
                        // RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            mmdb_clone.clone(),
                            geodata_clone.clone(),
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Text => {
                        let text = std::str::from_utf8(input).map_err(|e| {
                            Error::InvalidConfig(format!(
                                "invalid utf-8 in text rule provider {n_parser}: \
                                 {e}"
                            ))
                        })?;

                        let mut payload: Vec<String> = text
                            .lines()
                            .map(str::trim)
                            .filter(|line| {
                                !line.is_empty()
                                    && !line.starts_with('#')
                                    && !line.starts_with("//")
                            })
                            .map(String::from)
                            .collect();

                        if let Some(inline) = inline_rules_clone.clone() {
                            payload.extend(inline);
                        }

                        // For Text, we also convert Vec<String> to RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            mmdb_clone.clone(),
                            geodata_clone.clone(),
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Mrs => {
                        if matches!(current_behavior, RuleSetBehavior::Classical) {
                            return Err(anyhow::Error::new(Error::InvalidConfig(
                                format!(
                                    "MRS format is not supported for classical \
                                     behavior in rule provider {n_parser}"
                                ),
                            )));
                        }
                        // Parse MRS format using the updated function
                        // signature. It directly
                        // returns the required RuleContent.
                        super::mrs::rules_mrs_parse(input, current_behavior)
                    }
                }
            });

        // A file/http vehicle always gets a fetcher so its content loads at
        // startup, regardless of `interval` (file providers also live-reload
        // via the watcher). Only inline providers (no vehicle) have none.
        let fetcher = vehicle.map(|vehicle| {
            Fetcher::new(
                name.clone(),
                interval.unwrap_or_default(),
                vehicle,
                parser,
                Some(updater),
            )
        });

        Self {
            name,
            fetcher,
            inner,
            behavior,
            format,
            inline_rules,

            mmdb,
            geodata,
            resolver,
        }
    }
}

#[async_trait]
impl RuleProvider for RuleProviderImpl {
    fn find_rule(&self, sess: &Session) -> Option<String> {
        match &self.rules().content {
            RuleContent::Domain(set) => set.find(&sess.destination.host()),
            RuleContent::Ipcidr(trie) => sess
                .resolved_ip
                .or(sess.destination.ip())
                .and_then(|ip| trie.find(ip))
                .map(|net| net.to_string()),
            RuleContent::Classical(fast) => fast.find_rule(sess),
        }
    }

    fn behavior(&self) -> RuleSetBehavior {
        self.behavior
    }

    fn should_find_process(&self) -> bool {
        matches!(&self.rules().content, RuleContent::Classical(fast) if fast.find_process)
    }

    fn format(&self) -> RuleSetFormat {
        self.format
    }

    async fn list_rules(&self, limit: usize) -> Vec<String> {
        match &self.rules().content {
            RuleContent::Classical(fast) => fast.list_rules(limit),
            _ => vec![],
        }
    }

    fn stop(&self) {
        if let Some(fetcher) = &self.fetcher {
            fetcher.stop();
        }
    }
}

#[async_trait]
impl Provider for RuleProviderImpl {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        if let Some(fetcher) = &self.fetcher {
            fetcher.vehicle_type()
        } else {
            ProviderVehicleType::Inline
        }
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Rule
    }

    async fn initialize(&self) -> std::io::Result<()> {
        debug!("initializing rule provider {}", self.name());

        if let Some(fetcher) = &self.fetcher {
            trace!("initializing rule provider {} with fetcher", self.name());
            fetcher.start().await.map_err(map_io_error)?;
        } else {
            trace!("initializing inline rule provider {}", self.name());
            let rules = make_rules(
                self.behavior,
                self.inline_rules.clone().unwrap_or_default(),
                self.mmdb.clone(),
                self.geodata.clone(),
            );

            match rules {
                Ok(content) => {
                    install(&self.inner, content);
                    if let Some(resolver) = &self.resolver {
                        resolver.rule_set_loaded(&self.name).await;
                    }
                }
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "failed to initialize inline rule provider {}: {}",
                            self.name(),
                            e
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn update(&self) -> std::io::Result<()> {
        if let Some(fetcher) = &self.fetcher {
            let changed = fetcher.update().await.map_err(map_io_error)?;
            debug!(
                "rule provider {} updated. changed? {}",
                self.name(),
                changed
            );
        } else {
            trace!("no fetcher for rule provider {}", self.name());
        }

        Ok(())
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send>> {
        let mut m: HashMap<String, Box<dyn ESerialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        if let Some(fetcher) = &self.fetcher {
            m.insert("updatedAt".to_owned(), Box::new(fetcher.updated_at().await));
        }

        m.insert("behavior".to_owned(), Box::new(self.behavior().to_string()));
        m.insert("format".to_owned(), Box::new(self.format().to_string()));
        m.insert("ruleCount".to_owned(), Box::new(self.rules().rule_count));

        m
    }
}

// --- make_rules is needed for Yaml and Text formats ---
fn make_rules(
    behavior: RuleSetBehavior,
    rules: Vec<String>, // Input is Vec<String> for Yaml/Text
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
) -> Result<RuleSet, Error> {
    let rule_count = rules.len() as u64;
    let content = match behavior {
        RuleSetBehavior::Domain => {
            let s = make_domain_rules(rules)?;
            RuleContent::Domain(s.into())
        }
        RuleSetBehavior::Ipcidr => return Ok(make_ip_cidr_rules(rules)),
        RuleSetBehavior::Classical => RuleContent::Classical(Box::new(
            make_classical_rules(rules, mmdb, geodata)?,
        )),
    };
    Ok(RuleSet {
        content,
        rule_count,
    })
}

fn make_domain_rules(rules: Vec<String>) -> Result<trie::StringTrie<bool>, Error> {
    let mut trie = trie::StringTrie::new();
    for rule in rules {
        if !punycode(&rule).is_some_and(|domain| {
            trie.insert(&normalize_domain(&domain), Arc::new(true))
        }) {
            warn!("ignoring invalid domain in rule set: {rule}");
        }
    }
    Ok(trie)
}

fn make_ip_cidr_rules(rules: Vec<String>) -> RuleSet {
    let mut trie = CidrTrie::new();
    let mut rule_count = 0;
    for rule in rules {
        if trie.insert(&rule) {
            rule_count += 1;
        }
    }
    RuleSet {
        content: RuleContent::Ipcidr(Box::new(trie)),
        rule_count,
    }
}

fn make_classical_rules(
    rules: Vec<String>,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
) -> Result<FastClassicalRules, Error> {
    let mut raw_rules = Vec::new();
    let mut exact_domains = std::collections::HashSet::new();
    let mut domain_suffix_trie = crate::common::domain_trie::DomainSuffixTrie::new();
    let mut keywords = Vec::new();
    let mut ip_cidr = CidrTrie::new();
    let mut asns = std::collections::HashSet::new();
    let mut other_rules = Vec::new();

    for rule in rules {
        // A regex may hold an unbalanced parenthesis, so only composite rules
        // are split around them.
        let parts = match rule.split_once(',') {
            Some((kind, _)) if matches!(kind.trim(), "AND" | "OR" | "NOT") => {
                split_rule_tokens(&rule)
            }
            _ => rule.split(',').map(str::trim).collect(),
        };

        // the rule inside RULE-SET is slightly different from the rule in
        // config the target is always empty as it's held in the
        // RULE-SET container let's parse it manually
        let rule_type = match parts.as_slice() {
            [proto, payload] => RuleType::new(proto, payload, "", None),
            [proto, payload, params @ ..] => {
                RuleType::new(proto, payload, "", Some(params.to_vec()))
            }
            _ => Err(Error::InvalidConfig(format!("invalid rule line: {rule}"))),
        }?;

        let options = rule_type.options();
        let indexed = match rule_type.kind() {
            RuleKind::Domain { domain, .. } => {
                exact_domains.insert(domain.clone());
                true
            }
            RuleKind::DomainSuffix { domain_suffix, .. } => {
                domain_suffix_trie.insert(domain_suffix, raw_rules.len());
                true
            }
            RuleKind::DomainKeyword { domain_keyword, .. } => {
                keywords.push(domain_keyword.clone());
                true
            }
            RuleKind::IpCidr { ipnet, .. } if !options.no_resolve => {
                ip_cidr.insert(&ipnet.to_string());
                true
            }
            RuleKind::IpAsn { asn, .. } => {
                asns.insert(*asn);
                true
            }
            _ => false,
        };

        let rule_matcher =
            map_rule_type(rule_type, mmdb.clone(), geodata.clone(), None)?;
        raw_rules.push(raw_rule(rule_matcher.as_ref()));
        if !indexed {
            other_rules.push(rule_matcher);
        }
    }

    let domain_keywords_ac = if !keywords.is_empty() {
        aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&keywords)
            .ok()
    } else {
        None
    };

    Ok(FastClassicalRules {
        find_process: other_rules.iter().any(|r| r.should_find_process()),
        raw_rules,
        exact_domains,
        domain_suffix_trie,
        domain_keywords_ac,
        ip_cidr,
        asns,
        other_rules,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use crate::app::dns::MockClashResolver;
    use crate::{
        app::{
            geodata::MockGeoDataLookupTrait,
            mmdb::MockMmdbLookupTrait,
            remote_content_manager::providers::{
                MockProviderVehicle, Provider, ProviderVehicleType,
                rule_provider::{
                    RuleProviderImpl, RuleProviderOptions, provider::RuleProvider,
                },
            },
        },
        config::def::{RuleSetBehavior, RuleSetFormat},
        session::{Session, SocksAddr},
    };
    use std::{path::Path, sync::Arc, time::Duration};
    use tokio_test::assert_ok;

    #[tokio::test]
    async fn test_inline_provider() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();

        let provider = RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Text,
            mmdb: Some(Arc::new(mock_mmdb)),
            geodata: Some(Arc::new(mock_geodata)),
            inline_rules: Some(vec!["DOMAIN-SUFFIX, google.com".to_owned()]),
            ..RuleProviderOptions::for_test("test", RuleSetBehavior::Classical)
        });

        assert_ok!(provider.initialize().await);

        let sess = Session {
            destination: SocksAddr::Domain("test.google.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(provider.search(&sess));
    }

    #[test]
    fn domain_rules_ignore_case_and_accept_unicode() -> anyhow::Result<()> {
        let rules = [
            "Example.COM",
            "+.Suffix.org.",
            "+.例子.中国",
            ".点.cn",
            "*.星.cn",
            "+.مثال.مصر",
            "星.中国。",
            "１２.example.org",
            "＋.星.org",
            "%2a。星.org",
            "bad host例",
            "\u{ad}.invisible.org",
            "\u{ad}。hidden.org",
            "⒈\u{ad}.numbered.org",
            "全。角．点｡org",
        ];
        let set = crate::common::succinct_set::DomainSet::from(
            super::make_domain_rules(rules.map(str::to_owned).to_vec())?,
        );
        for host in [
            "example.com",
            "EXAMPLE.com",
            "a.suffix.org",
            "xn--fsqu00a.xn--fiqs8s",
            "www.xn--fsqu00a.xn--fiqs8s",
            "a.b.xn--3px.cn",
            "a.xn--kiv.cn",
            "www.xn--mgbh0fb.xn--wgbh1c",
            "xn--kiv.xn--fiqs8s",
            "12.example.org",
            "xn--15q.xn--oy2a.xn--3px.org",
        ] {
            assert!(set.has(host), "{host}");
        }
        assert!(!set.has("xn--3px.cn"));
        assert!(!set.has("a.b.xn--kiv.cn"));
        assert!(!set.has("a.xn--kiv.org"));
        assert!(!set.has("a.invisible.org"));
        assert!(!set.has("a.hidden.org"));
        assert!(!set.has("a.numbered.org"));
        Ok(())
    }

    #[tokio::test]
    async fn test_file_provider_with_inline_rules() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();
        let mut mock_vehicle = MockProviderVehicle::new();

        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_provider_vehicle",
            uuid::Uuid::new_v4()
        ));
        if Path::new(mock_file.to_str().unwrap()).exists() {
            std::fs::remove_file(&mock_file).unwrap();
        }
        std::fs::write(&mock_file, "twitter.com").unwrap();

        mock_vehicle
            .expect_path()
            .return_const(mock_file.to_str().unwrap().to_owned());
        mock_vehicle
            .expect_read()
            .returning(|| Ok("twitter.com".into()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let provider = RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Text,
            interval: Some(Duration::from_secs(5)),
            vehicle: Some(Arc::new(mock_vehicle)),
            mmdb: Some(Arc::new(mock_mmdb)),
            geodata: Some(Arc::new(mock_geodata)),
            inline_rules: Some(vec!["+.google.com".to_owned()]),
            ..RuleProviderOptions::for_test("test", RuleSetBehavior::Domain)
        });

        assert_ok!(provider.initialize().await);
        let metadata = serde_json::to_value(provider.as_map().await).unwrap();
        assert_eq!(metadata["ruleCount"], 2);

        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("test.google.com".to_owned(), 443),
            ..Default::default()
        }));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_first_load_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let mut mock_vehicle = MockProviderVehicle::new();
        mock_vehicle.expect_path().return_const(
            dir.path().join("rule-set.txt").to_str().unwrap().to_owned(),
        );
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = reads.clone();
        mock_vehicle.expect_read().returning(move || {
            if r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Err(std::io::Error::other("network is unreachable"))
            } else {
                Ok("+.google.com".into())
            }
        });
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let provider = RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Text,
            vehicle: Some(Arc::new(mock_vehicle)),
            ..RuleProviderOptions::for_test("retry", RuleSetBehavior::Domain)
        });
        assert!(provider.initialize().await.is_err());

        let sess = Session {
            destination: SocksAddr::Domain("test.google.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(!provider.search(&sess));
        for _ in 0..60 {
            if provider.search(&sess) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(provider.search(&sess));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A refresh must never make the rule set look empty: traffic would fall
    /// through to later rules (e.g. DIRECT) while it runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn search_matches_while_rule_set_refreshes() {
        let rules: Vec<String> =
            (0..2000).map(|i| format!("+.d{i}.example")).collect();
        let payload = rules.join("\n");
        let dir = tempfile::tempdir().unwrap();
        let mut mock_vehicle = MockProviderVehicle::new();
        mock_vehicle.expect_path().return_const(
            dir.path().join("rule-set.txt").to_str().unwrap().to_owned(),
        );
        mock_vehicle
            .expect_read()
            .returning(move || Ok(payload.clone().into()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::Http);

        let provider = Arc::new(RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Text,
            vehicle: Some(Arc::new(mock_vehicle)),
            ..RuleProviderOptions::for_test("refresh", RuleSetBehavior::Domain)
        }));
        assert_ok!(provider.initialize().await);

        let updater = provider
            .fetcher
            .as_ref()
            .and_then(|f| f.on_update.clone())
            .unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refresher = {
            let stop = stop.clone();
            let rules = rules.clone();
            tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let set = super::make_rules(
                        RuleSetBehavior::Domain,
                        rules.clone(),
                        None,
                        None,
                    )
                    .unwrap();
                    updater(set).await;
                }
            })
        };

        let sess = Session {
            destination: SocksAddr::Domain("www.d1999.example".to_owned(), 443),
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let mut misses = 0;
        while started.elapsed() < Duration::from_millis(500) {
            if !provider.search(&sess) {
                misses += 1;
            }
            tokio::task::yield_now().await;
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        refresher.await.unwrap();
        assert_eq!(misses, 0, "search missed while the rule set refreshed");
    }

    /// A local `type: file` provider is watched automatically (no config flag)
    /// and live-reloads on disk change.
    ///
    /// Linux-only: inotify delivers events promptly, whereas macOS (FSEvents)
    /// and Windows (ReadDirectoryChangesW) coalesce them with multi-second
    /// latency — fine for the real feature, but too flaky for a bounded test.
    /// The watcher code is platform-agnostic; only this timing check is gated.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_file_provider_watch() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();
        let (loaded, mut loads) = tokio::sync::mpsc::unbounded_channel();
        let mut resolver = MockClashResolver::new();
        resolver.expect_rule_set_loaded().returning(move |name| {
            loaded.send(name.to_owned()).unwrap();
        });

        // Write initial content to a temporary file.  Using `NamedTempFile`
        // ensures the file is removed even if the test panics.
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        use std::io::{Seek as _, Write as _};
        write!(tmp, "payload:\n  - twitter.com\n").unwrap();
        tmp.flush().unwrap();

        // Use the real file vehicle so that notify can watch the actual path.
        let vehicle = Arc::new(
            crate::app::remote_content_manager::providers::file_vehicle::Vehicle::new(
                tmp.path().to_str().unwrap(),
            ),
        );

        let provider = Arc::new(RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Yaml,
            interval: None, // rely purely on file watching
            vehicle: Some(vehicle),
            mmdb: Some(Arc::new(mock_mmdb)),
            geodata: Some(Arc::new(mock_geodata)),
            resolver: Some(Arc::new(resolver)),
            ..RuleProviderOptions::for_test("watch-test", RuleSetBehavior::Domain)
        }));

        assert_ok!(provider.initialize().await);
        assert_eq!(loads.try_recv().unwrap(), "watch-test");

        // Initial content: twitter.com should match.
        let sess_twitter = Session {
            destination: SocksAddr::Domain("twitter.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(
            provider.search(&sess_twitter),
            "twitter.com should match after initial load"
        );
        // google.com should NOT match yet.
        let sess_google = Session {
            destination: SocksAddr::Domain("google.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(
            !provider.search(&sess_google),
            "google.com should NOT match before file update"
        );

        // Re-write on each iteration: this defeats the watcher-registration
        // race (the watch is set up asynchronously by `initialize()`) and keeps
        // nudging slow/coalescing backends until the reload is observed.
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            tmp.as_file_mut().set_len(0).expect("truncate tmp file");
            tmp.as_file_mut().seek(std::io::SeekFrom::Start(0)).unwrap();
            write!(tmp.as_file_mut(), "payload:\n  - google.com\n").unwrap();
            tmp.as_file_mut().sync_all().unwrap();

            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if provider.search(&sess_google) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("provider did not reload within 15 s after file change");
            }
        }

        // The resolver hears about the reload too.
        let load = tokio::time::timeout(Duration::from_secs(5), loads.recv()).await;
        assert_eq!(load.unwrap().unwrap(), "watch-test");

        // And the old rule is gone after the reload.
        assert!(
            !provider.search(&sess_twitter),
            "twitter.com should NOT match after file update"
        );
    }

    #[tokio::test]
    async fn test_ipcidr_provider_matches_and_counts_valid_rules() {
        let provider = RuleProviderImpl::new(RuleProviderOptions {
            format: RuleSetFormat::Text,
            mmdb: Some(Arc::new(MockMmdbLookupTrait::new())),
            geodata: Some(Arc::new(MockGeoDataLookupTrait::new())),
            inline_rules: Some(vec![
                "10.0.0.0/8".to_owned(),
                "not-a-cidr".to_owned(),
                "0.0.0.0/8".to_owned(),
                "10.0.0.0/8".to_owned(),
                "2001:db8::/32".to_owned(),
            ]),
            ..RuleProviderOptions::for_test("ipcidr-test", RuleSetBehavior::Ipcidr)
        });
        assert_ok!(provider.initialize().await);
        let metadata = serde_json::to_value(provider.as_map().await).unwrap();
        assert_eq!(metadata["ruleCount"], 4);

        // IP destination
        assert!(provider.search(&Session {
            destination: SocksAddr::Ip("10.1.2.3:443".parse().unwrap()),
            ..Default::default()
        }));
        // domain destination matched via the router-resolved IP
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("internal.example".to_owned(), 443),
            resolved_ip: Some("10.1.2.3".parse().unwrap()),
            ..Default::default()
        }));
        // unresolved domain must not fall back to 0.0.0.0 and hit 0.0.0.0/8
        assert!(!provider.search(&Session {
            destination: SocksAddr::Domain("internal.example".to_owned(), 443),
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn test_classical_rule_provider() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();

        let rules = vec![
            "DOMAIN,google.com".to_string(),
            "DOMAIN-SUFFIX,apple.com".to_string(),
            "DOMAIN-KEYWORD,twitter".to_string(),
            "IP-CIDR,192.168.1.0/24".to_string(),
            "IP-ASN,24429".to_string(),
        ];

        let provider = RuleProviderImpl::new(RuleProviderOptions {
            mmdb: Some(Arc::new(mock_mmdb)),
            geodata: Some(Arc::new(mock_geodata)),
            inline_rules: Some(rules),
            ..RuleProviderOptions::for_test(
                "classical-test",
                RuleSetBehavior::Classical,
            )
        });

        assert_ok!(provider.initialize().await);

        // DOMAIN match
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("google.com".to_owned(), 443),
            ..Default::default()
        }));
        // DOMAIN should not match subdomain or prefix
        assert!(!provider.search(&Session {
            destination: SocksAddr::Domain("sub.google.com".to_owned(), 443),
            ..Default::default()
        }));

        // DOMAIN-SUFFIX match
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("apple.com".to_owned(), 443),
            ..Default::default()
        }));
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("store.apple.com".to_owned(), 443),
            ..Default::default()
        }));
        assert!(!provider.search(&Session {
            destination: SocksAddr::Domain("fakeapple.com".to_owned(), 443),
            ..Default::default()
        }));

        // DOMAIN-KEYWORD match
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("api.twitter.com".to_owned(), 443),
            ..Default::default()
        }));
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("mytwitter.org".to_owned(), 443),
            ..Default::default()
        }));

        // IP-ASN match
        for (asn_number, matched) in
            [(Some(24429), true), (Some(1), false), (None, false)]
        {
            assert_eq!(
                provider.search(&Session {
                    destination: SocksAddr::Ip("192.0.2.1:80".parse().unwrap()),
                    asn_number,
                    ..Default::default()
                }),
                matched
            );
        }

        // IP-CIDR match
        assert!(provider.search(&Session {
            destination: SocksAddr::Ip("192.168.1.50:80".parse().unwrap()),
            ..Default::default()
        }));
        assert!(!provider.search(&Session {
            destination: SocksAddr::Ip("192.168.2.1:80".parse().unwrap()),
            ..Default::default()
        }));

        // list_rules
        let listed = provider.list_rules(10).await;
        assert_eq!(listed.len(), 5);
    }

    #[test]
    fn classical_rules_reject_nested_rule_sets() {
        for rule in ["RULE-SET,other", "AND,((RULE-SET,other),(NETWORK,TCP))"] {
            let err = super::make_classical_rules(vec![rule.to_owned()], None, None)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("inside a rule provider"), "{err}");
        }
    }

    #[test]
    fn classical_rules_accept_composites() -> anyhow::Result<()> {
        let rules = super::make_classical_rules(
            vec!["AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443))".to_owned()],
            None,
            None,
        )?;
        let sess = |port| Session {
            destination: SocksAddr::Domain("a.example.com".to_owned(), port),
            ..Default::default()
        };
        assert!(rules.find_rule(&sess(443)).is_some());
        assert!(rules.find_rule(&sess(80)).is_none());
        Ok(())
    }

    #[test]
    fn classical_keywords_match_unicode_and_ascii() -> anyhow::Result<()> {
        let rules = super::make_classical_rules(
            vec![
                "DOMAIN-KEYWORD,b\u{fc}cher".to_owned(),
                "DOMAIN-KEYWORD,shop".to_owned(),
            ],
            None,
            None,
        )?;
        for (domain, expected) in [
            ("xn--meinbcher-u9a.test", Some("DomainKeyword,b\u{fc}cher")),
            ("my-SHOP.test", Some("DomainKeyword,shop")),
            ("other.test", None),
        ] {
            let sess = Session {
                destination: SocksAddr::Domain(domain.into(), 443),
                ..Default::default()
            };
            assert_eq!(rules.find_rule(&sess).as_deref(), expected, "{domain}");
        }
        Ok(())
    }

    #[test]
    fn classical_regex_keeps_an_unbalanced_parenthesis() -> anyhow::Result<()> {
        let rules = super::make_classical_rules(
            vec!["DOMAIN-REGEX,^[^(]+$,interface=en0".to_owned()],
            None,
            None,
        )?;
        let sess = Session {
            destination: SocksAddr::Domain("example.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(rules.find_rule(&sess).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn find_rule_names_the_matching_rule() -> anyhow::Result<()> {
        for (behavior, rules, target, expected) in [
            (
                RuleSetBehavior::Domain,
                vec!["+.example.com", "*.test.org"],
                "a.b.example.com:443",
                "+.example.com",
            ),
            (
                RuleSetBehavior::Domain,
                vec!["+.example.com", "*.test.org"],
                "a.test.org:443",
                "*.test.org",
            ),
            (
                RuleSetBehavior::Ipcidr,
                vec!["10.0.0.0/8", "10.1.0.0/16"],
                "10.1.2.3:443",
                "10.1.0.0/16",
            ),
            (
                RuleSetBehavior::Classical,
                vec!["DOMAIN,a.com", "DOMAIN-SUFFIX,b.com"],
                "A.com:443",
                "Domain,a.com",
            ),
            (
                RuleSetBehavior::Classical,
                vec!["DOMAIN,a.com", "DOMAIN-SUFFIX,b.com"],
                "www.b.com:443",
                "DomainSuffix,b.com",
            ),
            (
                RuleSetBehavior::Classical,
                vec!["IP-CIDR,10.0.0.0/8", "DST-PORT,80"],
                "10.1.2.3:443",
                "IPCIDR,10.0.0.0/8",
            ),
        ] {
            let provider = RuleProviderImpl::new(RuleProviderOptions {
                inline_rules: Some(rules.into_iter().map(str::to_owned).collect()),
                ..RuleProviderOptions::for_test("test", behavior)
            });
            provider.initialize().await?;
            let sess = Session {
                destination: target.parse()?,
                ..Default::default()
            };
            assert_eq!(provider.find_rule(&sess).as_deref(), Some(expected));
        }
        Ok(())
    }
}
