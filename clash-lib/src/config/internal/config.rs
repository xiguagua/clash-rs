#[cfg(any(feature = "tun", test))]
use crate::session::Network;
use crate::{
    Error,
    app::dns,
    common::{auth, http::HttpHeaders, socket_mark::SocketMark},
    config::{
        def,
        def::{LogLevel, RuleSetBehavior, RuleSetFormat, RunMode},
        internal::{proxy::OutboundProxy, rule::RuleType},
    },
};
use anyhow::anyhow;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use super::{
    listener::{InboundOpts, InboundProviderDef},
    proxy::OutboundProxyProviderDef,
};

pub struct Config {
    pub general: General,
    pub dns: dns::Config,
    pub tun: TunConfig,
    pub experimental: Option<def::Experimental>,
    pub profile: Profile,
    pub rules: Vec<RuleType>,
    pub rule_providers: HashMap<String, RuleProviderDef>,
    pub users: Vec<auth::User>,
    /// a list maintaining the order from the config file
    pub proxy_names: Vec<String>,
    pub proxies: HashMap<String, OutboundProxy>,
    pub proxy_groups: HashMap<String, OutboundProxy>,
    pub proxy_providers: HashMap<String, OutboundProxyProviderDef>,
    pub listeners: HashSet<InboundOpts>,
    pub inbound_providers: HashMap<String, InboundProviderDef>,
    pub proxy_rate_limits:
        HashMap<String, crate::proxy::utils::ProxyRateLimitConfig>,
    pub plugins: HashMap<String, def::PluginDef>,
}

impl Config {
    pub fn validate(self) -> Result<Self, crate::Error> {
        #[cfg(feature = "plugin")]
        if let Some(name) = self
            .plugins
            .keys()
            .find(|n| super::proxy::builtin_types().contains(&n.as_str()))
        {
            return Err(Error::InvalidConfig(format!(
                "plugin `{name}` has the name of a built-in proxy type"
            )));
        }
        #[cfg(feature = "plugin")]
        for proxy in self.proxies.values() {
            use super::proxy::{OutboundProxyProtocol, builtin_types};
            if let OutboundProxy::ProxyServer(OutboundProxyProtocol::Plugin(p)) =
                proxy
                && !self.plugins.contains_key(&p.plugin)
            {
                return Err(Error::InvalidConfig(format!(
                    "proxy `{}` has unknown type `{}`: expected one of {} or a \
                     type declared under `plugins`",
                    p.name,
                    p.plugin,
                    builtin_types().join(", ")
                )));
            }
        }
        for r in self.rules.iter() {
            if !self.proxies.contains_key(r.target())
                && !self.proxy_groups.contains_key(r.target())
            {
                return Err(Error::InvalidConfig(format!(
                    "proxy `{}` referenced in a rule was not found",
                    r.target()
                )));
            }
        }
        for opts in &self.listeners {
            if let super::listener::InboundOpts::Tunnel {
                proxy: Some(name), ..
            } = opts
                // Provider membership can change after the configuration loads.
                && self.proxy_providers.is_empty()
                && name != super::proxy::PROXY_GLOBAL
                && !self.proxies.contains_key(name)
                && !self.proxy_groups.contains_key(name)
            {
                return Err(Error::InvalidConfig(format!(
                    "proxy `{name}` referenced in a tunnel was not found"
                )));
            }
            // Check for duplicate AnyTLS user passwords.
            if let crate::config::internal::listener::InboundOpts::Anytls {
                common_opts,
                users,
                ..
            } = opts
            {
                let mut seen = std::collections::HashSet::new();
                for u in users {
                    if !seen.insert(u.password.as_str()) {
                        return Err(Error::InvalidConfig(format!(
                            "anytls inbound '{}': duplicate user password",
                            common_opts.name
                        )));
                    }
                }
            }
        }
        self.validate_dns_proxies()?;
        Ok(self)
    }

    fn validate_dns_proxies(&self) -> Result<(), Error> {
        if !self.dns.enable {
            return Ok(());
        }

        let check_routed =
            |section: &str, ns: &dns::config::NameServer| -> Result<(), Error> {
                if let Some(proxy) = ns.proxy.as_deref()
                    && proxy != super::proxy::PROXY_GLOBAL
                    && !self.proxies.contains_key(proxy)
                    && !self.proxy_groups.contains_key(proxy)
                {
                    return Err(Error::InvalidConfig(format!(
                        "proxy `{proxy}` referenced in `{section}` was not found"
                    )));
                }
                Ok(())
            };

        for ns in &self.dns.nameserver {
            check_routed("dns.nameserver", ns)?;
        }
        for ns in &self.dns.fallback {
            check_routed("dns.fallback", ns)?;
        }
        for policy in &self.dns.nameserver_policy {
            for ns in &policy.nameservers {
                check_routed("dns.nameserver-policy", ns)?;
            }
        }

        let warn_bootstrap = |section: &str, ns: &dns::config::NameServer| {
            if let Some(proxy) = ns.proxy.as_deref()
                && proxy != super::proxy::PROXY_DIRECT
            {
                tracing::warn!(
                    "proxy `{proxy}` referenced in `{section}` is not supported; \
                     bootstrap nameservers always use {}",
                    super::proxy::PROXY_DIRECT
                );
            }
        };

        for ns in &self.dns.default_nameserver {
            warn_bootstrap("dns.default-nameserver", ns);
        }
        if let Some(servers) = &self.dns.proxy_server_nameserver {
            for ns in servers {
                warn_bootstrap("dns.proxy-server-nameserver", ns);
            }
        }

        Ok(())
    }
}

pub struct General {
    pub authentication: Vec<String>,
    pub bind_address: BindAddress,
    pub allow_lan: bool,
    pub controller: Controller,
    pub mode: RunMode,
    pub log_level: LogLevel,
    pub unified_delay: bool,
    pub disable_keep_alive: bool,
    pub ipv6: bool,
    pub interface: Option<Interface>,
    pub routing_mark: Option<SocketMark>,
    pub mmdb: Option<String>,
    pub mmdb_download_url: Option<String>,
    pub asn_mmdb: Option<String>,
    pub asn_mmdb_download_url: Option<String>,

    pub geosite: Option<String>,
    pub geosite_download_url: Option<Vec<String>>,
}

pub struct Profile {
    pub store_selected: bool,
    pub store_smart_stats: bool,
    // this is read to dns config directly
    // store_fake_ip: bool,
}

#[derive(Default, Clone, Debug)]
pub enum TunDnsHijack {
    #[default]
    Disabled,
    Udp53,
    Destinations(Arc<[SocketAddr]>),
}

impl TunDnsHijack {
    pub(crate) fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn matches(&self, destination: SocketAddr, network: Network) -> bool {
        match self {
            Self::Disabled => false,
            Self::Udp53 => network == Network::Udp && destination.port() == 53,
            Self::Destinations(targets) => targets.iter().any(|target| {
                target.port() == destination.port()
                    && (target.ip().is_unspecified() || *target == destination)
            }),
        }
    }
}

/// Addresses inside the TUN subnet that can answer as its DNS server: the
/// first host of each configured family.
pub(crate) fn tun_dns_servers(
    v4: Ipv4Net,
    v6: Option<Ipv6Net>,
) -> impl Iterator<Item = IpAddr> {
    let dns4 = u32::from(v4.addr())
        .checked_add(1)
        .map(Ipv4Addr::from)
        .filter(|ip| {
            v4.contains(ip) && (v4.prefix_len() >= 31 || *ip != v4.broadcast())
        })
        .or_else(|| v4.hosts().find(|ip| *ip != v4.addr()))
        .map(IpAddr::V4);
    let dns6 = v6
        .and_then(|net| {
            u128::from(net.addr())
                .checked_add(1)
                .map(Ipv6Addr::from)
                .filter(|ip| net.contains(ip))
        })
        .map(IpAddr::V6);
    dns4.into_iter().chain(dns6)
}

#[derive(Default, Clone)]
pub struct TunConfig {
    pub enable: bool,
    pub stack: Option<def::TunStack>,
    pub device_id: String,
    pub route_all: bool,
    pub routes: Vec<IpNet>,
    pub gateway: Ipv4Net,
    pub gateway_v6: Option<Ipv6Net>,
    pub mtu: Option<u16>,
    pub so_mark: Option<SocketMark>,
    pub route_table: u32,
    pub auto_detect_interface: Option<bool>,
    /// Enable the existing platform DNS setup for this TUN device.
    pub dns_hijack: bool,
    pub dns_interception: TunDnsHijack,
    /// Resolved `tun.dns-mode`; drives how the adapter's DNS is configured.
    pub dns_mode: Option<def::TunDnsMode>,
    pub strict_route: bool,
    /// The core manages routes; off means the user does.
    pub auto_route: bool,
    /// Physical IPv6 destinations explicitly excluded from TUN routing.
    #[cfg(windows)]
    pub strict_route_ipv6_exclusions: Vec<Ipv6Net>,
}

#[derive(Serialize, Clone, Debug, Copy, PartialEq, Hash, Eq)]
#[serde(transparent)]
pub struct BindAddress(pub IpAddr);
impl BindAddress {
    pub fn all_v4() -> Self {
        Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    pub fn dual_stack() -> Self {
        Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    }

    pub fn local() -> Self {
        Self(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    pub fn is_localhost(&self) -> bool {
        match self.0 {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_loopback(),
        }
    }
}
impl Default for BindAddress {
    fn default() -> Self {
        Self::all_v4()
    }
}

impl<'de> Deserialize<'de> for BindAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let str = String::deserialize(deserializer)?;
        match str.as_str() {
            "*" => Ok(Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            "localhost" => Ok(Self(IpAddr::from([127, 0, 0, 1]))),
            "[::]" | "::" => Ok(Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))),
            _ => {
                if let Ok(ip) = str.parse::<IpAddr>() {
                    Ok(Self(ip))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "Invalid BindAddress value {str}"
                    )))
                }
            }
        }
    }
}

impl FromStr for BindAddress {
    type Err = anyhow::Error;

    fn from_str(str: &str) -> Result<Self, Self::Err> {
        match str {
            "*" => Ok(Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            "localhost" => Ok(Self(IpAddr::from([127, 0, 0, 1]))),
            "[::]" | "::" => Ok(Self(IpAddr::V6(Ipv6Addr::UNSPECIFIED))),
            _ => {
                if let Ok(ip) = str.parse::<IpAddr>() {
                    Ok(Self(ip))
                } else {
                    Err(anyhow!("Invalid BindAddress value {str}"))
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize, educe::Educe, Clone, PartialEq, Eq)]
#[educe(Default)]
pub struct Controller {
    #[cfg(windows)]
    #[serde(skip)]
    pub pipe_sddl: Option<String>,
    pub external_controller: Option<String>,
    pub external_controller_ipc: Option<String>,
    pub external_ui: Option<String>,
    pub external_ui_download_url: Option<String>,
    pub secret: Option<String>,
    pub cors_allow_origins: Option<Vec<String>>,
    #[serde(default = "crate::common::utils::default_bool_true")]
    #[educe(Default = true)]
    pub cors_allow_private_network: bool,
    pub mcp: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "kebab-case")]
pub enum RuleProviderDef {
    Http(HttpRuleProvider),
    File(FileRuleProvider),
    Inline(InlineRuleProvider),
}

#[derive(Serialize, Deserialize)]
pub struct HttpRuleProvider {
    pub url: String,
    pub interval: u64,
    pub behavior: RuleSetBehavior,
    pub path: String,
    pub format: Option<RuleSetFormat>,
    #[serde(alias = "payload")]
    pub inline_rules: Option<Vec<String>>,
    #[serde(default)]
    pub header: HttpHeaders,
}

#[derive(Serialize, Deserialize)]
pub struct FileRuleProvider {
    pub path: String,
    pub interval: Option<u64>,
    pub behavior: RuleSetBehavior,
    pub format: Option<RuleSetFormat>,
    #[serde(alias = "payload")]
    pub inline_rules: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize)]
pub struct InlineRuleProvider {
    pub path: String,
    pub behavior: RuleSetBehavior,
    #[serde(alias = "payload")]
    pub inline_rules: Vec<String>,
}

/// Represents a network interface in configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Interface {
    IpAddr(IpAddr),
    Name(String),
}

impl From<&str> for Interface {
    fn from(s: &str) -> Self {
        Self::Name(s.to_owned())
    }
}

impl From<IpAddr> for Interface {
    fn from(ip: IpAddr) -> Self {
        Self::IpAddr(ip)
    }
}

impl Display for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Interface::IpAddr(ip) => write!(f, "{ip}"),
            Interface::Name(name) => write!(f, "{name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{def, internal::convert::convert, listener::InboundOpts};
    #[test]
    fn from_def_config() {
        let cfg = r#"
        port: 9090
        mixed-port: "9091"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert_eq!(c.port.map(|x| x.into()), Some(9090));
        assert_eq!(c.mixed_port.map(|x| x.into()), Some(9091));
        let cc = convert(c).expect("should convert");

        assert!(cc.listeners.iter().any(|listener| match listener {
            InboundOpts::Http { common_opts, .. } => common_opts.port == 9090,
            _ => false,
        }));
        assert!(cc.listeners.iter().any(|listener| match listener {
            InboundOpts::Mixed { common_opts, .. } => common_opts.port == 9091,
            _ => false,
        }));
    }

    #[test]
    fn dns_nameserver_rejects_unknown_proxy() {
        let cfg = r#"
        dns:
          enable: true
          nameserver:
            - "8.8.8.8#NO_SUCH_PROXY"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        let err = convert(c).err().expect("unknown proxy should be rejected");
        let msg = err.to_string();
        assert!(msg.contains("NO_SUCH_PROXY"), "{msg}");
        assert!(msg.contains("dns.nameserver"), "{msg}");
    }

    #[test]
    fn dns_fallback_rejects_unknown_proxy() {
        let cfg = r#"
        dns:
          enable: true
          nameserver:
            - "1.1.1.1"
          fallback:
            - "8.8.8.8#MISSING_FALLBACK"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        let err = convert(c).err().expect("unknown proxy should be rejected");
        let msg = err.to_string();
        assert!(msg.contains("MISSING_FALLBACK"), "{msg}");
        assert!(msg.contains("dns.fallback"), "{msg}");
    }

    #[test]
    fn dns_nameserver_policy_rejects_unknown_proxy() {
        let cfg = r#"
        dns:
          enable: true
          nameserver:
            - "1.1.1.1"
          nameserver-policy:
            "example.com": "8.8.8.8#MISSING_POLICY"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        let err = convert(c).err().expect("unknown proxy should be rejected");
        let msg = err.to_string();
        assert!(msg.contains("MISSING_POLICY"), "{msg}");
        assert!(msg.contains("dns.nameserver-policy"), "{msg}");
    }

    #[test]
    fn dns_nameserver_accepts_known_proxy_group_and_builtins() {
        let cfg = r#"
        proxies:
          - { name: s1, type: socks5, server: 127.0.0.1, port: 1080 }
        proxy-groups:
          - { name: PROXY, type: select, proxies: [s1, DIRECT] }
        dns:
          enable: true
          nameserver:
            - "8.8.8.8#s1"
            - "8.8.4.4#PROXY"
            - "1.1.1.1#DIRECT"
            - "9.9.9.9#GLOBAL"
            - "1.0.0.1#REJECT"
          fallback:
            - "8.8.8.8#PROXY"
          nameserver-policy:
            "example.com": "8.8.8.8#s1"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert!(convert(c).is_ok());
    }

    #[tracing_test::traced_test]
    #[test]
    fn dns_bootstrap_nameservers_warn_on_proxy() {
        let cfg = r#"
        proxies:
          - { name: s1, type: socks5, server: 127.0.0.1, port: 1080 }
        dns:
          enable: true
          default-nameserver:
            - "8.8.8.8#s1"
          proxy-server-nameserver:
            - "1.1.1.1#s1"
          nameserver:
            - "8.8.8.8"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert!(convert(c).is_ok());
        assert!(logs_contain("dns.default-nameserver"));
        assert!(logs_contain("dns.proxy-server-nameserver"));
    }

    #[tracing_test::traced_test]
    #[test]
    fn dns_bootstrap_nameservers_do_not_warn_on_direct() {
        let cfg = r#"
        dns:
          enable: true
          default-nameserver:
            - "8.8.8.8#DIRECT"
          proxy-server-nameserver:
            - "1.1.1.1#DIRECT"
          nameserver:
            - "8.8.8.8"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert!(convert(c).is_ok());
        assert!(!logs_contain("dns.default-nameserver"));
        assert!(!logs_contain("dns.proxy-server-nameserver"));
    }

    #[test]
    fn dns_disabled_skips_nameserver_proxy_validation() {
        let cfg = r#"
        dns:
          enable: false
          nameserver:
            - "8.8.8.8#NO_SUCH_PROXY"
        "#;
        let c = cfg.parse::<def::Config>().expect("should parse");
        assert!(convert(c).is_ok());
    }
}
