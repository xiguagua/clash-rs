use std::net::IpAddr;

use ipnet::IpNet;

use crate::{
    Error,
    config::internal::proxy::OutboundWireguard,
    proxy::{
        HandlerCommonOptions,
        wg::{Handler, HandlerOptions, KeyBytes},
    },
};

/// Parses an interface address, with or without a prefix length.
fn parse_address(address: &str) -> Result<IpAddr, Error> {
    address
        .parse::<IpNet>()
        .map(|net| net.addr())
        .or_else(|_| address.parse())
        .map_err(|_| {
            Error::InvalidConfig(format!("invalid wireguard address: {address}"))
        })
}

impl TryFrom<OutboundWireguard> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundWireguard) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundWireguard> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundWireguard) -> Result<Self, Self::Error> {
        // The DNS servers are parsed again when the device starts; reject
        // bad entries here so a typo fails config loading instead of the
        // first connection.
        for server in s.dns.iter().flatten() {
            if server.parse::<IpAddr>().is_err() {
                return Err(Error::InvalidConfig(format!(
                    "invalid wireguard dns server: {server}, expected an ip address"
                )));
            }
        }
        // The key itself stays out of the error.
        let key = |field: &str, value: &str| {
            value.parse::<KeyBytes>().map_err(|e| {
                Error::InvalidConfig(format!(
                    "invalid wireguard {field} of {}: {e}",
                    s.common_opts.name
                ))
            })
        };
        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            ip: match parse_address(&s.ip)? {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => {
                    return Err(Error::InvalidConfig(format!(
                        "wireguard ip must be an IPv4 address: {}",
                        s.ip
                    )));
                }
            },
            ipv6: match s.ipv6.as_deref().map(parse_address).transpose()? {
                None => None,
                Some(IpAddr::V6(ip)) => Some(ip),
                Some(IpAddr::V4(ip)) => {
                    return Err(Error::InvalidConfig(format!(
                        "wireguard ipv6 must be an IPv6 address: {ip}"
                    )));
                }
            },
            private_key: key("private-key", &s.private_key)?,
            public_key: key("public-key", &s.public_key)?,
            pre_shared_key: s
                .pre_shared_key
                .as_deref()
                .map(|value| key("pre-shared-key", value))
                .transpose()?,
            remote_dns_resolve: s.remote_dns_resolve.unwrap_or_default(),
            dns: s.dns.as_ref().map(|x| x.to_owned()),
            mtu: s.mtu,
            udp: s.udp.unwrap_or_default(),
            allowed_ips: s.allowed_ips.as_ref().map(|x| x.to_owned()),
            reserved_bits: s.reserved_bits.as_ref().map(|x| x.to_owned()),
        });
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=";

    #[test]
    fn bad_keys_fail_without_showing_the_key() -> anyhow::Result<()> {
        let valid: OutboundWireguard = serde_yaml::from_str(&format!(
            "{{name: wg, server: 127.0.0.1, port: 51820, ip: 10.0.0.2/32, \
             private-key: {KEY}, public-key: {KEY}, preshared-key: {KEY}}}"
        ))?;
        Handler::try_from(&valid)?;

        for field in ["private-key", "public-key", "pre-shared-key"] {
            let mut config = serde_yaml::to_value(&valid)?;
            config[field] = "secret".into();
            let config: OutboundWireguard = serde_yaml::from_value(config)?;
            let error = Handler::try_from(&config).err().map(|e| e.to_string());
            assert_eq!(
                error,
                Some(format!(
                    "invalid config: invalid wireguard {field} of wg: illegal key \
                     size"
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn addresses_need_no_prefix_but_must_be_valid() -> anyhow::Result<()> {
        let load = |ip: &str, ipv6: &str| -> anyhow::Result<bool> {
            let config: OutboundWireguard = serde_yaml::from_str(&format!(
                "{{name: wg, server: 127.0.0.1, port: 51820, ip: '{ip}', ipv6: \
                 '{ipv6}', private-key: {KEY}, public-key: {KEY}}}"
            ))?;
            Ok(Handler::try_from(&config).is_ok())
        };
        assert!(load("10.0.0.2/32", "fd00::2/128")?);
        assert!(load("10.0.0.2", "fd00::2")?);
        assert!(!load("10.0.0.2", "fd00::zz")?);
        assert!(!load("10.0.0.2", "10.0.0.3")?);
        assert!(!load("fd00::2", "fd00::2")?);
        Ok(())
    }
}
