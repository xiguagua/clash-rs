use tracing::warn;

use crate::{
    config::internal::proxy::OutboundVmess,
    proxy::{
        HandlerCommonOptions,
        converters::utils::{Network, build_transport},
        transport::{TLSOptions, TlsClient, TransportLayer},
        vmess::{Handler, HandlerOptions},
    },
};

impl TryFrom<OutboundVmess> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundVmess) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundVmess> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundVmess) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }

        let network = Network {
            kind: s.network.as_deref(),
            sni: s.server_name.as_ref(),
            ws: s.ws_opts.as_ref(),
            h2: s.h2_opts.as_ref(),
            grpc: s.grpc_opts.as_ref(),
            xhttp: s.xhttp_opts.as_ref(),
        };
        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            uuid: s.uuid.clone(),
            alter_id: s.alter_id,
            security: s.cipher.clone().unwrap_or_default(),
            udp: s.udp.unwrap_or(true),
            transport: build_transport(&network, &s.common_opts)?,
            tls: if s.tls.unwrap_or_default() {
                Some(TransportLayer::Tls(TlsClient::new(TLSOptions {
                    skip_cert_verify,
                    tls_cert: s.tls_cert.clone(),
                    tls_key: s.tls_key.clone(),
                    ..network.tls_options(&s.common_opts)
                })?))
            } else {
                None
            },
        });
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::proxy::{CommonConfigOptions, XhttpOpt};

    #[test]
    fn tcp_is_the_same_as_no_network() -> Result<(), crate::Error> {
        for network in [None, Some("tcp".to_owned())] {
            Handler::try_from(&OutboundVmess {
                network,
                tls: Some(true),
                ..Default::default()
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_vmess_network_xhttp() {
        crate::setup_default_crypto_provider();
        let config = OutboundVmess {
            common_opts: CommonConfigOptions {
                name: "test-vmess-xhttp".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: "test-uuid".to_string(),
            alter_id: 0,
            cipher: Some("auto".to_string()),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: Some("xhttp".to_string()),
            xhttp_opts: Some(XhttpOpt {
                path: Some("/vmess-xhttp".to_string()),
                host: Some("example.com".to_string()),
                mode: Some("auto".to_string()),
                headers: None,
                x_padding_bytes: Some("50-100".to_string()),
            }),
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "VMess handler with xhttp network should parse successfully"
        );
    }
}
